pub mod direct_proxy;
pub mod quic_protocols;
pub mod shadowsocks;
pub mod transport;
pub mod trojan_anytls;
pub mod vmess_vless;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use arc_swap::ArcSwap;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tb_config::{KernelConfig, OutboundConfig};
use tb_utls::{connect_tls, TlsClientSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub use direct_proxy::{
    dial_direct_tcp, is_rfc2544_fake_ip, with_outbound_resolver, without_outbound_resolver,
    DirectUdpSession, OutboundDomainResolver,
};
pub use transport::{
    AsyncStream, BoxStream, BoxUdpSession, MeteredStream, PrefixedStream, TargetAddr,
    UdpRelaySession,
};

use direct_proxy::{handshake_http_connect, handshake_socks5_tcp, Socks5UdpSession};
use quic_protocols::{Hysteria2Client, TuicV5Client};
use shadowsocks::{dial_shadowsocks_tcp, SsUdpSession};
use trojan_anytls::{dial_trojan_tcp, AnyTlsSession, TrojanUdpSession};
use vmess_vless::{dial_vless_tcp, dial_vmess_tcp, VlessUdpSession, VmessUdpSession};

tokio::task_local! {
    static IN_SILENT_PROBE: bool;
}

/// Runs `fut` in silent-probe mode so background `urltest` / latency sweeps still update
/// outbound quarantine state without emitting `ERROR` log spam or triggering passive circuit-breakers.
pub async fn with_silent_probe<F: std::future::Future>(fut: F) -> F::Output {
    IN_SILENT_PROBE.scope(true, fut).await
}

#[inline]
pub fn is_in_silent_probe() -> bool {
    IN_SILENT_PROBE.try_with(|v| *v).unwrap_or(false)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelayHistoryEntry {
    pub time: String,
    pub delay: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConnectionMetadata {
    #[serde(rename = "network")]
    pub network: String,
    #[serde(rename = "type")]
    pub conn_type: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(rename = "sourcePort")]
    pub source_port: String,
    #[serde(rename = "destinationPort")]
    pub destination_port: String,
    #[serde(rename = "host")]
    pub host: String,
    #[serde(rename = "dnsMode")]
    pub dns_mode: String,
    #[serde(rename = "processPath")]
    pub process_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    #[serde(rename = "rulePayload")]
    pub rule_payload: String,
}

pub struct ActiveConnectionEntry {
    pub id: String,
    pub metadata: ConnectionMetadata,
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub start: String,
    pub chains: Vec<String>,
    pub rule: String,
    pub rule_payload: String,
    pub cancel: CancellationToken,
}

pub struct TrackedConnectionGuard {
    id: String,
    tracker: Arc<ConnectionTracker>,
}

impl Drop for TrackedConnectionGuard {
    fn drop(&mut self) {
        self.tracker.active.remove(&self.id);
    }
}

#[derive(Default)]
pub struct ConnectionTracker {
    pub active: DashMap<String, ActiveConnectionEntry>,
    pub total_upload: Arc<AtomicU64>,
    pub total_download: Arc<AtomicU64>,
}

impl ConnectionTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: DashMap::new(),
            total_upload: Arc::new(AtomicU64::new(0)),
            total_download: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn register<S: AsyncStream + 'static>(
        self: &Arc<Self>,
        stream: S,
        metadata: ConnectionMetadata,
        chains: Vec<String>,
        rule: String,
        rule_payload: String,
    ) -> (BoxStream, CancellationToken, TrackedConnectionGuard) {
        let id = Uuid::new_v4().to_string();
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        let cancel = CancellationToken::new();

        let entry = ActiveConnectionEntry {
            id: id.clone(),
            metadata,
            upload: Arc::clone(&upload),
            download: Arc::clone(&download),
            start: now_rfc3339(),
            chains,
            rule,
            rule_payload,
            cancel: cancel.clone(),
        };
        self.active.insert(id.clone(), entry);

        let metered = MeteredStream::new(
            stream,
            upload,
            download,
            Arc::clone(&self.total_upload),
            Arc::clone(&self.total_download),
        );
        let guard = TrackedConnectionGuard {
            id,
            tracker: Arc::clone(self),
        };
        (Box::new(metered), cancel, guard)
    }

    pub fn snapshot(&self) -> Vec<ConnectionSnapshot> {
        self.active
            .iter()
            .map(|item| {
                let v = item.value();
                ConnectionSnapshot {
                    id: v.id.clone(),
                    metadata: v.metadata.clone(),
                    upload: v.upload.load(Ordering::Relaxed),
                    download: v.download.load(Ordering::Relaxed),
                    start: v.start.clone(),
                    chains: v.chains.clone(),
                    rule: v.rule.clone(),
                    rule_payload: v.rule_payload.clone(),
                }
            })
            .collect()
    }

    pub fn close_one(&self, id: &str) -> bool {
        if let Some((_, ent)) = self.active.remove(id) {
            ent.cancel.cancel();
            true
        } else {
            false
        }
    }

    pub fn close_all(&self) -> usize {
        let keys: Vec<String> = self.active.iter().map(|e| e.key().clone()).collect();
        let mut count = 0;
        for k in keys {
            if self.close_one(&k) {
                count += 1;
            }
        }
        count
    }

    /// Surgically interrupts only active connections whose chain includes `group_tag`!
    pub fn close_matching_chain(&self, group_tag: &str) -> usize {
        let keys: Vec<String> = self
            .active
            .iter()
            .filter(|e| e.value().chains.iter().any(|c| c == group_tag))
            .map(|e| e.key().clone())
            .collect();
        let mut count = 0;
        for k in keys {
            if self.close_one(&k) {
                count += 1;
            }
        }
        count
    }
}

pub struct SelectorGroup {
    pub tag: String,
    pub kind: String, // "Selector" | "URLTest"
    pub candidates: Vec<String>,
    pub selected: ArcSwap<String>,
    pub interrupt_exist_connections: bool,
    pub tolerance_ms: u32,
    pub interval: Duration,
    pub idle_timeout: Duration,
    last_used_epoch_secs: AtomicU64,
    wake_probe: tokio::sync::Notify,
    /// If true (e.g. primary-sticky residential HA group), always prefers `candidates[0]`
    /// when healthy and fails over across `candidates[1..]` on dial error with strict zero-leakage!
    pub primary_sticky: bool,
}

impl SelectorGroup {
    pub fn touch_usage(&self) {
        if self.kind != "URLTest" || self.candidates.len() <= 1 {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1)
            .max(1);
        let prev = self.last_used_epoch_secs.swap(now, Ordering::Relaxed);
        let idle_secs = self.idle_timeout.as_secs().max(60);
        if prev == 0 || now.saturating_sub(prev) > idle_secs {
            self.wake_probe.notify_one();
        }
    }

    pub fn is_active(&self) -> bool {
        let last = self.last_used_epoch_secs.load(Ordering::Relaxed);
        if last == 0 {
            return false;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1);
        now.saturating_sub(last) <= self.idle_timeout.as_secs().max(60)
    }
}

struct QuarantineRecord {
    failures: u32,
    quarantined_until: Instant,
}

pub struct OutboundManager {
    configs: HashMap<String, OutboundConfig>,
    ordered_tags: Vec<String>,
    default_outbound: String,
    default_interface: Option<String>,
    pub selectors: HashMap<String, Arc<SelectorGroup>>,
    pub delay_history: DashMap<String, Vec<DelayHistoryEntry>>,
    quarantine: DashMap<String, QuarantineRecord>,
    hy2_clients: HashMap<String, Arc<Hysteria2Client>>,
    tuic_clients: HashMap<String, Arc<TuicV5Client>>,
    anytls_pool: DashMap<String, Arc<AsyncMutex<Option<Arc<AnyTlsSession>>>>>,
    domain_resolver: OnceLock<Weak<dyn OutboundDomainResolver>>,
    pub tracker: Arc<ConnectionTracker>,
}

impl OutboundManager {
    pub fn from_kernel_config(cfg: &KernelConfig) -> Result<Arc<Self>> {
        let default_interface = cfg
            .route
            .as_ref()
            .and_then(|r| r.default_interface.clone())
            .filter(|s| !s.trim().is_empty());

        let mut configs = HashMap::new();
        let mut ordered_tags = Vec::new();
        let mut selectors = HashMap::new();
        let mut hy2_clients = HashMap::new();
        let mut tuic_clients = HashMap::new();
        let anytls_pool = DashMap::new();

        for (idx, ob) in cfg.outbounds.iter().enumerate() {
            let tag = if ob.tag.trim().is_empty() {
                format!("outbound-{idx}")
            } else {
                ob.tag.trim().to_string()
            };
            let mut ob_norm = ob.clone();
            ob_norm.tag = tag.clone();

            let bind_if = ob_norm
                .bind_interface
                .clone()
                .or_else(|| default_interface.clone());

            match ob_norm.r#type.as_str() {
                "selector" | "urltest" => {
                    let is_urltest = ob_norm.r#type == "urltest";
                    let initial = ob_norm
                        .default
                        .clone()
                        .filter(|d| ob_norm.outbounds.contains(d))
                        .or_else(|| ob_norm.outbounds.first().cloned())
                        .unwrap_or_default();
                    let interval = parse_duration_str(ob_norm.interval.as_deref(), 180);
                    let idle_timeout = parse_duration_str(ob_norm.idle_timeout.as_deref(), 1800);
                    let primary_sticky = !is_urltest && tag.starts_with("out-ser-");
                    selectors.insert(
                        tag.clone(),
                        Arc::new(SelectorGroup {
                            tag: tag.clone(),
                            kind: if is_urltest {
                                "URLTest".to_string()
                            } else {
                                "Selector".to_string()
                            },
                            candidates: ob_norm.outbounds.clone(),
                            selected: ArcSwap::from_pointee(initial),
                            interrupt_exist_connections: ob_norm.interrupt_exist_connections,
                            tolerance_ms: ob_norm.tolerance.unwrap_or(50),
                            interval,
                            idle_timeout,
                            last_used_epoch_secs: AtomicU64::new(0),
                            wake_probe: tokio::sync::Notify::new(),
                            primary_sticky,
                        }),
                    );
                }
                "hysteria2" => {
                    hy2_clients.insert(
                        tag.clone(),
                        Arc::new(Hysteria2Client::new(
                            ob_norm.clone(),
                            bind_if,
                            ob_norm.inet4_bind_address.clone(),
                        )),
                    );
                }
                "tuic" => {
                    tuic_clients.insert(
                        tag.clone(),
                        Arc::new(TuicV5Client::new(
                            ob_norm.clone(),
                            bind_if,
                            ob_norm.inet4_bind_address.clone(),
                        )?),
                    );
                }
                "anytls" => {
                    anytls_pool.insert(tag.clone(), Arc::new(AsyncMutex::new(None)));
                }
                _ => {}
            }

            ordered_tags.push(tag.clone());
            configs.insert(tag, ob_norm);
        }

        let default_outbound = cfg
            .route
            .as_ref()
            .and_then(|r| r.r#final.clone())
            .filter(|s| configs.contains_key(s))
            .or_else(|| ordered_tags.first().cloned())
            .unwrap_or_else(|| "direct".to_string());

        let mgr = Arc::new(Self {
            configs,
            ordered_tags,
            default_outbound,
            default_interface,
            selectors,
            delay_history: DashMap::new(),
            quarantine: DashMap::new(),
            hy2_clients,
            tuic_clients,
            anytls_pool,
            domain_resolver: OnceLock::new(),
            tracker: ConnectionTracker::new(),
        });

        mgr.spawn_urltest_probers();
        Ok(mgr)
    }

    pub fn ordered_tags(&self) -> &[String] {
        &self.ordered_tags
    }

    pub fn default_outbound(&self) -> &str {
        &self.default_outbound
    }

    pub fn outbound_config(&self, tag: &str) -> Option<&OutboundConfig> {
        self.configs.get(tag)
    }

    pub fn set_domain_resolver(&self, resolver: Weak<dyn OutboundDomainResolver>) {
        let _ = self.domain_resolver.set(resolver);
    }

    pub fn domain_resolver_weak(&self) -> Option<Weak<dyn OutboundDomainResolver>> {
        self.domain_resolver.get().cloned()
    }

    /// Returns true if `tag` (after resolving any selector/urltest chain) points to a `direct` outbound.
    pub fn is_direct_outbound(&self, tag: &str) -> bool {
        let mut cur = tag;
        let mut visited = 0usize;
        let mut owned_cur: String;
        while let Some(grp) = self.selectors.get(cur) {
            visited += 1;
            if visited > 16 {
                return false;
            }
            owned_cur = grp.selected.load().as_ref().clone();
            cur = &owned_cur;
        }
        match self.configs.get(cur) {
            Some(ob) => ob.r#type == "direct",
            None => cur == "direct",
        }
    }

    pub fn select_outbound(&self, group_tag: &str, target_tag: &str) -> Result<()> {
        let grp = self
            .selectors
            .get(group_tag)
            .ok_or_else(|| anyhow!("selector [{group_tag}] not found"))?;
        if !grp.candidates.iter().any(|c| c == target_tag) {
            bail!("target [{target_tag}] is not a member of [{group_tag}]");
        }
        let prev = grp.selected.swap(Arc::new(target_tag.to_string()));
        if let Some(sub_grp) = self.selectors.get(target_tag) {
            sub_grp.touch_usage();
        }
        if *prev != target_tag && grp.interrupt_exist_connections {
            self.tracker.close_matching_chain(group_tag);
        }
        Ok(())
    }

    pub fn record_delay(&self, tag: &str, delay_ms: u32) {
        let mut entry = self.delay_history.entry(tag.to_string()).or_default();
        entry.push(DelayHistoryEntry {
            time: now_rfc3339(),
            delay: delay_ms,
        });
        if entry.len() > 16 {
            let drain = entry.len() - 16;
            entry.drain(0..drain);
        }
        if delay_ms > 0 {
            self.quarantine.remove(tag);
        }
    }

    pub fn latest_delay(&self, tag: &str) -> Option<u32> {
        self.delay_history
            .get(tag)
            .and_then(|v| v.last().map(|e| e.delay))
    }

    fn mark_failure(&self, ob: &OutboundConfig, err: &anyhow::Error) {
        if is_in_silent_probe() {
            tracing::debug!(
                "probe outbound/{}[{}]: dial failed: using outbound/{}[{}]: {err:#}",
                ob.r#type,
                ob.tag,
                ob.r#type,
                ob.tag,
            );
        } else {
            // Emit structured error line compatible with XyHomeIP's passive error circuit-breaker
            tracing::error!(
                "outbound/{}[{}]: dial failed: using outbound/{}[{}]: {err:#}",
                ob.r#type,
                ob.tag,
                ob.r#type,
                ob.tag,
            );
        }
        let now = Instant::now();
        let mut rec = self
            .quarantine
            .entry(ob.tag.clone())
            .or_insert(QuarantineRecord {
                failures: 0,
                quarantined_until: now,
            });
        rec.failures = rec.failures.saturating_add(1);
        let backoff_secs = match rec.failures {
            1 => 15,
            2 => 60,
            _ => 180,
        };
        rec.quarantined_until = now + Duration::from_secs(backoff_secs);
    }

    pub fn is_quarantined(&self, tag: &str) -> bool {
        self.quarantine
            .get(tag)
            .map(|r| r.quarantined_until > Instant::now())
            .unwrap_or(false)
    }

    /// Resolves selectors/urltests and dials `target`, returning `(stream, chain_tags)`.
    /// Note: `chain_tags` is ordered leaf-first `[leaf_tag, ..., root_selector_tag]` matching Clash API `chains`!
    pub async fn dial_tcp_with_chain(
        self: &Arc<Self>,
        outbound_tag: &str,
        target: &TargetAddr,
    ) -> Result<(BoxStream, Vec<String>)> {
        with_outbound_resolver(
            self.domain_resolver_weak(),
            self.dial_tcp_with_chain_inner(outbound_tag, target),
        )
        .await
    }

    async fn dial_tcp_with_chain_inner(
        self: &Arc<Self>,
        outbound_tag: &str,
        target: &TargetAddr,
    ) -> Result<(BoxStream, Vec<String>)> {
        let mut visited_groups = Vec::new();
        let mut cur_tag = outbound_tag.to_string();

        while let Some(grp) = self.selectors.get(&cur_tag) {
            grp.touch_usage();
            visited_groups.push(cur_tag.clone());
            if visited_groups.len() > 16 {
                bail!("selector loop detected at [{cur_tag}]");
            }

            // Primary-sticky HA or failover across healthy candidates!
            if grp.primary_sticky && grp.candidates.len() > 1 {
                let ordered = self.build_failover_order(grp);
                let mut last_err = None;
                for cand in ordered {
                    match Box::pin(self.dial_tcp_with_chain(&cand, target)).await {
                        Ok((s, mut sub_chain)) => {
                            grp.selected.store(Arc::new(cand));
                            for g in visited_groups.into_iter().rev() {
                                sub_chain.push(g);
                            }
                            return Ok((s, sub_chain));
                        }
                        Err(e) => {
                            last_err = Some(e);
                        }
                    }
                }
                // Strict Kill Switch: NEVER fall back to direct NIC when all residential/group nodes fail!
                return Err(last_err.unwrap_or_else(|| {
                    anyhow!(
                        "strict kill-switch blocked connection: all nodes in [{}] unreachable",
                        grp.tag
                    )
                }));
            }

            let chosen = grp.selected.load().as_ref().clone();
            if chosen.is_empty() {
                bail!("selector [{}] has no selected outbound", grp.tag);
            }
            cur_tag = chosen;
        }

        let stream = self.dial_concrete_tcp(&cur_tag, target, 0).await?;
        let mut chains = vec![cur_tag];
        for g in visited_groups.into_iter().rev() {
            chains.push(g);
        }
        Ok((stream, chains))
    }

    fn build_failover_order(&self, grp: &SelectorGroup) -> Vec<String> {
        let mut healthy = Vec::new();
        let mut quarantined = Vec::new();
        for cand in &grp.candidates {
            if self.is_quarantined(cand) {
                quarantined.push(cand.clone());
            } else {
                healthy.push(cand.clone());
            }
        }
        healthy.extend(quarantined);
        healthy
    }

    async fn dial_concrete_tcp(
        self: &Arc<Self>,
        tag: &str,
        target: &TargetAddr,
        depth: usize,
    ) -> Result<BoxStream> {
        if depth > 12 {
            bail!("detour chain depth exceeded at [{tag}]");
        }
        let Some(ob) = self.configs.get(tag) else {
            if tag == "direct" {
                return dial_direct_tcp(target, self.default_interface.as_deref(), None).await;
            }
            bail!("unknown outbound tag [{tag}]");
        };

        let res = self.dial_concrete_tcp_inner(ob, target, depth).await;
        match res {
            Ok(s) => {
                self.quarantine.remove(tag);
                Ok(s)
            }
            Err(e) => {
                if !matches!(ob.r#type.as_str(), "direct" | "block" | "dns") {
                    self.mark_failure(ob, &e);
                }
                Err(e)
            }
        }
    }

    async fn dial_concrete_tcp_inner(
        self: &Arc<Self>,
        ob: &OutboundConfig,
        target: &TargetAddr,
        depth: usize,
    ) -> Result<BoxStream> {
        match ob.r#type.as_str() {
            "direct" => {
                let bind_if = ob
                    .bind_interface
                    .as_deref()
                    .or(self.default_interface.as_deref());
                dial_direct_tcp(target, bind_if, ob.inet4_bind_address.as_deref()).await
            }
            "block" => bail!("outbound [{}] blocked connection to {target}", ob.tag),
            "hysteria2" => {
                let client = self
                    .hy2_clients
                    .get(&ob.tag)
                    .ok_or_else(|| anyhow!("missing Hysteria2 client for [{}]", ob.tag))?;
                client.dial_tcp(target).await
            }
            "tuic" => {
                let client = self
                    .tuic_clients
                    .get(&ob.tag)
                    .ok_or_else(|| anyhow!("missing TUIC client for [{}]", ob.tag))?;
                client.dial_tcp(target).await
            }
            "anytls" => {
                let slot = self
                    .anytls_pool
                    .get(&ob.tag)
                    .map(|r| Arc::clone(r.value()))
                    .unwrap_or_else(|| Arc::new(AsyncMutex::new(None)));
                let mut guard = slot.lock().await;
                if let Some(existing) = guard.as_ref() {
                    if existing.is_active() {
                        if let Ok(s) = existing.open_tcp_stream(target).await {
                            return Ok(s);
                        }
                    }
                }
                let base = self.dial_server_transport(ob, depth).await?;
                let sess = AnyTlsSession::connect(base, ob).await?;
                let stream = sess.open_tcp_stream(target).await?;
                *guard = Some(sess);
                Ok(stream)
            }
            "socks" => {
                let base = self.dial_server_transport(ob, depth).await?;
                handshake_socks5_tcp(base, ob, target).await
            }
            "http" => {
                let base = self.dial_server_transport(ob, depth).await?;
                handshake_http_connect(base, ob, target).await
            }
            "shadowsocks" => {
                let base = self.dial_server_transport(ob, depth).await?;
                dial_shadowsocks_tcp(base, ob, target).await
            }
            "trojan" => {
                let base = self.dial_server_transport(ob, depth).await?;
                dial_trojan_tcp(base, ob, target).await
            }
            "vmess" => {
                let base = self.dial_server_transport(ob, depth).await?;
                dial_vmess_tcp(base, ob, target).await
            }
            "vless" => {
                let base = self.dial_server_transport(ob, depth).await?;
                dial_vless_tcp(base, ob, target).await
            }
            other => bail!("unsupported outbound type '{other}'"),
        }
    }

    /// Dials the proxy server `(ob.server, ob.server_port)` either directly or through `ob.detour`
    /// in memory (zero localhost TCP loopback!).
    async fn dial_server_transport(
        self: &Arc<Self>,
        ob: &OutboundConfig,
        depth: usize,
    ) -> Result<BoxStream> {
        let server_addr = TargetAddr::new(
            ob.server.as_deref().unwrap_or(""),
            ob.server_port.unwrap_or(0),
        );
        if let Some(detour_tag) = ob.detour.as_deref().filter(|s| !s.trim().is_empty()) {
            let mut cur = detour_tag.trim().to_string();
            let mut hops = 0usize;
            while let Some(grp) = self.selectors.get(&cur) {
                grp.touch_usage();
                cur = grp.selected.load().as_ref().clone();
                hops += 1;
                if hops > 12 {
                    bail!("detour selector loop at [{detour_tag}]");
                }
            }
            return Box::pin(self.dial_concrete_tcp(&cur, &server_addr, depth + 1)).await;
        }
        let bind_if = ob
            .bind_interface
            .as_deref()
            .or(self.default_interface.as_deref());
        dial_direct_tcp(&server_addr, bind_if, ob.inet4_bind_address.as_deref()).await
    }

    pub async fn open_udp_session(
        self: &Arc<Self>,
        outbound_tag: &str,
        initial_target: &TargetAddr,
    ) -> Result<(BoxUdpSession, Vec<String>)> {
        with_outbound_resolver(
            self.domain_resolver_weak(),
            self.open_udp_session_inner(outbound_tag, initial_target),
        )
        .await
    }

    async fn open_udp_session_inner(
        self: &Arc<Self>,
        outbound_tag: &str,
        initial_target: &TargetAddr,
    ) -> Result<(BoxUdpSession, Vec<String>)> {
        let mut visited = Vec::new();
        let mut cur_tag = outbound_tag.to_string();
        while let Some(grp) = self.selectors.get(&cur_tag) {
            grp.touch_usage();
            visited.push(cur_tag.clone());
            if visited.len() > 16 {
                bail!("UDP selector loop at [{cur_tag}]");
            }
            cur_tag = grp.selected.load().as_ref().clone();
        }

        let Some(ob) = self.configs.get(&cur_tag) else {
            let sess = DirectUdpSession::new(self.default_interface.as_deref(), None)?;
            return Ok((sess, vec![cur_tag]));
        };

        let bind_if = ob
            .bind_interface
            .as_deref()
            .or(self.default_interface.as_deref());

        let sess: BoxUdpSession = match ob.r#type.as_str() {
            "direct" => DirectUdpSession::new(bind_if, ob.inet4_bind_address.as_deref())?,
            "block" => bail!("UDP blocked by [{}]", ob.tag),
            "socks" => {
                let ctrl = self.dial_server_transport(ob, 0).await?;
                Socks5UdpSession::connect(ctrl, ob).await?
            }
            "shadowsocks" => {
                SsUdpSession::connect(ob, bind_if, ob.inet4_bind_address.as_deref()).await?
            }
            "trojan" => {
                let base = self.dial_server_transport(ob, 0).await?;
                TrojanUdpSession::connect(base, ob).await?
            }
            "vless" => {
                let base = self.dial_server_transport(ob, 0).await?;
                VlessUdpSession::connect(base, ob, initial_target).await?
            }
            "vmess" => {
                let base = self.dial_server_transport(ob, 0).await?;
                VmessUdpSession::connect(base, ob, initial_target).await?
            }
            "hysteria2" => {
                let client = self
                    .hy2_clients
                    .get(&ob.tag)
                    .ok_or_else(|| anyhow!("missing Hy2 client"))?;
                client.open_udp().await?
            }
            "tuic" => {
                let client = self
                    .tuic_clients
                    .get(&ob.tag)
                    .ok_or_else(|| anyhow!("missing TUIC client"))?;
                client.open_udp().await?
            }
            other => bail!("UDP relay not supported over outbound type '{other}'"),
        };

        let mut chains = vec![cur_tag];
        for g in visited.into_iter().rev() {
            chains.push(g);
        }
        Ok((sess, chains))
    }

    /// Dual-stack HTTPS Keep-Alive real probe (`cp.cloudflare.com:443` + `www.gstatic.com:443`):
    /// Sends 2 sequential HTTP/1.1 `204` requests over a single end-to-end TLS tunnel to measure
    /// true warm 1-RTT proxy latency!
    pub async fn probe_outbound_https_delay(self: &Arc<Self>, tag: &str) -> Result<u32> {
        let targets = [
            ("cp.cloudflare.com", "/generate_204"),
            ("www.gstatic.com", "/generate_204"),
        ];
        let mut last_err = None;
        for (host, path) in targets {
            match tokio::time::timeout(
                Duration::from_secs(6),
                with_silent_probe(self.probe_single_https_keepalive(tag, host, path)),
            )
            .await
            {
                Ok(Ok(ms)) => {
                    self.record_delay(tag, ms);
                    return Ok(ms);
                }
                Ok(Err(e)) => {
                    last_err = Some(e);
                    // If the proxy node itself failed TCP/handshake (now quarantined), skip redundant 2nd target dial.
                    if self.is_quarantined(tag) {
                        break;
                    }
                }
                Err(_) => {
                    last_err = Some(anyhow!("HTTPS probe timeout to {host}"));
                    if self.is_quarantined(tag) {
                        break;
                    }
                }
            }
        }
        self.record_delay(tag, 0);
        Err(last_err.unwrap_or_else(|| anyhow!("HTTPS probe failed")))
    }

    async fn probe_single_https_keepalive(
        self: &Arc<Self>,
        tag: &str,
        host: &str,
        path: &str,
    ) -> Result<u32> {
        let target = TargetAddr::new(host, 443);
        let t0 = Instant::now();
        let (tcp, _) = self.dial_tcp_with_chain(tag, &target).await?;
        let tls_settings = TlsClientSettings {
            server_name: host.to_string(),
            alpn: vec!["http/1.1".to_string()],
            ..Default::default()
        };
        let mut tls = connect_tls(tcp, &tls_settings, false).await?;

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.7.1\r\nConnection: keep-alive\r\n\r\n"
        );
        // Request 1: cold tunnel + exit connection setup
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;
        read_http_204_headers(&mut tls).await?;
        let cold_ms = t0.elapsed().as_millis() as u32;

        // Request 2: warm Keep-Alive 1-RTT latency
        let t1 = Instant::now();
        if tls.write_all(req.as_bytes()).await.is_ok() && tls.flush().await.is_ok()
            && read_http_204_headers(&mut tls).await.is_ok() {
                let warm_ms = (t1.elapsed().as_millis() as u32).max(1);
                let _ = tls.shutdown().await;
                return Ok(warm_ms);
            }
        let _ = tls.shutdown().await;
        Ok(cold_ms.max(1))
    }

    fn spawn_urltest_probers(self: &Arc<Self>) {
        for grp in self.selectors.values() {
            if grp.kind != "URLTest" || grp.candidates.len() <= 1 {
                continue;
            }
            let initially_referenced = self.default_outbound == grp.tag
                || self
                    .selectors
                    .values()
                    .any(|parent| parent.tag != grp.tag && parent.selected.load().as_str() == grp.tag);
            if initially_referenced {
                grp.touch_usage();
            }
            let mgr = Arc::clone(self);
            let group = Arc::clone(grp);
            tokio::spawn(async move {
                if initially_referenced {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                loop {
                    if group.is_active() {
                        mgr.evaluate_urltest_group(&group).await;
                        tokio::select! {
                            _ = tokio::time::sleep(group.interval) => {}
                            _ = group.wake_probe.notified() => {}
                        }
                    } else {
                        group.wake_probe.notified().await;
                    }
                }
            });
        }
    }

    pub async fn evaluate_urltest_group(self: &Arc<Self>, group: &Arc<SelectorGroup>) {
        let mut handles = Vec::new();
        for cand in &group.candidates {
            if self.is_quarantined(cand) {
                continue;
            }
            let mgr = Arc::clone(self);
            let tag = cand.clone();
            handles.push(tokio::spawn(async move {
                let res = mgr.probe_outbound_https_delay(&tag).await;
                (tag, res.ok())
            }));
        }

        let mut best: Option<(String, u32)> = None;
        let mut current_delay: Option<u32> = None;
        let cur_selected = group.selected.load().as_ref().clone();

        for h in handles {
            if let Ok((tag, Some(ms))) = h.await {
                if tag == cur_selected {
                    current_delay = Some(ms);
                }
                match &best {
                    None => best = Some((tag, ms)),
                    Some((_, best_ms)) if ms < *best_ms => best = Some((tag, ms)),
                    _ => {}
                }
            }
        }

        if let Some((best_tag, best_ms)) = best {
            let should_switch = match current_delay {
                None => best_tag != cur_selected,
                Some(cur_ms) => best_ms + group.tolerance_ms < cur_ms,
            };
            if should_switch {
                let _ = self.select_outbound(&group.tag, &best_tag);
            }
        }
    }
}

async fn read_http_204_headers<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Result<()> {
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF reading HTTPS probe response");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let text = String::from_utf8_lossy(&buf);
            let code: u16 = text
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            if (200..400).contains(&code) {
                return Ok(());
            }
            bail!("unexpected probe HTTP status {code}");
        }
        if buf.len() > 8192 {
            bail!("HTTPS probe response header oversize");
        }
    }
}

fn parse_duration_str(raw: Option<&str>, default_secs: u64) -> Duration {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Duration::from_secs(default_secs);
    };
    if let Some(m) = s.strip_suffix('m') {
        if let Ok(v) = m.parse::<u64>() {
            return Duration::from_secs(v.max(1) * 60);
        }
    } else if let Some(sec) = s.strip_suffix('s') {
        if let Ok(v) = sec.parse::<u64>() {
            return Duration::from_secs(v.max(5));
        }
    }
    Duration::from_secs(default_secs)
}

pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Convert Unix epoch seconds to UTC ISO-8601 `YYYY-MM-DDTHH:MM:SSZ` without pulling heavy chrono
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct VecWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for VecWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn silent_probe_suppresses_error_spam_and_real_traffic_has_single_error_prefix() {
        let raw_cfg = serde_json::json!({
            "outbounds": [
                {
                    "type": "socks",
                    "tag": "dead-node",
                    "server": "127.0.0.1",
                    "server_port": 1
                }
            ]
        });
        let kcfg: KernelConfig = serde_json::from_value(raw_cfg).unwrap();
        let mgr = OutboundManager::from_kernel_config(&kcfg).unwrap();

        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer_buf = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || VecWriter(Arc::clone(&writer_buf)))
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // 1. Background HTTPS probe failure must quarantine the dead node WITHOUT emitting ERROR spam
        let probe_res = mgr.probe_outbound_https_delay("dead-node").await;
        assert!(probe_res.is_err());
        assert!(mgr.is_quarantined("dead-node"));
        let after_probe = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            !after_probe.contains("ERROR"),
            "silent probe must not emit ERROR log lines, got: {after_probe}"
        );

        // 2. Real traffic dial failure must emit single ERROR prefix (never 'ERROR ERROR') + full chain
        let real_res = mgr
            .dial_tcp_with_chain("dead-node", &TargetAddr::new("example.com", 443))
            .await;
        assert!(real_res.is_err());
        let after_real = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            after_real.contains("ERROR") && after_real.contains("using outbound/socks[dead-node]:"),
            "real traffic failure must emit circuit-breaker ERROR line, got: {after_real}"
        );
        assert!(
            !after_real.contains("ERROR ERROR"),
            "must not emit duplicate 'ERROR ERROR' prefix, got: {after_real}"
        );
    }
}
