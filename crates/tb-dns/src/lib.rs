use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use dashmap::DashMap;
use parking_lot::Mutex;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use tb_config::{DnsRuleConfig, DnsServerConfig, KernelConfig};
use tb_outbound::{without_outbound_resolver, OutboundDomainResolver, OutboundManager, TargetAddr};
use tb_srs::CompiledRuleSet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end_offset: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DnsQueryMeta {
    pub inbound_tag: String,
    pub process_name: String,
    pub process_path: String,
    pub app_bundle_path: String,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct PersistedFakeIpFile {
    next_offset: u32,
    forward: HashMap<String, Ipv4Addr>,
}

/// Bidirectional `198.18.0.0/15` Fake-IP allocator with bounded ring capacity and debounced async persistence.
pub struct FakeIpStore {
    base_ip: u32,
    pool_size: u32,
    state: Mutex<FakeIpInner>,
    persist_path: Option<PathBuf>,
    flush_scheduled: AtomicBool,
}

struct FakeIpInner {
    next_offset: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
}

const MAX_ACTIVE_FAKEIP_ENTRIES: u32 = 8192;

impl FakeIpStore {
    pub fn new(inet4_cidr: Option<&str>, persist_path: Option<PathBuf>) -> Arc<Self> {
        let net: ipnet::Ipv4Net = inet4_cidr
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| "198.18.0.0/15".parse().unwrap());
        let base_ip = u32::from(net.network());
        let bcast = u32::from(net.broadcast());
        let raw_pool = bcast.saturating_sub(base_ip).saturating_sub(2).max(1024);
        let pool_size = raw_pool.min(MAX_ACTIVE_FAKEIP_ENTRIES);

        let mut inner = FakeIpInner {
            next_offset: 2,
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
        };

        if let Some(p) = &persist_path {
            let tb_path = p.with_extension("tb.json");
            let read_target = if tb_path.exists() { &tb_path } else { p };
            if let Ok(raw) = fs::read_to_string(read_target) {
                if let Ok(saved) = serde_json::from_str::<PersistedFakeIpFile>(&raw) {
                    inner.next_offset = saved.next_offset.clamp(2, pool_size);
                    for (dom, ip) in saved.forward {
                        let ip_u32 = u32::from(ip);
                        if ip_u32 > base_ip && ip_u32 <= base_ip + pool_size {
                            inner.ip_to_domain.insert(ip, dom.clone());
                            inner.domain_to_ip.insert(dom, ip);
                        }
                    }
                }
            }
        }

        Arc::new(Self {
            base_ip,
            pool_size,
            state: Mutex::new(inner),
            persist_path,
            flush_scheduled: AtomicBool::new(false),
        })
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        let IpAddr::V4(v4) = ip else {
            return false;
        };
        let n = u32::from(v4);
        n >= self.base_ip && n <= self.base_ip + MAX_ACTIVE_FAKEIP_ENTRIES.max(self.pool_size) + 131_072
            && (v4.octets()[0] == 198 && (v4.octets()[1] == 18 || v4.octets()[1] == 19))
    }

    pub fn allocate(self: &Arc<Self>, domain: &str) -> Ipv4Addr {
        let clean = normalize_domain(domain);
        let ip = {
            let mut st = self.state.lock();
            if let Some(&existing) = st.domain_to_ip.get(&clean) {
                return existing;
            }
            let offset = st.next_offset;
            st.next_offset += 1;
            if st.next_offset > self.pool_size {
                st.next_offset = 2;
            }
            let ip = Ipv4Addr::from(self.base_ip + offset);
            if let Some(evicted) = st.ip_to_domain.insert(ip, clean.clone()) {
                st.domain_to_ip.remove(&evicted);
            }
            st.domain_to_ip.insert(clean, ip);
            ip
        };

        if self.persist_path.is_some()
            && !self.flush_scheduled.swap(true, Ordering::AcqRel)
        {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let store = Arc::clone(self);
                handle.spawn(async move {
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    store.flush_scheduled.store(false, Ordering::Release);
                    let Some(path) = &store.persist_path else {
                        return;
                    };
                    let snapshot = {
                        let st = store.state.lock();
                        PersistedFakeIpFile {
                            next_offset: st.next_offset,
                            forward: st.domain_to_ip.clone(),
                        }
                    };
                    let json_path = path.with_extension("tb.json");
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(json) = serde_json::to_string(&snapshot) {
                            let _ = fs::write(json_path, json);
                        }
                    })
                    .await;
                });
            } else {
                self.flush_scheduled.store(false, Ordering::Release);
            }
        }
        ip
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        self.state.lock().ip_to_domain.get(&v4).cloned()
    }
}

#[derive(Clone)]
struct CompiledDnsRule {
    raw: DnsRuleConfig,
    query_types: Vec<u16>,
    domain_regexes: Vec<Regex>,
    proc_regexes: Vec<Regex>,
}

enum DnsUpstreamKind {
    FakeIp,
    Local,
    Udp {
        addr: TargetAddr,
        detour: Option<String>,
    },
    Tcp {
        addr: TargetAddr,
        detour: Option<String>,
    },
    Https {
        host: String,
        port: u16,
        path: String,
        detour: Option<String>,
    },
}

struct CompiledDnsServer {
    tag: String,
    kind: DnsUpstreamKind,
    ipv4_only: bool,
}

struct CachedDnsEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

type DohPoolKey = (String, String, u16);
type DohTlsStream = tb_utls::TlsConn<tb_outbound::BoxStream>;

pub struct DnsEngine {
    servers: HashMap<String, CompiledDnsServer>,
    final_server: String,
    default_domain_resolver: Option<String>,
    global_ipv4_only: bool,
    rules: Vec<CompiledDnsRule>,
    rule_sets: Arc<HashMap<String, Arc<CompiledRuleSet>>>,
    pub fakeip: Arc<FakeIpStore>,
    outbounds: Arc<OutboundManager>,
    cache: DashMap<(String, String), CachedDnsEntry>,
    doh_pool: Mutex<HashMap<DohPoolKey, Vec<DohTlsStream>>>,
}

impl DnsEngine {
    pub fn from_kernel_config(
        cfg: &KernelConfig,
        outbounds: Arc<OutboundManager>,
        rule_sets: Arc<HashMap<String, Arc<CompiledRuleSet>>>,
    ) -> Result<Arc<Self>> {
        let dns_cfg = cfg.dns.clone().unwrap_or_default();
        let global_ipv4_only = dns_cfg
            .strategy
            .as_deref()
            .unwrap_or("")
            .eq_ignore_ascii_case("ipv4_only");

        let mut fakeip_range: Option<String> = None;
        let mut servers = HashMap::new();
        let mut first_tag = None;

        for (idx, srv) in dns_cfg.servers.iter().enumerate() {
            let tag = if srv.tag.trim().is_empty() {
                format!("dns-{idx}")
            } else {
                srv.tag.trim().to_string()
            };
            if first_tag.is_none() {
                first_tag = Some(tag.clone());
            }
            let srv_ipv4_only = srv
                .strategy
                .as_deref()
                .map(|s| s.eq_ignore_ascii_case("ipv4_only"))
                .unwrap_or(global_ipv4_only);

            let kind = parse_dns_upstream(srv, &mut fakeip_range)?;
            servers.insert(
                tag.clone(),
                CompiledDnsServer {
                    tag,
                    kind,
                    ipv4_only: srv_ipv4_only,
                },
            );
        }

        if servers.is_empty() {
            servers.insert(
                "dns-local".to_string(),
                CompiledDnsServer {
                    tag: "dns-local".to_string(),
                    kind: DnsUpstreamKind::Local,
                    ipv4_only: global_ipv4_only,
                },
            );
            first_tag = Some("dns-local".to_string());
        }

        let final_server = dns_cfg
            .r#final
            .filter(|f| servers.contains_key(f))
            .or(first_tag)
            .unwrap_or_else(|| "dns-local".to_string());

        let default_domain_resolver = cfg
            .route
            .as_ref()
            .and_then(|r| r.default_domain_resolver.as_ref())
            .and_then(|v| {
                v.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v.get("server").and_then(|s| s.as_str()).map(|s| s.to_string()))
            })
            .filter(|tag| servers.contains_key(tag));

        let persist_path = cfg
            .experimental
            .as_ref()
            .and_then(|e| e.cache_file.as_ref())
            .filter(|c| c.enabled && c.store_fakeip)
            .and_then(|c| c.path.as_ref().map(PathBuf::from));

        let fakeip = FakeIpStore::new(fakeip_range.as_deref(), persist_path);

        let mut rules = Vec::with_capacity(dns_cfg.rules.len());
        for r in dns_cfg.rules {
            let mut query_types = Vec::new();
            for qt in r.query_type.as_slice() {
                collect_dns_query_types(qt, &mut query_types);
            }
            let domain_regexes = r
                .domain_regex
                .as_slice()
                .iter()
                .filter_map(|rx| RegexBuilder::new(rx).dfa_size_limit(128 * 1024).build().ok())
                .collect();
            let proc_regexes = r
                .process_path_regex
                .as_slice()
                .iter()
                .filter_map(|rx| RegexBuilder::new(rx).dfa_size_limit(128 * 1024).build().ok())
                .collect();
            rules.push(CompiledDnsRule {
                raw: r,
                query_types,
                domain_regexes,
                proc_regexes,
            });
        }

        Ok(Arc::new(Self {
            servers,
            final_server,
            default_domain_resolver,
            global_ipv4_only,
            rules,
            rule_sets,
            fakeip,
            outbounds,
            cache: DashMap::new(),
            doh_pool: Mutex::new(HashMap::new()),
        }))
    }

    /// Handles a raw DNS wire query packet (e.g. intercepted on `UDP:53` via `hijack-dns`),
    /// returning the full wire DNS response packet.
    pub async fn exchange_wire_query(&self, query_pkt: &[u8], meta: &DnsQueryMeta) -> Result<Vec<u8>> {
        let q = parse_dns_question(query_pkt)?;
        let domain = normalize_domain(&q.qname);

        // Evaluate DNS rules in order
        let mut chosen_server = self.final_server.as_str();
        let mut disable_cache = false;

        for rule in &self.rules {
            if self.matches_dns_rule(rule, &domain, q.qtype, meta) {
                disable_cache = rule.raw.disable_cache;
                if rule.raw.action.as_deref() == Some("predefined")
                    || rule.raw.action.as_deref() == Some("reject")
                {
                    let rcode = match rule
                        .raw
                        .rcode
                        .as_deref()
                        .unwrap_or("REFUSED")
                        .to_ascii_uppercase()
                        .as_str()
                    {
                        "NOERROR" => 0,
                        "NXDOMAIN" => 3,
                        _ => 5, // REFUSED
                    };
                    return Ok(build_dns_empty_rcode(query_pkt, &q, rcode));
                }
                if let Some(srv_tag) = rule.raw.server.as_deref() {
                    if self.servers.contains_key(srv_tag) {
                        chosen_server = srv_tag;
                    }
                }
                break;
            }
        }

        let Some(srv) = self.servers.get(chosen_server) else {
            return Ok(build_dns_empty_rcode(query_pkt, &q, 2));
        };

        if srv.ipv4_only && q.qtype == QTYPE_AAAA {
            return Ok(build_dns_empty_rcode(query_pkt, &q, 0));
        }
        if matches!(q.qtype, QTYPE_HTTPS | QTYPE_SVCB) {
            return Ok(build_dns_empty_rcode(query_pkt, &q, 0));
        }

        if matches!(srv.kind, DnsUpstreamKind::FakeIp) {
            if q.qtype == QTYPE_A {
                let ip = self.fakeip.allocate(&domain);
                return Ok(build_dns_response_ips(
                    query_pkt,
                    &q,
                    &[IpAddr::V4(ip)],
                    1,
                ));
            }
            return Ok(build_dns_empty_rcode(query_pkt, &q, 0));
        }

        let ips = self
            .resolve_with_server(srv, &domain, q.qtype, disable_cache)
            .await
            .unwrap_or_default();
        if ips.is_empty() {
            Ok(build_dns_empty_rcode(query_pkt, &q, 0))
        } else {
            Ok(build_dns_response_ips(query_pkt, &q, &ips, 60))
        }
    }

    /// Resolves `domain` to real IPv4 address(es) for `action: "resolve"` route rules (bypassing Fake-IP).
    pub async fn resolve_real_ips(
        &self,
        domain: &str,
        preferred_server: Option<&str>,
    ) -> Result<Vec<IpAddr>> {
        let clean = normalize_domain(domain);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let srv = preferred_server
            .and_then(|t| self.servers.get(t))
            .filter(|s| !matches!(s.kind, DnsUpstreamKind::FakeIp))
            .or_else(|| {
                self.servers
                    .get(&self.final_server)
                    .filter(|s| !matches!(s.kind, DnsUpstreamKind::FakeIp))
            })
            .or_else(|| {
                self.servers
                    .values()
                    .find(|s| !matches!(s.kind, DnsUpstreamKind::FakeIp))
            });

        let Some(srv) = srv else {
            return resolve_via_system(&clean, self.global_ipv4_only).await;
        };

        self.resolve_with_server(srv, &clean, QTYPE_A, false).await
    }

    pub fn default_domain_resolver_tag(&self) -> Option<&str> {
        self.default_domain_resolver.as_deref()
    }
}

#[async_trait::async_trait]
impl OutboundDomainResolver for DnsEngine {
    async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_real_ips(host, self.default_domain_resolver.as_deref())
            .await
    }
}

impl DnsEngine {

    async fn resolve_with_server(
        &self,
        srv: &CompiledDnsServer,
        domain: &str,
        qtype: u16,
        disable_cache: bool,
    ) -> Result<Vec<IpAddr>> {
        let cache_key = (srv.tag.clone(), format!("{domain}:{qtype}"));
        if !disable_cache {
            if let Some(ent) = self.cache.get(&cache_key) {
                if ent.expires_at > Instant::now() {
                    return Ok(ent.ips.clone());
                }
            }
        }

        let ips = match &srv.kind {
            DnsUpstreamKind::FakeIp => {
                vec![IpAddr::V4(self.fakeip.allocate(domain))]
            }
            DnsUpstreamKind::Local => resolve_via_system(domain, srv.ipv4_only).await?,
            DnsUpstreamKind::Udp { addr, detour } => {
                let wire = build_dns_query(domain, qtype);
                let ob_tag = detour.as_deref().unwrap_or("direct");
                without_outbound_resolver(async {
                    let (sess, _) = self.outbounds.open_udp_session(ob_tag, addr).await?;
                    sess.send_to(&wire, addr).await?;
                    let (resp, _) =
                        tokio::time::timeout(Duration::from_secs(4), sess.recv_from()).await??;
                    parse_dns_answer_ips(&resp, qtype)
                })
                .await?
            }
            DnsUpstreamKind::Tcp { addr, detour } => {
                let wire = build_dns_query(domain, qtype);
                let ob_tag = detour.as_deref().unwrap_or("direct");
                without_outbound_resolver(async {
                    let (mut stream, _) = self.outbounds.dial_tcp_with_chain(ob_tag, addr).await?;
                    let mut framed = Vec::with_capacity(2 + wire.len());
                    framed.extend_from_slice(&(wire.len() as u16).to_be_bytes());
                    framed.extend_from_slice(&wire);
                    stream.write_all(&framed).await?;
                    stream.flush().await?;
                    let mut lbuf = [0u8; 2];
                    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut lbuf))
                        .await??;
                    let rlen = u16::from_be_bytes(lbuf) as usize;
                    let mut resp = vec![0u8; rlen];
                    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut resp))
                        .await??;
                    parse_dns_answer_ips(&resp, qtype)
                })
                .await?
            }
            DnsUpstreamKind::Https {
                host,
                port,
                path,
                detour,
            } => {
                let wire = build_dns_query(domain, qtype);
                let dt = detour
                    .as_deref()
                    .filter(|d| !d.is_empty())
                    .unwrap_or("direct");
                let resp = without_outbound_resolver(
                    self.exchange_doh_via_outbound(dt, host, *port, path, &wire),
                )
                .await?;
                parse_dns_answer_ips(&resp, qtype)?
            }
        };

        if !disable_cache {
            if self.cache.len() > 2048 {
                let now = Instant::now();
                self.cache.retain(|_, v| v.expires_at > now);
            }
            let ttl = if ips.is_empty() {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(120)
            };
            self.cache.insert(
                cache_key,
                CachedDnsEntry {
                    ips: ips.clone(),
                    expires_at: Instant::now() + ttl,
                },
            );
        }
        Ok(ips)
    }

    async fn exchange_doh_via_outbound(
        &self,
        detour_tag: &str,
        host: &str,
        port: u16,
        path: &str,
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        let pool_key = (detour_tag.to_string(), host.to_string(), port);
        let pooled = self
            .doh_pool
            .lock()
            .get_mut(&pool_key)
            .and_then(|v| v.pop());

        if let Some(mut tls) = pooled {
            if let Ok(body) = Self::send_doh_http11_keepalive(&mut tls, host, path, wire).await {
                let mut pool = self.doh_pool.lock();
                let slot = pool.entry(pool_key).or_default();
                if slot.len() < 4 {
                    slot.push(tls);
                }
                return Ok(body);
            }
        }

        let target = TargetAddr::new(host, port);
        let (tcp, _) = self.outbounds.dial_tcp_with_chain(detour_tag, &target).await?;
        let tls_cfg = tb_utls::TlsClientSettings {
            server_name: host.to_string(),
            alpn: vec!["http/1.1".to_string()],
            ..Default::default()
        };
        let mut tls = tb_utls::connect_tls(tcp, &tls_cfg, false).await?;
        let body = Self::send_doh_http11_keepalive(&mut tls, host, path, wire).await?;
        {
            let mut pool = self.doh_pool.lock();
            let slot = pool.entry(pool_key).or_default();
            if slot.len() < 4 {
                slot.push(tls);
            }
        }
        Ok(body)
    }

    async fn send_doh_http11_keepalive(
        tls: &mut DohTlsStream,
        host: &str,
        path: &str,
        wire: &[u8],
    ) -> Result<Vec<u8>> {
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            wire.len()
        );
        tokio::time::timeout(Duration::from_secs(4), async {
            tls.write_all(req.as_bytes()).await?;
            tls.write_all(wire).await?;
            tls.flush().await?;
            Ok::<(), std::io::Error>(())
        })
        .await
        .context("DoH write timeout")??;

        let mut buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let hdr_end = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let n = tls.read(&mut tmp).await?;
                if n == 0 {
                    bail!("DoH EOF reading response headers");
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos + 4);
                }
                if buf.len() > 8192 {
                    bail!("DoH response headers oversize");
                }
            }
        })
        .await
        .context("DoH read timeout")??;

        let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]);
        let mut content_len: Option<usize> = None;
        let mut is_chunked = false;
        for line in hdr_text.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                }
            }
        }

        let mut body = buf[hdr_end..].to_vec();
        if let Some(clen) = content_len {
            if clen > 65535 {
                bail!("DoH body too large: {clen}");
            }
            if body.len() < clen {
                let rem = clen - body.len();
                let mut rest = vec![0u8; rem];
                tokio::time::timeout(Duration::from_secs(4), tls.read_exact(&mut rest))
                    .await
                    .context("DoH body timeout")??;
                body.extend_from_slice(&rest);
            } else {
                body.truncate(clen);
            }
            return Ok(body);
        }

        if is_chunked {
            // Decode minimal HTTP/1.1 chunked DNS payload
            let mut raw = body;
            let mut out = Vec::with_capacity(256);
            loop {
                while !raw.windows(2).any(|w| w == b"\r\n") {
                    let n = tokio::time::timeout(Duration::from_secs(4), tls.read(&mut tmp)).await??;
                    if n == 0 {
                        bail!("DoH EOF in chunk size");
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                let crlf = raw.windows(2).position(|w| w == b"\r\n").unwrap();
                let size_hex = std::str::from_utf8(&raw[..crlf])
                    .unwrap_or("0")
                    .split(';')
                    .next()
                    .unwrap_or("0")
                    .trim();
                let csize = usize::from_str_radix(size_hex, 16).unwrap_or(0);
                raw.drain(..crlf + 2);
                while raw.len() < csize + 2 {
                    let n = tokio::time::timeout(Duration::from_secs(4), tls.read(&mut tmp)).await??;
                    if n == 0 {
                        bail!("DoH EOF in chunk body");
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                if csize == 0 {
                    break;
                }
                out.extend_from_slice(&raw[..csize]);
                raw.drain(..csize + 2);
            }
            return Ok(out);
        }

        // Fallback when neither Content-Length nor chunked is present
        tls.read_to_end(&mut body).await?;
        Ok(body)
    }

    fn matches_dns_rule(
        &self,
        rule: &CompiledDnsRule,
        domain: &str,
        qtype: u16,
        meta: &DnsQueryMeta,
    ) -> bool {
        let hit = self.matches_dns_rule_raw(rule, domain, qtype, meta);
        if rule.raw.invert {
            !hit
        } else {
            hit
        }
    }

    fn matches_dns_rule_raw(
        &self,
        rule: &CompiledDnsRule,
        domain: &str,
        qtype: u16,
        meta: &DnsQueryMeta,
    ) -> bool {
        let r = &rule.raw;
        if !r.inbound.is_empty()
            && !r
                .inbound
                .as_slice()
                .iter()
                .any(|ib| ib == &meta.inbound_tag)
        {
            return false;
        }
        if !rule.query_types.is_empty() && !rule.query_types.contains(&qtype) {
            return false;
        }
        if !r.process_name.is_empty()
            && !r
                .process_name
                .as_slice()
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&meta.process_name))
        {
            return false;
        }
        if !r.process_path.is_empty()
            && !r.process_path.as_slice().iter().any(|p| {
                process_path_matches(p, &meta.process_path, &meta.app_bundle_path)
            })
        {
            return false;
        }
        if !rule.proc_regexes.is_empty()
            && !rule.proc_regexes.iter().any(|rx| {
                rx.is_match(&meta.process_path)
                    || (!meta.app_bundle_path.is_empty() && rx.is_match(&meta.app_bundle_path))
            })
        {
            return false;
        }

        let has_domain_cond = !r.domain.is_empty()
            || !r.domain_suffix.is_empty()
            || !r.domain_keyword.is_empty()
            || !rule.domain_regexes.is_empty()
            || !r.rule_set.is_empty();
        if !has_domain_cond {
            return true;
        }

        if r.domain
            .as_slice()
            .iter()
            .any(|d| normalize_domain(d) == domain)
        {
            return true;
        }
        if r.domain_suffix
            .as_slice()
            .iter()
            .any(|suf| domain_matches_suffix(domain, suf))
        {
            return true;
        }
        if r.domain_keyword
            .as_slice()
            .iter()
            .any(|kw| domain.contains(&kw.to_ascii_lowercase()))
        {
            return true;
        }
        if rule.domain_regexes.iter().any(|rx| rx.is_match(domain)) {
            return true;
        }
        for rs_tag in r.rule_set.as_slice() {
            if let Some(rs) = self.rule_sets.get(rs_tag) {
                if rs.matches_domain(domain) {
                    return true;
                }
            }
        }
        false
    }
}

fn collect_dns_query_types(val: &serde_json::Value, out: &mut Vec<u16>) {
    match val {
        serde_json::Value::Number(num) => {
            if let Some(n) = num.as_u64() {
                out.push((n.min(u16::MAX as u64)) as u16);
            }
        }
        serde_json::Value::String(s) => {
            let token = s.trim().to_ascii_uppercase();
            if token.is_empty() {
                return;
            }
            let code = match token.as_str() {
                "A" => QTYPE_A,
                "NS" => 2,
                "CNAME" => 5,
                "SOA" => 6,
                "PTR" => 12,
                "HINFO" => 13,
                "MX" => 15,
                "TXT" => 16,
                "AAAA" => QTYPE_AAAA,
                "SRV" => 33,
                "NAPTR" => 35,
                "OPT" => 41,
                "DS" => 43,
                "RRSIG" => 46,
                "NSEC" => 47,
                "DNSKEY" => 48,
                "TLSA" => 52,
                "SVCB" => QTYPE_SVCB,
                "HTTPS" => QTYPE_HTTPS,
                "ANY" | "*" => 255,
                "CAA" => 257,
                other => other
                    .strip_prefix("TYPE")
                    .unwrap_or(other)
                    .parse::<u16>()
                    .unwrap_or(u16::MAX),
            };
            out.push(code);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_dns_query_types(item, out);
            }
        }
        _ => {}
    }
}

fn parse_dns_upstream(
    srv: &DnsServerConfig,
    fakeip_range_out: &mut Option<String>,
) -> Result<DnsUpstreamKind> {
    let stype = srv.r#type.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let addr_raw = srv.address.as_deref().unwrap_or("").trim();

    if stype == "fakeip" || addr_raw.eq_ignore_ascii_case("fakeip") {
        if let Some(r) = &srv.inet4_range {
            *fakeip_range_out = Some(r.clone());
        }
        return Ok(DnsUpstreamKind::FakeIp);
    }
    if stype == "local" || addr_raw.eq_ignore_ascii_case("local") {
        return Ok(DnsUpstreamKind::Local);
    }

    if stype == "https" || addr_raw.starts_with("https://") {
        let (host, port, path) = if addr_raw.starts_with("https://") {
            let u = url::Url::parse(addr_raw).context("parse DoH URL")?;
            let h = u.host_str().unwrap_or("223.5.5.5").to_string();
            let p = u.port_or_known_default().unwrap_or(443);
            let pa = if u.path().is_empty() {
                "/dns-query".to_string()
            } else {
                u.path().to_string()
            };
            (h, p, pa)
        } else {
            let h = srv.server.as_deref().unwrap_or("223.5.5.5").to_string();
            let p = srv.server_port.unwrap_or(443);
            let pa = srv
                .path
                .clone()
                .unwrap_or_else(|| "/dns-query".to_string());
            (h, p, pa)
        };
        return Ok(DnsUpstreamKind::Https {
            host,
            port,
            path,
            detour: srv.detour.clone(),
        });
    }

    if stype == "tcp" || addr_raw.starts_with("tcp://") {
        let host_port = if let Some(rest) = addr_raw.strip_prefix("tcp://") {
            if rest.contains(':') {
                TargetAddr::parse_host_port(rest)?
            } else {
                TargetAddr::new(rest, 53)
            }
        } else {
            TargetAddr::new(
                srv.server.as_deref().unwrap_or("1.1.1.1"),
                srv.server_port.unwrap_or(53),
            )
        };
        return Ok(DnsUpstreamKind::Tcp {
            addr: host_port,
            detour: srv.detour.clone(),
        });
    }

    if stype == "udp" || addr_raw.starts_with("udp://") || !addr_raw.is_empty() || srv.server.is_some()
    {
        let host_port = if let Some(rest) = addr_raw.strip_prefix("udp://") {
            if rest.contains(':') {
                TargetAddr::parse_host_port(rest)?
            } else {
                TargetAddr::new(rest, 53)
            }
        } else if !addr_raw.is_empty() {
            if addr_raw.contains(':') {
                TargetAddr::parse_host_port(addr_raw)?
            } else {
                TargetAddr::new(addr_raw, 53)
            }
        } else {
            TargetAddr::new(
                srv.server.as_deref().unwrap_or("223.5.5.5"),
                srv.server_port.unwrap_or(53),
            )
        };
        return Ok(DnsUpstreamKind::Udp {
            addr: host_port,
            detour: srv.detour.clone(),
        });
    }

    Ok(DnsUpstreamKind::Local)
}

async fn resolve_via_system(domain: &str, ipv4_only: bool) -> Result<Vec<IpAddr>> {
    let resolved = tokio::net::lookup_host((domain, 80)).await?;
    let mut out = Vec::new();
    for sa in resolved {
        if ipv4_only && !sa.is_ipv4() {
            continue;
        }
        if !out.contains(&sa.ip()) {
            out.push(sa.ip());
        }
    }
    Ok(out)
}

pub fn normalize_domain(s: &str) -> String {
    s.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let clean_suf = suffix.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
    if clean_suf.is_empty() {
        return false;
    }
    if domain == clean_suf {
        return true;
    }
    domain.len() > clean_suf.len()
        && domain.ends_with(&clean_suf)
        && domain.as_bytes()[domain.len() - clean_suf.len() - 1] == b'.'
}

pub fn process_path_matches(rule_path: &str, exec_path: &str, app_bundle_path: &str) -> bool {
    let rp = rule_path.trim();
    if rp.is_empty() {
        return false;
    }
    if exec_path.eq_ignore_ascii_case(rp) || app_bundle_path.eq_ignore_ascii_case(rp) {
        return true;
    }
    let prefix = if rp.ends_with('/') || rp.ends_with('\\') {
        rp.to_string()
    } else {
        format!("{rp}/")
    };
    exec_path
        .to_ascii_lowercase()
        .starts_with(&prefix.to_ascii_lowercase())
}

// ============================================================================
// RFC 1035 DNS Wire Format Codec
// ============================================================================

pub fn parse_dns_question(pkt: &[u8]) -> Result<DnsQuestion> {
    if pkt.len() < 17 {
        bail!("DNS packet shorter than minimal question");
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        bail!("DNS packet has 0 questions");
    }
    let (qname, mut cur) = read_dns_name(pkt, 12)?;
    if cur + 4 > pkt.len() {
        bail!("DNS question truncated at qtype/qclass");
    }
    let qtype = u16::from_be_bytes([pkt[cur], pkt[cur + 1]]);
    let qclass = u16::from_be_bytes([pkt[cur + 2], pkt[cur + 3]]);
    cur += 4;
    Ok(DnsQuestion {
        tx_id,
        qname,
        qtype,
        qclass,
        question_end_offset: cur,
    })
}

fn read_dns_name(pkt: &[u8], mut cur: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        if cur >= pkt.len() {
            bail!("DNS name unexpected EOF");
        }
        let len = pkt[cur];
        if len == 0 {
            cur += 1;
            if end_pos.is_none() {
                end_pos = Some(cur);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if cur + 1 >= pkt.len() {
                bail!("DNS name compression pointer truncated");
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[cur + 1] as usize);
            if end_pos.is_none() {
                end_pos = Some(cur + 2);
            }
            cur = ptr;
            jumps += 1;
            if jumps > 16 {
                bail!("DNS compression pointer loop");
            }
            continue;
        }
        let llen = (len & 0x3F) as usize;
        cur += 1;
        if cur + llen > pkt.len() {
            bail!("DNS label exceeds packet");
        }
        labels.push(String::from_utf8_lossy(&pkt[cur..cur + llen]).to_string());
        cur += llen;
    }

    Ok((labels.join("."), end_pos.unwrap_or(cur)))
}

pub fn build_dns_query(domain: &str, qtype: u16) -> Vec<u8> {
    let tx_id: u16 = rand::random();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1 standard query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    for label in normalize_domain(domain).split('.') {
        if !label.is_empty() && label.len() < 64 {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0x00);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

pub fn build_dns_empty_rcode(query_pkt: &[u8], q: &DnsQuestion, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(q.question_end_offset);
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    let rd = query_pkt.get(2).copied().unwrap_or(1) & 0x01;
    out.push(0x80 | rd); // QR=1, RD
    out.push(0x80 | (rcode & 0x0F)); // RA=1, RCODE
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query_pkt[12..q.question_end_offset]);
    out
}

pub fn build_dns_response_ips(
    query_pkt: &[u8],
    q: &DnsQuestion,
    ips: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    let matching: Vec<&IpAddr> = ips
        .iter()
        .filter(|ip| {
            (q.qtype == QTYPE_A && ip.is_ipv4()) || (q.qtype == QTYPE_AAAA && ip.is_ipv6())
        })
        .collect();

    let mut out = Vec::with_capacity(q.question_end_offset + matching.len() * 28);
    out.extend_from_slice(&q.tx_id.to_be_bytes());
    let rd = query_pkt.get(2).copied().unwrap_or(1) & 0x01;
    out.push(0x80 | rd);
    out.push(0x80); // RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(matching.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query_pkt[12..q.question_end_offset]);

    for ip in matching {
        out.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&QTYPE_A.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

pub fn parse_dns_answer_ips(resp: &[u8], want_qtype: u16) -> Result<Vec<IpAddr>> {
    if resp.len() < 12 {
        bail!("DNS response shorter than 12-byte header");
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut cur = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(resp, cur)?;
        cur = next + 4;
        if cur > resp.len() {
            bail!("DNS response truncated in question section");
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        if cur >= resp.len() {
            break;
        }
        let (_, next) = read_dns_name(resp, cur)?;
        cur = next;
        if cur + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[cur], resp[cur + 1]]);
        let rdlen = u16::from_be_bytes([resp[cur + 8], resp[cur + 9]]) as usize;
        cur += 10;
        if cur + rdlen > resp.len() {
            break;
        }
        let rdata = &resp[cur..cur + rdlen];
        cur += rdlen;

        if rtype == QTYPE_A && rdlen == 4 && (want_qtype == QTYPE_A || want_qtype == 0) {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            )));
        } else if rtype == QTYPE_AAAA && rdlen == 16 && (want_qtype == QTYPE_AAAA || want_qtype == 0)
        {
            let arr: [u8; 16] = rdata.try_into().unwrap();
            ips.push(IpAddr::V6(Ipv6Addr::from(arr)));
        }
    }
    Ok(ips)
}
