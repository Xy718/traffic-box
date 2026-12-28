use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use anyhow::{Context, Result};
use hkdf::Hkdf;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tb_config::{KernelConfig, RouteRuleConfig};
use tb_dns::{domain_matches_suffix, normalize_domain, process_path_matches, DnsEngine};
use tb_outbound::OutboundManager;
use tb_procmap::ProcessInfo;
use tb_srs::CompiledRuleSet;

#[derive(Debug, Clone, Default)]
pub struct RouteContext {
    pub inbound_tag: String,
    pub auth_user: String,
    pub network: String, // "tcp" | "udp" | "icmp"
    pub source_ip: Option<IpAddr>,
    pub source_port: u16,
    pub dest_host: String,
    pub dest_ip: Option<IpAddr>,
    pub dest_port: u16,
    pub sniffed_protocol: String,
    pub process: Option<ProcessInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    Outbound {
        tag: String,
        rule_summary: String,
        rule_payload: String,
        effective_host: String,
        resolved_ip: Option<IpAddr>,
    },
    Reject {
        rule_summary: String,
    },
    HijackDns,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationStep {
    pub rule_index: usize,
    pub action: String,
    pub matched_detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimulationResult {
    pub effective_host: String,
    pub resolved_ips: Vec<String>,
    pub matched_rule: String,
    pub final_outbound: String,
    pub chains: Vec<String>,
    pub rejected: bool,
    pub steps: Vec<SimulationStep>,
}

struct CompiledRouteRule {
    idx: usize,
    raw: RouteRuleConfig,
    port_ranges: Vec<(u16, u16)>,
    domain_regexes: Vec<Regex>,
    proc_regexes: Vec<Regex>,
    ip_cidrs: Vec<IpNet>,
    src_ip_cidrs: Vec<IpNet>,
}

pub struct Router {
    rules: Vec<CompiledRouteRule>,
    has_protocol_cond: bool,
    final_outbound: String,
    pub rule_sets: Arc<HashMap<String, Arc<CompiledRuleSet>>>,
    pub dns: Arc<DnsEngine>,
    pub outbounds: Arc<OutboundManager>,
}

impl Router {
    pub fn load_rule_sets(cfg: &KernelConfig) -> Result<Arc<HashMap<String, Arc<CompiledRuleSet>>>> {
        let mut map = HashMap::new();
        if let Some(route) = &cfg.route {
            for rs_ref in &route.rule_set {
                if rs_ref.r#type == "local" {
                    if let Some(path) = rs_ref.path.as_deref() {
                        let compiled = CompiledRuleSet::from_file(path)
                            .with_context(|| format!("load .srs rule_set [{}] from {path}", rs_ref.tag))?;
                        map.insert(rs_ref.tag.clone(), Arc::new(compiled));
                    }
                }
            }
        }
        Ok(Arc::new(map))
    }

    pub fn from_kernel_config(
        cfg: &KernelConfig,
        dns: Arc<DnsEngine>,
        outbounds: Arc<OutboundManager>,
        rule_sets: Arc<HashMap<String, Arc<CompiledRuleSet>>>,
    ) -> Result<Arc<Self>> {
        let route_cfg = cfg.route.clone().unwrap_or_default();
        let final_outbound = route_cfg
            .r#final
            .unwrap_or_else(|| outbounds.default_outbound().to_string());

        let mut rules = Vec::with_capacity(route_cfg.rules.len());
        for (idx, r) in route_cfg.rules.into_iter().enumerate() {
            let mut port_ranges = Vec::new();
            for pr in r.port_range.as_slice() {
                if let Some((a, b)) = pr.split_once(':') {
                    let lo = a.trim().parse::<u16>().unwrap_or(0);
                    let hi = b.trim().parse::<u16>().unwrap_or(65535);
                    port_ranges.push((lo.min(hi), lo.max(hi)));
                }
            }
            let domain_regexes = r
                .domain_regex
                .as_slice()
                .iter()
                .filter_map(|s| RegexBuilder::new(s).dfa_size_limit(128 * 1024).build().ok())
                .collect();
            let proc_regexes = r
                .process_path_regex
                .as_slice()
                .iter()
                .filter_map(|s| RegexBuilder::new(s).dfa_size_limit(128 * 1024).build().ok())
                .collect();
            let ip_cidrs = r
                .ip_cidr
                .as_slice()
                .iter()
                .filter_map(|s| s.parse::<IpNet>().ok())
                .collect();
            let src_ip_cidrs = r
                .source_ip_cidr
                .as_slice()
                .iter()
                .filter_map(|s| s.parse::<IpNet>().ok())
                .collect();

            rules.push(CompiledRouteRule {
                idx,
                raw: r,
                port_ranges,
                domain_regexes,
                proc_regexes,
                ip_cidrs,
                src_ip_cidrs,
            });
        }

        let has_protocol_cond = rules.iter().any(|r| !r.raw.protocol.is_empty());

        Ok(Arc::new(Self {
            rules,
            has_protocol_cond,
            final_outbound,
            rule_sets,
            dns,
            outbounds,
        }))
    }

    pub fn has_protocol_rules(&self) -> bool {
        self.has_protocol_cond
    }

    /// Synchronous zero-alloc pre-check on an incoming TUN TCP SYN packet: returns true if the
    /// packet is guaranteed to hit a `reject` / `block` rule before any async `resolve` or process rule.
    pub fn is_syn_fast_rejected(
        &self,
        inbound_tag: &str,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> bool {
        let mut ctx = RouteContext {
            inbound_tag: inbound_tag.to_string(),
            network: "tcp".to_string(),
            source_ip: Some(src_ip),
            source_port: src_port,
            dest_ip: Some(dst_ip),
            dest_port: dst_port,
            ..Default::default()
        };
        self.normalize_and_restore_fakeip(&mut ctx);
        let resolved_ips: Vec<IpAddr> = ctx.dest_ip.into_iter().collect();

        for rule in &self.rules {
            let r = &rule.raw;
            let has_proc = !r.process_name.is_empty()
                || !r.process_path.is_empty()
                || !rule.proc_regexes.is_empty();
            if has_proc || !r.protocol.is_empty() {
                // Process or sniffed-protocol rule could potentially match earlier -> cannot fast-reject without full check
                if self.rule_could_match_l4(rule, inbound_tag, dst_port) {
                    return false;
                }
                continue;
            }
            let action = r.action.as_deref().unwrap_or("route");
            if action == "resolve" {
                return false;
            }
            let needs_host = !r.domain.is_empty()
                || !r.domain_suffix.is_empty()
                || !r.domain_keyword.is_empty()
                || !rule.domain_regexes.is_empty()
                || !r.rule_set.is_empty();
            if needs_host && ctx.dest_host.is_empty() && resolved_ips.is_empty() {
                return false;
            }
            if self.matches_rule(rule, &ctx, &resolved_ips).is_some() {
                match action {
                    "sniff" => continue,
                    "reject" => return true,
                    "hijack-dns" => return false,
                    _ => return r.outbound.as_deref() == Some("block"),
                }
            } else if needs_host && ctx.dest_host.is_empty() {
                // Unknown raw IP might match a domain rule after TLS SNI sniffing
                return false;
            }
        }
        false
    }

    fn rule_could_match_l4(&self, rule: &CompiledRouteRule, inbound_tag: &str, dst_port: u16) -> bool {
        let r = &rule.raw;
        if !r.inbound.is_empty() && !r.inbound.as_slice().iter().any(|ib| ib == inbound_tag) {
            return false;
        }
        if !r.network.is_empty()
            && !r
                .network
                .as_slice()
                .iter()
                .any(|n| n.eq_ignore_ascii_case("tcp"))
        {
            return false;
        }
        if !r.port.is_empty() || !rule.port_ranges.is_empty() {
            let ok = r.port.as_slice().contains(&dst_port)
                || rule
                    .port_ranges
                    .iter()
                    .any(|&(lo, hi)| dst_port >= lo && dst_port <= hi);
            if !ok {
                return false;
            }
        }
        true
    }

    pub async fn route(&self, ctx: &mut RouteContext) -> RouteDecision {
        self.normalize_and_restore_fakeip(ctx);
        let mut resolved_ips: Vec<IpAddr> = ctx.dest_ip.into_iter().collect();

        for rule in &self.rules {
            if let Some(detail) = self.matches_rule(rule, ctx, &resolved_ips) {
                match rule.raw.action.as_deref().unwrap_or("route") {
                    "sniff" => {
                        continue;
                    }
                    "hijack-dns" => {
                        return RouteDecision::HijackDns;
                    }
                    "reject" => {
                        return RouteDecision::Reject {
                            rule_summary: format!("rule[{}] ({detail})", rule.idx),
                        };
                    }
                    "resolve" => {
                        if resolved_ips.is_empty() && !ctx.dest_host.is_empty() {
                            if let Ok(ips) = self
                                .dns
                                .resolve_real_ips(&ctx.dest_host, rule.raw.server.as_deref())
                                .await
                            {
                                if let Some(&first) = ips.first() {
                                    ctx.dest_ip = Some(first);
                                }
                                resolved_ips = ips;
                            }
                        }
                        continue;
                    }
                    _ => {
                        if let Some(ob_tag) = rule.raw.outbound.as_deref() {
                            if ob_tag == "block" {
                                return RouteDecision::Reject {
                                    rule_summary: format!("rule[{}] ({detail})", rule.idx),
                                };
                            }
                            return RouteDecision::Outbound {
                                tag: ob_tag.to_string(),
                                rule_summary: format!("rule[{}]", rule.idx),
                                rule_payload: detail,
                                effective_host: self.effective_target_host(ctx),
                                resolved_ip: ctx.dest_ip,
                            };
                        }
                    }
                }
            }
        }

        RouteDecision::Outbound {
            tag: self.final_outbound.clone(),
            rule_summary: "final".to_string(),
            rule_payload: self.final_outbound.clone(),
            effective_host: self.effective_target_host(ctx),
            resolved_ip: ctx.dest_ip,
        }
    }

    pub async fn simulate(&self, mut ctx: RouteContext) -> SimulationResult {
        self.normalize_and_restore_fakeip(&mut ctx);
        let mut resolved_ips: Vec<IpAddr> = ctx.dest_ip.into_iter().collect();
        let mut steps = Vec::new();

        for rule in &self.rules {
            if let Some(detail) = self.matches_rule(rule, &ctx, &resolved_ips) {
                let action = rule.raw.action.as_deref().unwrap_or("route");
                match action {
                    "sniff" => {
                        steps.push(SimulationStep {
                            rule_index: rule.idx,
                            action: "sniff".to_string(),
                            matched_detail: detail,
                        });
                    }
                    "hijack-dns" => {
                        steps.push(SimulationStep {
                            rule_index: rule.idx,
                            action: "hijack-dns".to_string(),
                            matched_detail: detail,
                        });
                        return SimulationResult {
                            effective_host: self.effective_target_host(&ctx),
                            resolved_ips: resolved_ips.iter().map(|i| i.to_string()).collect(),
                            matched_rule: format!("rule[{}] hijack-dns", rule.idx),
                            final_outbound: "dns-engine".to_string(),
                            chains: vec!["dns-engine".to_string()],
                            rejected: false,
                            steps,
                        };
                    }
                    "reject" => {
                        steps.push(SimulationStep {
                            rule_index: rule.idx,
                            action: "reject".to_string(),
                            matched_detail: detail.clone(),
                        });
                        return SimulationResult {
                            effective_host: self.effective_target_host(&ctx),
                            resolved_ips: resolved_ips.iter().map(|i| i.to_string()).collect(),
                            matched_rule: format!("rule[{}] ({detail})", rule.idx),
                            final_outbound: "reject".to_string(),
                            chains: vec!["reject".to_string()],
                            rejected: true,
                            steps,
                        };
                    }
                    "resolve" => {
                        if resolved_ips.is_empty() && !ctx.dest_host.is_empty() {
                            if let Ok(ips) = self
                                .dns
                                .resolve_real_ips(&ctx.dest_host, rule.raw.server.as_deref())
                                .await
                            {
                                if let Some(&first) = ips.first() {
                                    ctx.dest_ip = Some(first);
                                }
                                resolved_ips = ips;
                            }
                        }
                        steps.push(SimulationStep {
                            rule_index: rule.idx,
                            action: "resolve".to_string(),
                            matched_detail: format!(
                                "{detail} -> {:?}",
                                resolved_ips.iter().map(|i| i.to_string()).collect::<Vec<_>>()
                            ),
                        });
                    }
                    _ => {
                        if let Some(ob_tag) = rule.raw.outbound.as_deref() {
                            let chains = self.preview_outbound_chains(ob_tag);
                            steps.push(SimulationStep {
                                rule_index: rule.idx,
                                action: format!("route -> {ob_tag}"),
                                matched_detail: detail.clone(),
                            });
                            return SimulationResult {
                                effective_host: self.effective_target_host(&ctx),
                                resolved_ips: resolved_ips.iter().map(|i| i.to_string()).collect(),
                                matched_rule: format!("rule[{}] ({detail})", rule.idx),
                                final_outbound: ob_tag.to_string(),
                                chains,
                                rejected: ob_tag == "block",
                                steps,
                            };
                        }
                    }
                }
            }
        }

        let chains = self.preview_outbound_chains(&self.final_outbound);
        SimulationResult {
            effective_host: self.effective_target_host(&ctx),
            resolved_ips: resolved_ips.iter().map(|i| i.to_string()).collect(),
            matched_rule: "final".to_string(),
            final_outbound: self.final_outbound.clone(),
            chains,
            rejected: false,
            steps,
        }
    }

    fn preview_outbound_chains(&self, start_tag: &str) -> Vec<String> {
        let mut visited = Vec::new();
        let mut cur = start_tag.to_string();
        while let Some(grp) = self.outbounds.selectors.get(&cur) {
            visited.push(cur.clone());
            if visited.len() > 16 {
                break;
            }
            cur = grp.selected.load().as_ref().clone();
        }
        let mut chains = vec![cur];
        for g in visited.into_iter().rev() {
            chains.push(g);
        }
        chains
    }

    fn normalize_and_restore_fakeip(&self, ctx: &mut RouteContext) {
        if ctx.dest_ip.is_none() && !ctx.dest_host.is_empty() {
            if let Ok(ip) = ctx.dest_host.parse::<IpAddr>() {
                ctx.dest_ip = Some(ip);
            }
        }
        if let Some(ip) = ctx.dest_ip {
            if self.dns.fakeip.is_fake_ip(ip) {
                if let Some(real_dom) = self.dns.fakeip.lookup_domain(ip) {
                    ctx.dest_host = real_dom;
                    ctx.dest_ip = None;
                } else if !ctx.dest_host.is_empty() && ctx.dest_host.parse::<IpAddr>().is_err() {
                    // Sniffed domain replaces unknown/expired Fake-IP
                    ctx.dest_ip = None;
                }
            } else if ctx.dest_host == ip.to_string() {
                ctx.dest_host.clear();
            }
        }
        if !ctx.dest_host.is_empty() {
            ctx.dest_host = normalize_domain(&ctx.dest_host);
        }
    }

    fn effective_target_host(&self, ctx: &RouteContext) -> String {
        if !ctx.dest_host.is_empty() {
            ctx.dest_host.clone()
        } else if let Some(ip) = ctx.dest_ip {
            ip.to_string()
        } else {
            String::new()
        }
    }

    fn matches_rule(
        &self,
        rule: &CompiledRouteRule,
        ctx: &RouteContext,
        resolved_ips: &[IpAddr],
    ) -> Option<String> {
        let mut hit = self.matches_rule_raw(rule, ctx, resolved_ips);
        if rule.raw.invert {
            hit = match hit {
                Some(_) => None,
                None => Some("inverted".to_string()),
            };
        }
        hit
    }

    fn matches_rule_raw(
        &self,
        rule: &CompiledRouteRule,
        ctx: &RouteContext,
        resolved_ips: &[IpAddr],
    ) -> Option<String> {
        let r = &rule.raw;
        let mut reasons = Vec::new();

        if !r.inbound.is_empty() {
            if !r
                .inbound
                .as_slice()
                .iter()
                .any(|ib| ib == &ctx.inbound_tag)
            {
                return None;
            }
            reasons.push(format!("inbound={}", ctx.inbound_tag));
        }

        if !r.auth_user.is_empty() {
            if !r
                .auth_user
                .as_slice()
                .iter()
                .any(|u| u == &ctx.auth_user)
            {
                return None;
            }
            reasons.push(format!("auth_user={}", ctx.auth_user));
        }

        if !r.network.is_empty() {
            if !r
                .network
                .as_slice()
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&ctx.network))
            {
                return None;
            }
            reasons.push(format!("network={}", ctx.network));
        }

        if !r.protocol.is_empty() {
            if !r
                .protocol
                .as_slice()
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&ctx.sniffed_protocol))
            {
                return None;
            }
            reasons.push(format!("protocol={}", ctx.sniffed_protocol));
        }

        if !r.port.is_empty() || !rule.port_ranges.is_empty() {
            let port_ok = r.port.as_slice().contains(&ctx.dest_port)
                || rule
                    .port_ranges
                    .iter()
                    .any(|&(lo, hi)| ctx.dest_port >= lo && ctx.dest_port <= hi);
            if !port_ok {
                return None;
            }
            reasons.push(format!("port={}", ctx.dest_port));
        }

        // Process conditions (OR across process_name / process_path / process_path_regex if multiple specified in same rule)
        let has_proc_cond = !r.process_name.is_empty()
            || !r.process_path.is_empty()
            || !rule.proc_regexes.is_empty();
        if has_proc_cond {
            let Some(proc_info) = &ctx.process else {
                return None;
            };
            let name_hit = r
                .process_name
                .as_slice()
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&proc_info.process_name));
            let path_hit = r.process_path.as_slice().iter().any(|p| {
                process_path_matches(p, &proc_info.exec_path, &proc_info.app_bundle_path)
            });
            let rx_hit = rule.proc_regexes.iter().any(|rx| {
                rx.is_match(&proc_info.exec_path)
                    || (!proc_info.app_bundle_path.is_empty()
                        && rx.is_match(&proc_info.app_bundle_path))
            });
            if !name_hit && !path_hit && !rx_hit {
                return None;
            }
            reasons.push(format!("process={}", proc_info.process_name));
        }

        if !rule.src_ip_cidrs.is_empty() {
            let sip = ctx.source_ip?;
            if !rule.src_ip_cidrs.iter().any(|net| net.contains(&sip)) {
                return None;
            }
            reasons.push(format!("src_ip={sip}"));
        }

        if r.ip_is_private {
            if resolved_ips.is_empty() || !resolved_ips.iter().any(|&ip| is_private_or_reserved_ip(ip))
            {
                return None;
            }
            reasons.push("ip_is_private".to_string());
        }

        // Domain / IP / RuleSet matching (within a single DefaultRule, domain_*, ip_cidr, and rule_set are OR'ed per sing-box semantics)
        let has_addr_cond = !r.domain.is_empty()
            || !r.domain_suffix.is_empty()
            || !r.domain_keyword.is_empty()
            || !rule.domain_regexes.is_empty()
            || !rule.ip_cidrs.is_empty()
            || !r.rule_set.is_empty();

        if has_addr_cond {
            let mut matched_item: Option<String> = None;
            let host = &ctx.dest_host;

            if !host.is_empty() {
                if let Some(d) = r
                    .domain
                    .as_slice()
                    .iter()
                    .find(|d| normalize_domain(d) == *host)
                {
                    matched_item = Some(format!("domain={d}"));
                }
                if matched_item.is_none() {
                    if let Some(s) = r
                        .domain_suffix
                        .as_slice()
                        .iter()
                        .find(|s| domain_matches_suffix(host, s))
                    {
                        matched_item = Some(format!("domain_suffix={s}"));
                    }
                }
                if matched_item.is_none() {
                    if let Some(kw) = r
                        .domain_keyword
                        .as_slice()
                        .iter()
                        .find(|k| host.contains(&k.to_ascii_lowercase()))
                    {
                        matched_item = Some(format!("domain_keyword={kw}"));
                    }
                }
                if matched_item.is_none()
                    && rule.domain_regexes.iter().any(|rx| rx.is_match(host)) {
                        matched_item = Some(format!("domain_regex({host})"));
                    }
            }

            if matched_item.is_none() && !rule.ip_cidrs.is_empty() {
                for ip in resolved_ips {
                    if let Some(net) = rule.ip_cidrs.iter().find(|n| n.contains(ip)) {
                        matched_item = Some(format!("ip_cidr={net}"));
                        break;
                    }
                }
            }

            if matched_item.is_none() && !r.rule_set.is_empty() {
                for rs_tag in r.rule_set.as_slice() {
                    if let Some(rs) = self.rule_sets.get(rs_tag) {
                        let dom_hit = !host.is_empty() && rs.matches_domain(host);
                        let ip_hit = resolved_ips.iter().any(|&ip| rs.matches_ip(ip));
                        if dom_hit || ip_hit {
                            matched_item = Some(format!("rule_set={rs_tag}"));
                            break;
                        }
                    }
                }
            }

            let item = matched_item?;
            reasons.push(item);
        }

        if reasons.is_empty() {
            Some("match_all".to_string())
        } else {
            Some(reasons.join(","))
        }
    }
}

pub fn is_private_or_reserved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                // RFC 6598 Carrier-Grade NAT / Tailscale / WireGuard VPN 100.64.0.0/10
                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                // RFC 5737 TEST-NET-2 198.51.100.0/24 (TUN interface subnet)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

// ============================================================================
// Zero-Alloc First-Packet Protocol Sniffer (TLS SNI, HTTP Host, QUIC v1 Initial SNI)
// ============================================================================

#[derive(Debug, Clone)]
pub struct SniffResult {
    pub protocol: &'static str,
    pub domain: String,
}

pub fn sniff_tcp_payload(buf: &[u8]) -> Option<SniffResult> {
    if let Some(dom) = sniff_tls_client_hello_sni(buf) {
        return Some(SniffResult {
            protocol: "tls",
            domain: dom,
        });
    }
    if let Some(dom) = sniff_http_host(buf) {
        return Some(SniffResult {
            protocol: "http",
            domain: dom,
        });
    }
    None
}

pub fn sniff_udp_payload(buf: &[u8]) -> Option<SniffResult> {
    if let Some(dom) = sniff_quic_initial_sni(buf) {
        return Some(SniffResult {
            protocol: "quic",
            domain: dom,
        });
    }
    None
}

pub fn sniff_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    // Allow either full TLS record `[0x16, 0x03, 0x01..0x04, len_hi, len_lo, 0x01, ...]`
    // or raw TLS Handshake message `[0x01, u24_len, 0x03, 0x03, ...]` (inside QUIC CRYPTO frame!)
    let hs = if buf.len() > 9 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01 {
        &buf[5..]
    } else if buf.len() > 42 && buf[0] == 0x01 && buf[4] == 0x03 {
        buf
    } else {
        return None;
    };

    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + hs_len).min(hs.len());
    if end < 43 {
        return None;
    }
    let sid_len = hs[38] as usize;
    let mut cur = 39 + sid_len;
    if cur + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[cur], hs[cur + 1]]) as usize;
    cur += 2 + cs_len;
    if cur + 1 > end {
        return None;
    }
    let comp_len = hs[cur] as usize;
    cur += 1 + comp_len;
    if cur + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[cur], hs[cur + 1]]) as usize;
    cur += 2;
    let ext_end = (cur + ext_total).min(end);

    while cur + 4 <= ext_end {
        let etype = u16::from_be_bytes([hs[cur], hs[cur + 1]]);
        let elen = u16::from_be_bytes([hs[cur + 2], hs[cur + 3]]) as usize;
        cur += 4;
        if cur + elen > ext_end {
            break;
        }
        let edata = &hs[cur..cur + elen];
        cur += elen;

        if etype == 0x0000 && edata.len() >= 5 {
            let mut scur = 2usize;
            while scur + 3 <= edata.len() {
                let ntype = edata[scur];
                let nlen = u16::from_be_bytes([edata[scur + 1], edata[scur + 2]]) as usize;
                scur += 3;
                if scur + nlen > edata.len() {
                    break;
                }
                if ntype == 0x00 {
                    if let Ok(s) = std::str::from_utf8(&edata[scur..scur + nlen]) {
                        let clean = normalize_domain(s);
                        if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                            return Some(clean);
                        }
                    }
                }
                scur += nlen;
            }
        }
    }
    None
}

pub fn sniff_http_host(buf: &[u8]) -> Option<String> {
    if buf.len() < 16 {
        return None;
    }
    const METHODS: [&[u8]; 7] = [
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let slice = &buf[..buf.len().min(4096)];
    let text = std::str::from_utf8(slice).ok()?;
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw_host = v.trim();
                let host = if let Some(stripped) = raw_host.strip_prefix('[') {
                    stripped.split(']').next().unwrap_or(raw_host)
                } else {
                    raw_host.split(':').next().unwrap_or(raw_host)
                };
                let clean = normalize_domain(host);
                if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                    return Some(clean);
                }
            }
        }
    }
    None
}

/// RFC 9001 QUIC v1 Initial Packet Decryptor & TLS 1.3 ClientHello SNI Extractor!
pub fn sniff_quic_initial_sni(pkt: &[u8]) -> Option<String> {
    // Long header: `(pkt[0] & 0xC0) == 0xC0`, Initial type for QUIC v1: `(pkt[0] & 0x30) == 0x00`
    if pkt.len() < 64 || (pkt[0] & 0xF0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if version != 0x0000_0001 {
        return None;
    }
    let dcid_len = pkt[5] as usize;
    let mut cur = 6 + dcid_len;
    if cur >= pkt.len() {
        return None;
    }
    let dcid = &pkt[6..cur];
    let scid_len = pkt[cur] as usize;
    cur += 1 + scid_len;
    if cur >= pkt.len() {
        return None;
    }
    let token_len = read_qvarint(pkt, &mut cur)? as usize;
    cur += token_len;
    let payload_plus_pn_len = read_qvarint(pkt, &mut cur)? as usize;
    let pn_offset = cur;
    if pn_offset + 20 > pkt.len() || pn_offset + payload_plus_pn_len > pkt.len() {
        return None;
    }

    // RFC 9001 Section 5.2 QUIC v1 initial salt
    const QUIC_V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let hk_init = Hkdf::<Sha256>::new(Some(&QUIC_V1_SALT), dcid);
    let client_in = quic_hkdf_label(&hk_init, b"client in", 32);
    let hk_client = Hkdf::<Sha256>::from_prk(&client_in).ok()?;
    let key = quic_hkdf_label(&hk_client, b"quic key", 16);
    let iv = quic_hkdf_label(&hk_client, b"quic iv", 12);
    let hp = quic_hkdf_label(&hk_client, b"quic hp", 16);

    // Header protection sample starts 4 bytes after `pn_offset`
    let sample = &pkt[pn_offset + 4..pn_offset + 20];
    let mut mask_block = aes::Block::clone_from_slice(sample);
    Aes128::new_from_slice(&hp)
        .ok()?
        .encrypt_block(&mut mask_block);

    let mut hdr_copy = pkt[..pn_offset + 4].to_vec();
    hdr_copy[0] ^= mask_block[0] & 0x0f;
    let pn_len = ((hdr_copy[0] & 0x03) as usize) + 1;
    hdr_copy.truncate(pn_offset + pn_len);
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        hdr_copy[pn_offset + i] ^= mask_block[1 + i];
        pn = (pn << 8) | (hdr_copy[pn_offset + i] as u64);
    }

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }

    let ct_start = pn_offset + pn_len;
    let ct_end = pn_offset + payload_plus_pn_len;
    if ct_start + 16 > ct_end {
        return None;
    }
    let plain = Aes128Gcm::new_from_slice(&key)
        .ok()?
        .decrypt(
            AesNonce::from_slice(&nonce),
            Payload {
                msg: &pkt[ct_start..ct_end],
                aad: &hdr_copy,
            },
        )
        .ok()?;

    // Walk QUIC frames in `plain` to reassemble CRYPTO (0x06) stream starting at offset 0
    let mut fcur = 0usize;
    let mut crypto_buf = vec![0u8; 2048];
    let mut max_crypto_end = 0usize;
    while fcur < plain.len() {
        match plain[fcur] {
            0x00 | 0x01 => {
                // PADDING / PING
                fcur += 1;
            }
            0x06 => {
                // CRYPTO frame: [0x06, varint(offset), varint(length), data...]
                fcur += 1;
                let off = read_qvarint(&plain, &mut fcur)? as usize;
                let clen = read_qvarint(&plain, &mut fcur)? as usize;
                if fcur + clen > plain.len() {
                    break;
                }
                if off < crypto_buf.len() {
                    let copy_end = (off + clen).min(crypto_buf.len());
                    crypto_buf[off..copy_end]
                        .copy_from_slice(&plain[fcur..fcur + (copy_end - off)]);
                    max_crypto_end = max_crypto_end.max(copy_end);
                }
                fcur += clen;
            }
            _ => break,
        }
    }
    if max_crypto_end > 42 {
        sniff_tls_client_hello_sni(&crypto_buf[..max_crypto_end])
    } else {
        None
    }
}

fn quic_hkdf_label(hk: &Hkdf<Sha256>, label: &[u8], out_len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = vec![0u8; out_len];
    let _ = hk.expand(&info, &mut out);
    out
}

fn read_qvarint(buf: &[u8], cur: &mut usize) -> Option<u64> {
    if *cur >= buf.len() {
        return None;
    }
    let b0 = buf[*cur];
    let len = 1usize << (b0 >> 6);
    if *cur + len > buf.len() {
        return None;
    }
    let mut val = (b0 & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | (buf[*cur + i] as u64);
    }
    *cur += len;
    Some(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn detects_private_and_cgnat_ips() {
        assert!(is_private_or_reserved_ip("192.168.1.5".parse().unwrap()));
        assert!(is_private_or_reserved_ip("100.64.10.2".parse().unwrap()));
        assert!(is_private_or_reserved_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_private_or_reserved_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_private_or_reserved_ip(
            Ipv4Addr::new(8, 8, 8, 8).into()
        ));
    }
}
