use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// Flexible deserializer accepting either a single `T` or `[T]`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct OneOrMany<T>(pub Vec<T>);

impl<T> OneOrMany<T> {
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for OneOrMany<T> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OneOrManyVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for OneOrManyVisitor<T> {
            type Value = OneOrMany<T>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("null, a single value, or an array of values")
            }

            fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(OneOrMany(Vec::new()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(OneOrMany(Vec::new()))
            }

            fn visit_some<D2>(self, deserializer: D2) -> std::result::Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                deserializer.deserialize_any(self)
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(elem) = seq.next_element::<T>()? {
                    out.push(elem);
                }
                Ok(OneOrMany(out))
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::BoolDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::I64Deserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_i128<E: serde::de::Error>(
                self,
                v: i128,
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::I128Deserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::U64Deserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_u128<E: serde::de::Error>(
                self,
                v: u128,
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::U128Deserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::F64Deserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::StrDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::BorrowedStrDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::StringDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::BytesDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_borrowed_bytes<E: serde::de::Error>(
                self,
                v: &'de [u8],
            ) -> std::result::Result<Self::Value, E> {
                T::deserialize(serde::de::value::BorrowedBytesDeserializer::new(v))
                    .map(|item| OneOrMany(vec![item]))
            }

            fn visit_byte_buf<E: serde::de::Error>(
                self,
                v: Vec<u8>,
            ) -> std::result::Result<Self::Value, E> {
                self.visit_bytes(&v)
            }

            fn visit_map<A>(self, map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(|item| OneOrMany(vec![item]))
            }
        }

        deserializer.deserialize_any(OneOrManyVisitor(std::marker::PhantomData))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KernelConfig {
    #[serde(default)]
    pub log: Option<LogConfig>,
    #[serde(default)]
    pub dns: Option<DnsConfig>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub route: Option<RouteConfig>,
    #[serde(default)]
    pub experimental: Option<ExperimentalConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LogConfig {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub timestamp: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default)]
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    #[serde(default)]
    pub r#final: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub independent_cache: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsServerConfig {
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub inet4_range: Option<String>,
    #[serde(default)]
    pub inet6_range: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsRuleConfig {
    #[serde(default)]
    pub inbound: OneOrMany<String>,
    #[serde(default)]
    pub query_type: OneOrMany<Value>,
    #[serde(default)]
    pub domain: OneOrMany<String>,
    #[serde(default)]
    pub domain_suffix: OneOrMany<String>,
    #[serde(default)]
    pub domain_keyword: OneOrMany<String>,
    #[serde(default)]
    pub domain_regex: OneOrMany<String>,
    #[serde(default)]
    pub rule_set: OneOrMany<String>,
    #[serde(default)]
    pub process_name: OneOrMany<String>,
    #[serde(default)]
    pub process_path: OneOrMany<String>,
    #[serde(default)]
    pub process_path_regex: OneOrMany<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub rcode: Option<String>,
    #[serde(default)]
    pub disable_cache: bool,
    #[serde(default)]
    pub invert: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthUser {
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InboundConfig {
    pub r#type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub users: Vec<AuthUser>,
    // TUN-specific options
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub address: OneOrMany<String>,
    #[serde(default)]
    pub inet4_address: OneOrMany<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub auto_route: bool,
    #[serde(default)]
    pub strict_route: bool,
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub route_address: OneOrMany<String>,
    #[serde(default)]
    pub route_exclude_address: OneOrMany<String>,
    #[serde(default)]
    pub sniff: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OutboundConfig {
    pub r#type: String,
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub server_port: Option<u16>,
    #[serde(default)]
    pub server_ports: OneOrMany<String>,
    #[serde(default)]
    pub hop_interval: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub security: Option<String>,
    #[serde(default)]
    pub alter_id: Option<u16>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub up_mbps: Option<u32>,
    #[serde(default)]
    pub down_mbps: Option<u32>,
    #[serde(default)]
    pub obfs: Option<ObfsConfig>,
    #[serde(default)]
    pub congestion_control: Option<String>,
    #[serde(default)]
    pub udp_relay_mode: Option<String>,
    #[serde(default)]
    pub zero_rtt_handshake: bool,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub transport: Option<TransportConfig>,
    #[serde(default)]
    pub detour: Option<String>,
    #[serde(default)]
    pub bind_interface: Option<String>,
    #[serde(default)]
    pub inet4_bind_address: Option<String>,
    // Selector / URLTest fields
    #[serde(default)]
    pub outbounds: Vec<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<String>,
    #[serde(default)]
    pub tolerance: Option<u32>,
    #[serde(default)]
    pub idle_timeout: Option<String>,
    #[serde(default)]
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ObfsConfig {
    #[serde(default)]
    pub r#type: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub disable_sni: bool,
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub alpn: OneOrMany<String>,
    #[serde(default)]
    pub utls: Option<UtlsConfig>,
    #[serde(default)]
    pub reality: Option<RealityConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UtlsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RealityConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub short_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TransportConfig {
    pub r#type: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, OneOrMany<String>>,
    #[serde(default)]
    pub host: OneOrMany<String>,
    #[serde(default)]
    pub service_name: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRuleConfig>,
    #[serde(default)]
    pub rule_set: Vec<RuleSetRefConfig>,
    #[serde(default)]
    pub r#final: Option<String>,
    #[serde(default)]
    pub auto_detect_interface: bool,
    #[serde(default)]
    pub default_interface: Option<String>,
    #[serde(default)]
    pub default_domain_resolver: Option<Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleSetRefConfig {
    pub tag: String,
    pub r#type: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRuleConfig {
    #[serde(default)]
    pub inbound: OneOrMany<String>,
    #[serde(default)]
    pub auth_user: OneOrMany<String>,
    #[serde(default)]
    pub network: OneOrMany<String>,
    #[serde(default)]
    pub protocol: OneOrMany<String>,
    #[serde(default)]
    pub port: OneOrMany<u16>,
    #[serde(default)]
    pub port_range: OneOrMany<String>,
    #[serde(default)]
    pub domain: OneOrMany<String>,
    #[serde(default)]
    pub domain_suffix: OneOrMany<String>,
    #[serde(default)]
    pub domain_keyword: OneOrMany<String>,
    #[serde(default)]
    pub domain_regex: OneOrMany<String>,
    #[serde(default)]
    pub ip_cidr: OneOrMany<String>,
    #[serde(default)]
    pub source_ip_cidr: OneOrMany<String>,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default)]
    pub rule_set: OneOrMany<String>,
    #[serde(default)]
    pub process_name: OneOrMany<String>,
    #[serde(default)]
    pub process_path: OneOrMany<String>,
    #[serde(default)]
    pub process_path_regex: OneOrMany<String>,
    #[serde(default)]
    pub outbound: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub server: Option<String>,
    #[serde(default)]
    pub strategy: Option<String>,
    #[serde(default)]
    pub invert: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExperimentalConfig {
    #[serde(default)]
    pub clash_api: Option<ClashApiConfig>,
    #[serde(default)]
    pub cache_file: Option<CacheFileConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClashApiConfig {
    #[serde(default)]
    pub external_controller: Option<String>,
    #[serde(default)]
    pub secret: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CacheFileConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub store_fakeip: bool,
}

impl KernelConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let raw = fs::read_to_string(p)
            .with_context(|| format!("failed to read config file {}", p.display()))?;
        Self::from_json_str(&raw)
    }

    pub fn from_json_str(raw: &str) -> Result<Self> {
        let cfg: Self = serde_json::from_str(raw).context("decode JSON configuration")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        let mut outbound_tags = HashSet::new();
        for (idx, ob) in self.outbounds.iter().enumerate() {
            let tag = if ob.tag.trim().is_empty() {
                format!("outbound[{idx}]")
            } else {
                let t = ob.tag.trim().to_string();
                if !outbound_tags.insert(t.clone()) {
                    bail!("duplicate outbound tag: {t}");
                }
                t
            };

            match ob.r#type.as_str() {
                "direct" | "block" | "dns" => {}
                "selector" | "urltest" => {
                    if ob.outbounds.is_empty() {
                        bail!("initialize {tag}: missing outbounds in {}", ob.r#type);
                    }
                }
                "socks" | "http" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                }
                "shadowsocks" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    if ob.method.as_deref().unwrap_or("").trim().is_empty() {
                        bail!("initialize {tag}: missing shadowsocks method");
                    }
                }
                "trojan" | "anytls" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    if ob.password.as_deref().unwrap_or("").is_empty() {
                        bail!("initialize {tag}: missing {} password", ob.r#type);
                    }
                }
                "vmess" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    let u = ob.uuid.as_deref().unwrap_or("").trim();
                    uuid::Uuid::parse_str(u)
                        .with_context(|| format!("initialize {tag}: invalid vmess uuid"))?;
                }
                "vless" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    let u = ob.uuid.as_deref().unwrap_or("").trim();
                    uuid::Uuid::parse_str(u)
                        .with_context(|| format!("initialize {tag}: invalid vless uuid"))?;
                    if let Some(flow) = ob.flow.as_deref() {
                        if !flow.is_empty() && flow != "xtls-rprx-vision" {
                            bail!("initialize outbound[{idx}]: unsupported flow: {flow}");
                        }
                    }
                }
                "hysteria2" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    for sp in ob.server_ports.as_slice() {
                        if !sp.contains(':') {
                            bail!("initialize {tag}: invalid hysteria2 server_ports range '{sp}' (expected min:max)");
                        }
                    }
                }
                "tuic" => {
                    validate_server_port(&tag, &ob.server, ob.server_port)?;
                    let u = ob.uuid.as_deref().unwrap_or("").trim();
                    uuid::Uuid::parse_str(u)
                        .with_context(|| format!("initialize {tag}: invalid tuic uuid"))?;
                }
                other => bail!("initialize outbound[{idx}]: unsupported outbound type: {other}"),
            }

            if let Some(tls) = &ob.tls {
                if tls.enabled {
                    if let Some(reality) = &tls.reality {
                        if reality.enabled {
                            let utls_ok = tls.utls.as_ref().map(|u| u.enabled).unwrap_or(false);
                            if !utls_ok {
                                bail!("initialize outbound[{idx}]: uTLS is required by reality client");
                            }
                            if reality.public_key.trim().is_empty() {
                                bail!("initialize outbound[{idx}]: missing reality public_key");
                            }
                            if let Some(sid) = reality.short_id.as_deref() {
                                if !sid.is_empty() {
                                    let decoded = hex::decode(sid).map_err(|e| {
                                        anyhow::anyhow!("initialize outbound[{idx}]: decode short_id: {e}")
                                    })?;
                                    if decoded.len() > 8 {
                                        bail!("initialize outbound[{idx}]: reality short_id exceeds 8 bytes");
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Verify selector/urltest & detour references and cycle freedom
        let mut detour_map: HashMap<&str, &str> = HashMap::new();
        for ob in &self.outbounds {
            if matches!(ob.r#type.as_str(), "selector" | "urltest") {
                for target in &ob.outbounds {
                    if !outbound_tags.contains(target) {
                        bail!("outbound [{}] references unknown outbound [{}]", ob.tag, target);
                    }
                }
                if let Some(def) = ob.default.as_deref() {
                    if !def.is_empty() && !outbound_tags.contains(def) {
                        bail!("selector [{}] default [{}] not found", ob.tag, def);
                    }
                }
            }
            if let Some(dt) = ob.detour.as_deref() {
                if !dt.is_empty() {
                    if !outbound_tags.contains(dt) {
                        bail!("outbound [{}] detour [{}] not found", ob.tag, dt);
                    }
                    if !ob.tag.is_empty() {
                        detour_map.insert(ob.tag.as_str(), dt);
                    }
                }
            }
        }
        for start in detour_map.keys() {
            let mut cur = *start;
            let mut depth = 0usize;
            while let Some(next) = detour_map.get(cur) {
                depth += 1;
                if *next == *start || depth > 16 {
                    bail!("circular outbound detour detected starting at [{start}]");
                }
                cur = *next;
            }
        }

        // Validate inbounds
        let mut inbound_tags = HashSet::new();
        for (idx, ib) in self.inbounds.iter().enumerate() {
            if !ib.tag.trim().is_empty() && !inbound_tags.insert(ib.tag.trim().to_string()) {
                bail!("duplicate inbound tag: {}", ib.tag);
            }
            match ib.r#type.as_str() {
                "mixed" | "socks" | "http" => {
                    if ib.listen_port.unwrap_or(0) == 0 {
                        bail!("initialize inbound[{idx}]: listen_port must be > 0");
                    }
                }
                "tun" => {}
                other => bail!("initialize inbound[{idx}]: unsupported inbound type: {other}"),
            }
        }

        // Validate regexes & CIDRs in route rules
        if let Some(route) = &self.route {
            let mut ruleset_tags = HashSet::new();
            for rs in &route.rule_set {
                ruleset_tags.insert(rs.tag.clone());
                if rs.r#type == "local" {
                    if let Some(p) = rs.path.as_deref() {
                        if !Path::new(p).exists() {
                            bail!("rule_set [{}] local file not found: {p}", rs.tag);
                        }
                    }
                }
            }
            for (idx, r) in route.rules.iter().enumerate() {
                for rx in r.domain_regex.as_slice() {
                    regex::Regex::new(rx)
                        .with_context(|| format!("route.rules[{idx}] invalid domain_regex '{rx}'"))?;
                }
                for rx in r.process_path_regex.as_slice() {
                    regex::Regex::new(rx)
                        .with_context(|| format!("route.rules[{idx}] invalid process_path_regex '{rx}'"))?;
                }
                for cidr in r.ip_cidr.as_slice() {
                    cidr.parse::<ipnet::IpNet>()
                        .with_context(|| format!("route.rules[{idx}] invalid ip_cidr '{cidr}'"))?;
                }
                for rs_tag in r.rule_set.as_slice() {
                    if !ruleset_tags.contains(rs_tag) {
                        bail!("route.rules[{idx}] unknown rule_set [{rs_tag}]");
                    }
                }
                if let Some(ob_tag) = r.outbound.as_deref() {
                    if !ob_tag.is_empty() && !outbound_tags.contains(ob_tag) {
                        bail!("route.rules[{idx}] unknown outbound [{ob_tag}]");
                    }
                }
            }
            if let Some(final_ob) = route.r#final.as_deref() {
                if !final_ob.is_empty() && !outbound_tags.contains(final_ob) {
                    bail!("route.final references unknown outbound [{final_ob}]");
                }
            }
        }

        Ok(())
    }
}

fn validate_server_port(tag: &str, server: &Option<String>, port: Option<u16>) -> Result<()> {
    if server.as_deref().unwrap_or("").trim().is_empty() {
        bail!("initialize {tag}: missing server address");
    }
    if port.unwrap_or(0) == 0 {
        bail!("initialize {tag}: server_port must be > 0");
    }
    Ok(())
}

/// Standalone XyHomeIP-compatible `config.json` model for `traffic-box serve` unified mode.
pub mod app_model {
    use super::*;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct AppConfig {
        #[serde(default)]
        pub enabled: bool,
        #[serde(default)]
        pub auto_start: bool,
        #[serde(default)]
        pub tun_enabled: bool,
        #[serde(default = "default_engine_core")]
        pub engine_core: String,
        #[serde(default = "default_listen_addr")]
        pub listen_addr: String,
        #[serde(default = "default_dispatcher_port")]
        pub dispatcher_port: u16,
        #[serde(default = "default_next_local_port")]
        pub next_local_port: u16,
        #[serde(default)]
        pub direct_dns_mode: String,
        #[serde(default)]
        pub residential_transit_mode: String,
        #[serde(default)]
        pub residential_transit_uri: String,
        #[serde(default)]
        pub auto_transit_interval_min: u32,
        #[serde(default)]
        pub bypass_entries: Vec<String>,
        #[serde(default)]
        pub bypass_customized: bool,
        #[serde(default)]
        pub bypass_apps: Vec<SeriesApp>,
        #[serde(default)]
        pub proxies: Vec<Value>,
        #[serde(default)]
        pub rules: Vec<Value>,
        #[serde(default)]
        pub series: Vec<Value>,
        #[serde(default)]
        pub clash: Value,
        #[serde(default)]
        pub update: Value,
    }

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct SeriesApp {
        #[serde(default)]
        pub app_name: String,
        #[serde(default)]
        pub app_path: String,
    }

    fn default_engine_core() -> String {
        "traffic-box".to_string()
    }
    fn default_listen_addr() -> String {
        "127.0.0.1:21899".to_string()
    }
    fn default_dispatcher_port() -> u16 {
        21900
    }
    fn default_next_local_port() -> u16 {
        21911
    }

    impl Default for AppConfig {
        fn default() -> Self {
            Self {
                enabled: true,
                auto_start: false,
                tun_enabled: false,
                engine_core: default_engine_core(),
                listen_addr: default_listen_addr(),
                dispatcher_port: default_dispatcher_port(),
                next_local_port: default_next_local_port(),
                direct_dns_mode: "auto".to_string(),
                residential_transit_mode: "clash".to_string(),
                residential_transit_uri: String::new(),
                auto_transit_interval_min: 10,
                bypass_entries: vec![
                    "127.0.0.1".into(),
                    "localhost".into(),
                    "*.local".into(),
                    "10.0.0.0/8".into(),
                    "172.16.0.0/12".into(),
                    "192.168.0.0/16".into(),
                    "100.64.0.0/10".into(),
                ],
                bypass_customized: false,
                bypass_apps: Vec::new(),
                proxies: Vec::new(),
                rules: Vec::new(),
                series: Vec::new(),
                clash: serde_json::json!({
                    "enabled": false,
                    "mode": "rule",
                    "listen_port": 21902,
                    "set_system_proxy": true,
                    "selected_node_id": "__auto__",
                    "subscriptions": [],
                    "nodes": [],
                    "custom_rules": []
                }),
                update: serde_json::json!({}),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_reality_short_id_and_utls() {
        let bad_hex = r#"{
            "outbounds": [{
                "type": "vless",
                "tag": "v1",
                "server": "198.51.100.1",
                "server_port": 443,
                "uuid": "00000000-0000-4000-8000-000000000001",
                "tls": {
                    "enabled": true,
                    "server_name": "example.com",
                    "utls": {"enabled": true, "fingerprint": "chrome"},
                    "reality": {"enabled": true, "public_key": "abc", "short_id": "null"}
                }
            }]
        }"#;
        let err = KernelConfig::from_json_str(bad_hex).unwrap_err();
        assert!(err.to_string().contains("decode short_id"), "got: {err}");

        let ok_cfg = r#"{
            "outbounds": [
                {"type": "direct", "tag": "direct-nic"},
                {
                    "type": "vless",
                    "tag": "v1",
                    "server": "198.51.100.1",
                    "server_port": 443,
                    "uuid": "00000000-0000-4000-8000-000000000001",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "utls": {"enabled": true, "fingerprint": "edge"},
                        "reality": {"enabled": true, "public_key": "m1f5L7K4jR9x2Q8vN3pW6tY0zA1bC4dE7fG8hI9jK0A", "short_id": ""}
                    }
                },
                {"type": "selector", "tag": "sel", "outbounds": ["v1", "direct-nic"], "default": "v1"}
            ]
        }"#;
        KernelConfig::from_json_str(ok_cfg).expect("valid config should pass");
    }

    #[test]
    fn one_or_many_deserializes_scalars_arrays_maps_null_and_json_values() {
        #[derive(Debug, Default, Deserialize, PartialEq, Eq)]
        struct ItemObj {
            name: String,
        }

        #[derive(Debug, Default, Deserialize)]
        struct Sample {
            #[serde(default)]
            strs: OneOrMany<String>,
            #[serde(default)]
            ports: OneOrMany<u16>,
            #[serde(default)]
            vals: OneOrMany<Value>,
            #[serde(default)]
            objs: OneOrMany<ItemObj>,
        }

        // 1. Array inputs (especially critical for `OneOrMany<serde_json::Value>` such as DNS `query_type`)
        let arr_json = r#"{
            "strs": ["tun-xyhomeip", "in-clash"],
            "ports": [80, 443],
            "vals": ["HTTPS", "SVCB", 28],
            "objs": [{"name": "a"}, {"name": "b"}]
        }"#;
        let s_arr: Sample = serde_json::from_str(arr_json).unwrap();
        assert_eq!(s_arr.strs.as_slice(), &["tun-xyhomeip", "in-clash"]);
        assert_eq!(s_arr.ports.as_slice(), &[80, 443]);
        assert_eq!(
            s_arr.vals.as_slice(),
            &[
                Value::String("HTTPS".into()),
                Value::String("SVCB".into()),
                Value::from(28)
            ]
        );
        assert_eq!(
            s_arr.objs.as_slice(),
            &[
                ItemObj { name: "a".into() },
                ItemObj { name: "b".into() }
            ]
        );

        // Also verify `serde_json::from_value` path
        let s_val: Sample = serde_json::from_value(serde_json::from_str(arr_json).unwrap()).unwrap();
        assert_eq!(s_val.vals.as_slice().len(), 3);
        assert_eq!(s_val.vals.as_slice()[0].as_str(), Some("HTTPS"));
        assert_eq!(s_val.vals.as_slice()[1].as_str(), Some("SVCB"));
        assert_eq!(s_val.vals.as_slice()[2].as_u64(), Some(28));

        // 2. Single scalar / object inputs
        let one_json = r#"{
            "strs": "tun-xyhomeip",
            "ports": 53,
            "vals": "A",
            "objs": {"name": "single"}
        }"#;
        let s_one: Sample = serde_json::from_str(one_json).unwrap();
        assert_eq!(s_one.strs.as_slice(), &["tun-xyhomeip"]);
        assert_eq!(s_one.ports.as_slice(), &[53]);
        assert_eq!(s_one.vals.as_slice(), &[Value::String("A".into())]);
        assert_eq!(
            s_one.objs.as_slice(),
            &[ItemObj {
                name: "single".into()
            }]
        );

        // 3. Null and empty array inputs MUST produce `is_empty() == true` even for `OneOrMany<Value>`
        let empty_json = r#"{"strs": null, "ports": [], "vals": []}"#;
        let s_empty: Sample = serde_json::from_str(empty_json).unwrap();
        assert!(s_empty.strs.is_empty());
        assert!(s_empty.ports.is_empty());
        assert!(s_empty.vals.is_empty());
        assert!(s_empty.objs.is_empty());

        let null_val_json = r#"{"vals": null}"#;
        let s_null_val: Sample = serde_json::from_str(null_val_json).unwrap();
        assert!(s_null_val.vals.is_empty());
    }
}
