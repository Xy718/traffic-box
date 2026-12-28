use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};

/// Decompiled JSON representation matching `sing-box rule-set decompile`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecompiledRuleSet {
    pub version: u8,
    pub rules: Vec<DecompiledHeadlessRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DecompiledHeadlessRule {
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub domain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub domain_suffix: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub domain_keyword: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub domain_regex: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub ip_cidr: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub source_ip_cidr: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not", default)]
    pub invert: bool,
}

/// Fast in-memory compiled `.srs` rule-set matcher.
#[derive(Debug, Clone)]
pub struct CompiledRuleSet {
    pub version: u8,
    rules: Vec<CompiledHeadlessRule>,
}

#[derive(Debug, Clone)]
enum CompiledHeadlessRule {
    Default(Box<DefaultHeadlessMatcher>),
    Logical {
        mode_and: bool,
        invert: bool,
        children: Vec<CompiledHeadlessRule>,
    },
}

#[derive(Debug, Clone, Default)]
struct DefaultHeadlessMatcher {
    exact_domains: HashSet<String>,
    domain_suffixes: HashSet<String>,
    domain_keywords: Vec<String>,
    domain_regex_raw: Vec<String>,
    domain_regex_set: Option<RegexSet>,
    domain_regex_fallback: Vec<Regex>,
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    src_v4_ranges: Vec<(u32, u32)>,
    src_v6_ranges: Vec<(u128, u128)>,
    invert: bool,
}

impl CompiledRuleSet {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let raw = fs::read(p).with_context(|| format!("read srs file {}", p.display()))?;
        Self::from_bytes(&raw)
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() < 5 || &raw[0..3] != b"SRS" {
            bail!("invalid .srs magic header");
        }
        let version = raw[3];
        if version == 0 || version > 4 {
            bail!("unsupported .srs version: {version}");
        }
        let mut decoder = ZlibDecoder::new(&raw[4..]);
        let mut buf = Vec::with_capacity(raw.len() * 2);
        decoder
            .read_to_end(&mut buf)
            .context("decompress .srs zlib stream")?;

        let mut cur = 0usize;
        let rule_count = read_uvarint(&buf, &mut cur)? as usize;
        let mut rules = Vec::with_capacity(rule_count);
        for _ in 0..rule_count {
            rules.push(parse_headless_rule(&buf, &mut cur)?);
        }
        Ok(Self { version, rules })
    }

    pub fn matches_domain(&self, host: &str) -> bool {
        let clean = normalize_host(host);
        if clean.is_empty() {
            return false;
        }
        self.rules.iter().any(|r| r.matches(&clean, None))
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.rules.iter().any(|r| r.matches("", Some(ip)))
    }

    pub fn matches(&self, host: Option<&str>, ip: Option<IpAddr>) -> bool {
        let clean = host.map(normalize_host).unwrap_or_default();
        self.rules.iter().any(|r| r.matches(&clean, ip))
    }

    pub fn decompile(&self) -> DecompiledRuleSet {
        let mut out_rules = Vec::new();
        for r in &self.rules {
            flatten_decompiled(r, &mut out_rules);
        }
        DecompiledRuleSet {
            version: self.version,
            rules: out_rules,
        }
    }
}

fn flatten_decompiled(rule: &CompiledHeadlessRule, dst: &mut Vec<DecompiledHeadlessRule>) {
    match rule {
        CompiledHeadlessRule::Default(m) => {
            let mut ip_cidr = Vec::new();
            for &(from, to) in &m.v4_ranges {
                for net in ipv4_range_to_cidrs(from, to) {
                    ip_cidr.push(net.to_string());
                }
            }
            for &(from, to) in &m.v6_ranges {
                for net in ipv6_range_to_cidrs(from, to) {
                    ip_cidr.push(net.to_string());
                }
            }
            let mut source_ip_cidr = Vec::new();
            for &(from, to) in &m.src_v4_ranges {
                for net in ipv4_range_to_cidrs(from, to) {
                    source_ip_cidr.push(net.to_string());
                }
            }
            for &(from, to) in &m.src_v6_ranges {
                for net in ipv6_range_to_cidrs(from, to) {
                    source_ip_cidr.push(net.to_string());
                }
            }
            let mut domain: Vec<String> = m.exact_domains.iter().cloned().collect();
            domain.sort();
            let mut domain_suffix: Vec<String> = m.domain_suffixes.iter().cloned().collect();
            domain_suffix.sort();
            dst.push(DecompiledHeadlessRule {
                domain,
                domain_suffix,
                domain_keyword: m.domain_keywords.clone(),
                domain_regex: m.domain_regex_raw.clone(),
                ip_cidr,
                source_ip_cidr,
                invert: m.invert,
            });
        }
        CompiledHeadlessRule::Logical { children, .. } => {
            for ch in children {
                flatten_decompiled(ch, dst);
            }
        }
    }
}

impl CompiledHeadlessRule {
    fn matches(&self, host: &str, ip: Option<IpAddr>) -> bool {
        match self {
            CompiledHeadlessRule::Default(m) => m.matches(host, ip),
            CompiledHeadlessRule::Logical {
                mode_and,
                invert,
                children,
            } => {
                let res = if *mode_and {
                    children.iter().all(|c| c.matches(host, ip))
                } else {
                    children.iter().any(|c| c.matches(host, ip))
                };
                if *invert { !res } else { res }
            }
        }
    }
}

impl DefaultHeadlessMatcher {
    fn matches(&self, host: &str, ip: Option<IpAddr>) -> bool {
        let mut hit = false;

        if !host.is_empty() {
            if self.exact_domains.contains(host) || self.domain_suffixes.contains(host) {
                hit = true;
            }
            if !hit && !self.domain_suffixes.is_empty() {
                let mut rest = host;
                while let Some(dot) = rest.find('.') {
                    rest = &rest[dot + 1..];
                    if !rest.is_empty() && self.domain_suffixes.contains(rest) {
                        hit = true;
                        break;
                    }
                }
            }
            if !hit {
                for kw in &self.domain_keywords {
                    if host.contains(kw.as_str()) {
                        hit = true;
                        break;
                    }
                }
            }
            if !hit {
                if let Some(rx_set) = &self.domain_regex_set {
                    if rx_set.is_match(host) {
                        hit = true;
                    }
                } else {
                    for rx in &self.domain_regex_fallback {
                        if rx.is_match(host) {
                            hit = true;
                            break;
                        }
                    }
                }
            }
        }

        if !hit {
            if let Some(addr) = ip {
                match addr {
                    IpAddr::V4(v4) => {
                        let n = u32::from(v4);
                        hit = range_contains_v4(&self.v4_ranges, n);
                    }
                    IpAddr::V6(v6) => {
                        if let Some(v4) = v6.to_ipv4_mapped() {
                            hit = range_contains_v4(&self.v4_ranges, u32::from(v4));
                        } else {
                            let n = u128::from(v6);
                            hit = range_contains_v6(&self.v6_ranges, n);
                        }
                    }
                }
            }
        }

        if self.invert { !hit } else { hit }
    }
}

fn range_contains_v4(ranges: &[(u32, u32)], val: u32) -> bool {
    let idx = ranges.partition_point(|&(from, _)| from <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

fn range_contains_v6(ranges: &[(u128, u128)], val: u128) -> bool {
    let idx = ranges.partition_point(|&(from, _)| from <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8> {
    if *cur >= buf.len() {
        bail!("unexpected EOF in .srs stream at offset {}", *cur);
    }
    let b = buf[*cur];
    *cur += 1;
    Ok(b)
}

fn read_uvarint(buf: &[u8], cur: &mut usize) -> Result<u64> {
    let mut x = 0u64;
    let mut s = 0u32;
    loop {
        let b = read_u8(buf, cur)?;
        if b < 0x80 {
            if s >= 64 || (s == 63 && b > 1) {
                bail!("uvarint overflow");
            }
            return Ok(x | ((b as u64) << s));
        }
        x |= ((b & 0x7f) as u64) << s;
        s += 7;
        if s >= 64 {
            bail!("uvarint too long");
        }
    }
}

fn read_string(buf: &[u8], cur: &mut usize) -> Result<String> {
    let len = read_uvarint(buf, cur)? as usize;
    if *cur + len > buf.len() {
        bail!("string length {len} exceeds .srs buffer");
    }
    let s = std::str::from_utf8(&buf[*cur..*cur + len])
        .context("invalid UTF-8 string in .srs")?
        .to_string();
    *cur += len;
    Ok(s)
}

fn read_string_list(buf: &[u8], cur: &mut usize) -> Result<Vec<String>> {
    let cnt = read_uvarint(buf, cur)? as usize;
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        out.push(read_string(buf, cur)?);
    }
    Ok(out)
}

fn read_u16_list(buf: &[u8], cur: &mut usize) -> Result<Vec<u16>> {
    let cnt = read_uvarint(buf, cur)? as usize;
    if *cur + cnt * 2 > buf.len() {
        bail!("u16 list exceeds .srs buffer");
    }
    let mut out = Vec::with_capacity(cnt);
    for _ in 0..cnt {
        let v = u16::from_be_bytes([buf[*cur], buf[*cur + 1]]);
        *cur += 2;
        out.push(v);
    }
    Ok(out)
}

fn parse_headless_rule(buf: &[u8], cur: &mut usize) -> Result<CompiledHeadlessRule> {
    let rule_type = read_u8(buf, cur)?;
    match rule_type {
        0 => {
            let mut m = DefaultHeadlessMatcher::default();
            loop {
                let item_type = read_u8(buf, cur)?;
                match item_type {
                    0 => {
                        // query_type ([]uint16)
                        let _ = read_u16_list(buf, cur)?;
                    }
                    1 => {
                        // network ([]string)
                        let _ = read_string_list(buf, cur)?;
                    }
                    2 => {
                        // LOUDS succinct domain trie
                        let (doms, sufs) = decode_succinct_domain_matcher(buf, cur)?;
                        m.domain_suffixes.reserve(sufs.len());
                        for s in sufs {
                            let clean = s.trim_start_matches('.').to_ascii_lowercase();
                            if !clean.is_empty() {
                                m.domain_suffixes.insert(clean);
                            }
                        }
                        m.exact_domains.reserve(doms.len());
                        for d in doms {
                            let clean = d.to_ascii_lowercase();
                            if !clean.is_empty() && !m.domain_suffixes.contains(&clean) {
                                m.exact_domains.insert(clean);
                            }
                        }
                    }
                    3 => {
                        for kw in read_string_list(buf, cur)? {
                            let c = kw.to_ascii_lowercase();
                            if !c.is_empty() {
                                m.domain_keywords.push(c);
                            }
                        }
                    }
                    4 => {
                        for rx_str in read_string_list(buf, cur)? {
                            if Regex::new(&rx_str).is_ok() {
                                m.domain_regex_raw.push(rx_str);
                            }
                        }
                        if !m.domain_regex_raw.is_empty() {
                            match RegexSetBuilder::new(&m.domain_regex_raw)
                                .size_limit(8 * 1024 * 1024)
                                .dfa_size_limit(1024 * 1024)
                                .build()
                            {
                                Ok(set) => m.domain_regex_set = Some(set),
                                Err(_) => {
                                    for pat in &m.domain_regex_raw {
                                        if let Ok(rx) = RegexBuilder::new(pat)
                                            .dfa_size_limit(64 * 1024)
                                            .build()
                                        {
                                            m.domain_regex_fallback.push(rx);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    5 => {
                        let (v4, v6) = decode_ip_set(buf, cur)?;
                        m.src_v4_ranges = v4;
                        m.src_v6_ranges = v6;
                    }
                    6 => {
                        let (v4, v6) = decode_ip_set(buf, cur)?;
                        m.v4_ranges = v4;
                        m.v6_ranges = v6;
                    }
                    7 | 9 => {
                        // source_port / port ([]uint16)
                        let _ = read_u16_list(buf, cur)?;
                    }
                    8 | 10 | 11 | 12 | 13 | 14 | 15 => {
                        // port_range / process_name / process_path / process_path_regex / package_name / wifi_*
                        let _ = read_string_list(buf, cur)?;
                    }
                    0xFF => {
                        let inv = read_u8(buf, cur)?;
                        m.invert = inv != 0;
                        break;
                    }
                    other => bail!("unsupported .srs rule item tag: 0x{other:02x} at offset {}", *cur),
                }
            }
            Ok(CompiledHeadlessRule::Default(Box::new(m)))
        }
        1 => {
            let mode = read_u8(buf, cur)?; // 0 = and, 1 = or
            let child_cnt = read_uvarint(buf, cur)? as usize;
            let mut children = Vec::with_capacity(child_cnt);
            for _ in 0..child_cnt {
                children.push(parse_headless_rule(buf, cur)?);
            }
            let inv = read_u8(buf, cur)? != 0;
            Ok(CompiledHeadlessRule::Logical {
                mode_and: mode == 0,
                invert: inv,
                children,
            })
        }
        other => bail!("unsupported .srs headless rule type: {other}"),
    }
}

fn decode_succinct_domain_matcher(buf: &[u8], cur: &mut usize) -> Result<(Vec<String>, Vec<String>)> {
    let dver = read_u8(buf, cur)?;
    if dver > 1 {
        bail!("unsupported succinct domain matcher version: {dver}");
    }
    let leaves_len = read_uvarint(buf, cur)? as usize;
    if *cur + leaves_len * 8 > buf.len() {
        bail!("succinct leaves exceeds buffer");
    }
    let mut leaves = Vec::with_capacity(leaves_len);
    for _ in 0..leaves_len {
        let w = u64::from_be_bytes(buf[*cur..*cur + 8].try_into().unwrap());
        *cur += 8;
        leaves.push(w);
    }

    let lbm_len = read_uvarint(buf, cur)? as usize;
    if *cur + lbm_len * 8 > buf.len() {
        bail!("succinct label bitmap exceeds buffer");
    }
    let mut lbm = Vec::with_capacity(lbm_len);
    for _ in 0..lbm_len {
        let w = u64::from_be_bytes(buf[*cur..*cur + 8].try_into().unwrap());
        *cur += 8;
        lbm.push(w);
    }

    let labels_len = read_uvarint(buf, cur)? as usize;
    if *cur + labels_len > buf.len() {
        bail!("succinct labels exceeds buffer");
    }
    let labels = &buf[*cur..*cur + labels_len];
    *cur += labels_len;

    let get_bit = |arr: &[u64], idx: usize| -> bool {
        let w = idx >> 6;
        if w >= arr.len() {
            false
        } else {
            ((arr[w] >> (idx & 63)) & 1) != 0
        }
    };

    let mut nodes: Vec<(usize, usize)> = Vec::new();
    let mut start_bm = 0usize;
    let mut edge_idx = 0usize;
    let total_bits = lbm.len() * 64;
    for b_idx in 0..total_bits {
        if get_bit(&lbm, b_idx) {
            let cnt = b_idx - start_bm;
            nodes.push((edge_idx, cnt));
            edge_idx += cnt;
            start_bm = b_idx + 1;
            if edge_idx >= labels.len() && nodes.len() > edge_idx {
                break;
            }
        }
    }

    let mut domains = Vec::new();
    let mut suffixes = Vec::new();
    // Single-buffer iterative DFS over LOUDS trie (zero per-node Vec<u8> heap churn!)
    let mut path: Vec<u8> = Vec::with_capacity(128);
    // Stack frame: (node_id, next_child_offset, pushed_byte)
    let mut stack: Vec<(usize, usize, bool)> = Vec::with_capacity(128);
    stack.push((0, 0, false));

    while let Some((nid, child_offset, _)) = stack.last_mut() {
        let cur_nid = *nid;
        let cur_off = *child_offset;

        if cur_off == 0 && get_bit(&leaves, cur_nid) {
            if path.last() == Some(&b'\r') {
                let mut rev = path[..path.len() - 1].to_vec();
                rev.reverse();
                if let Ok(s) = String::from_utf8(rev) {
                    let clean = s.trim_start_matches('.').to_string();
                    if !clean.is_empty() {
                        suffixes.push(clean);
                    }
                }
            } else {
                let mut rev = path.clone();
                rev.reverse();
                if let Ok(s) = String::from_utf8(rev) {
                    if !s.is_empty() {
                        domains.push(s);
                    }
                }
            }
        }

        let ecnt = if cur_nid < nodes.len() {
            nodes[cur_nid].1
        } else {
            0
        };
        if cur_off < ecnt {
            let estart = nodes[cur_nid].0;
            let e = estart + cur_off;
            *child_offset += 1;
            if e < labels.len() {
                path.push(labels[e]);
                stack.push((e + 1, 0, true));
            }
        } else {
            let (_, _, pushed) = stack.pop().unwrap();
            if pushed {
                path.pop();
            }
        }
    }

    Ok((domains, suffixes))
}

type IpSetRanges = (Vec<(u32, u32)>, Vec<(u128, u128)>);

fn decode_ip_set(buf: &[u8], cur: &mut usize) -> Result<IpSetRanges> {
    let ver = read_u8(buf, cur)?;
    if ver != 1 {
        bail!("unsupported ipset version: {ver}");
    }
    if *cur + 8 > buf.len() {
        bail!("ipset range count exceeds buffer");
    }
    let count = u64::from_be_bytes(buf[*cur..*cur + 8].try_into().unwrap()) as usize;
    *cur += 8;

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for _ in 0..count {
        let from_ip = read_ip_bytes(buf, cur)?;
        let to_ip = read_ip_bytes(buf, cur)?;
        match (from_ip, to_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => v4.push((u32::from(a), u32::from(b))),
            (IpAddr::V6(a), IpAddr::V6(b)) => v6.push((u128::from(a), u128::from(b))),
            _ => bail!("mismatched IP address family in .srs ipset range"),
        }
    }
    v4.sort_unstable_by_key(|r| r.0);
    v6.sort_unstable_by_key(|r| r.0);
    Ok((v4, v6))
}

fn read_ip_bytes(buf: &[u8], cur: &mut usize) -> Result<IpAddr> {
    let len = read_uvarint(buf, cur)? as usize;
    if *cur + len > buf.len() {
        bail!("ip address length {len} exceeds buffer");
    }
    let slice = &buf[*cur..*cur + len];
    *cur += len;
    match len {
        4 => Ok(IpAddr::V4(Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]))),
        16 => {
            let arr: [u8; 16] = slice.try_into().unwrap();
            Ok(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => bail!("invalid ip byte length {len} in .srs ipset"),
    }
}

fn ipv4_range_to_cidrs(mut start: u32, end: u32) -> Vec<IpNet> {
    let mut out = Vec::new();
    while start <= end {
        let max_size = start.trailing_zeros();
        let remaining = (end - start) as u64 + 1;
        let max_diff = 63 - remaining.leading_zeros();
        let host_bits = max_size.min(max_diff);
        let prefix_len = (32 - host_bits) as u8;
        if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(start), prefix_len) {
            out.push(IpNet::V4(net));
        }
        let step = 1u64 << host_bits;
        if (start as u64) + step > u32::MAX as u64 {
            break;
        }
        start += step as u32;
    }
    out
}

fn ipv6_range_to_cidrs(mut start: u128, end: u128) -> Vec<IpNet> {
    let mut out = Vec::new();
    while start <= end {
        let max_size = start.trailing_zeros();
        let diff = end - start;
        let max_diff = if diff == u128::MAX {
            128
        } else {
            127 - (diff + 1).leading_zeros()
        };
        let host_bits = max_size.min(max_diff);
        let prefix_len = (128 - host_bits) as u8;
        if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(start), prefix_len) {
            out.push(IpNet::V6(net));
        }
        if host_bits >= 128 {
            break;
        }
        let step = 1u128 << host_bits;
        match start.checked_add(step) {
            Some(next) => start = next,
            None => break,
        }
    }
    out
}
