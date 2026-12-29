use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use anyhow::{bail, Context, Result};
use dashmap::DashMap;
use ipnet::Ipv4Net;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as SmolTcpSocket, SocketBuffer as SmolSocketBuffer, State as SmolTcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tb_config::{InboundConfig, KernelConfig};
use tb_dns::DnsQueryMeta;
use tb_outbound::{BoxUdpSession, ConnectionMetadata, OutboundManager, TargetAddr};
use tb_procmap::ProcessMapper;
use tb_router::{sniff_tcp_payload, sniff_udp_payload, RouteContext, RouteDecision, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex, Semaphore};
use tokio::task::{AbortHandle, JoinHandle};

/// Computes `include_nets \ exclude_nets` via exact binary CIDR tree subtraction
/// so TUN split routes never hijack `route_exclude_address` or corporate VPN subnets!
pub fn subtract_ipv4_cidrs(includes: &[Ipv4Net], excludes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut current: Vec<Ipv4Net> = if includes.is_empty() {
        vec![
            "0.0.0.0/1".parse().unwrap(),
            "128.0.0.0/1".parse().unwrap(),
        ]
    } else {
        includes
            .iter()
            .filter_map(|n| Ipv4Net::new(n.network(), n.prefix_len()).ok())
            .collect()
    };

    let norm_excludes = normalize_ipv4_excludes(excludes);

    for ex in &norm_excludes {
        let mut next = Vec::with_capacity(current.len() + 8);
        for net in current {
            if !subnets_overlap(net, *ex) {
                next.push(net);
            } else if ex.prefix_len() <= net.prefix_len() && ex.contains(&net.network()) {
                // `net` is completely covered by `ex` -> drop it
            } else {
                // `ex` is strictly inside `net` -> split `net` recursively down to `ex`
                split_excluding(net, *ex, &mut next);
            }
        }
        current = next;
    }
    current
}

fn normalize_ipv4_excludes(excludes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut list: Vec<Ipv4Net> = excludes
        .iter()
        .filter_map(|n| Ipv4Net::new(n.network(), n.prefix_len()).ok())
        .collect();
    list.sort_by_key(|n| (n.prefix_len(), u32::from(n.network())));

    let mut pruned: Vec<Ipv4Net> = Vec::with_capacity(list.len());
    for cand in list {
        if pruned
            .iter()
            .any(|broader| broader.prefix_len() <= cand.prefix_len() && broader.contains(&cand.network()))
        {
            continue;
        }
        pruned.push(cand);
    }

    // Merge adjacent sibling CIDRs (e.g. x.0/25 + x.128/25 -> x.0/24) so fewer split routes are needed.
    loop {
        pruned.sort_by_key(|n| (u32::from(n.network()), n.prefix_len()));
        let mut merged = Vec::with_capacity(pruned.len());
        let mut changed = false;
        let mut i = 0;
        while i < pruned.len() {
            if i + 1 < pruned.len() {
                let a = pruned[i];
                let b = pruned[i + 1];
                if a.prefix_len() == b.prefix_len() && a.prefix_len() > 0 {
                    let p = a.prefix_len();
                    let step = 1u32 << (32 - p);
                    let parent_mask = if p == 1 { 0 } else { !0u32 << (33 - p) };
                    let a_net = u32::from(a.network());
                    let b_net = u32::from(b.network());
                    if (a_net & parent_mask) == a_net
                        && a_net.checked_add(step) == Some(b_net)
                    {
                        if let Ok(parent) = Ipv4Net::new(Ipv4Addr::from(a_net), p - 1) {
                            merged.push(parent);
                            changed = true;
                            i += 2;
                            continue;
                        }
                    }
                }
            }
            merged.push(pruned[i]);
            i += 1;
        }
        pruned = merged;
        if !changed {
            break;
        }
    }
    pruned.sort_by_key(|n| (n.prefix_len(), u32::from(n.network())));
    pruned
}

fn subnets_overlap(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn split_excluding(net: Ipv4Net, ex: Ipv4Net, out: &mut Vec<Ipv4Net>) {
    if !subnets_overlap(net, ex) {
        out.push(net);
        return;
    }
    if ex.prefix_len() <= net.prefix_len() && ex.contains(&net.network()) {
        return;
    }
    let p = net.prefix_len();
    if p >= 32 {
        return;
    }
    let base = u32::from(net.network());
    let half_bit = 1u32 << (31 - p);
    let left = Ipv4Net::new(Ipv4Addr::from(base), p + 1).unwrap();
    let right = Ipv4Net::new(Ipv4Addr::from(base | half_bit), p + 1).unwrap();
    split_excluding(left, ex, out);
    split_excluding(right, ex, out);
}

pub struct TunManager {
    tasks: Vec<JoinHandle<()>>,
    cleanups: Vec<Box<dyn FnOnce() + Send>>,
}

impl TunManager {
    pub async fn start_all(
        cfg: &KernelConfig,
        router: Arc<Router>,
        outbounds: Arc<OutboundManager>,
        proc_mapper: Arc<ProcessMapper>,
    ) -> Result<Self> {
        let mut tasks = Vec::new();
        let mut cleanups: Vec<Box<dyn FnOnce() + Send>> = Vec::new();

        for ib in &cfg.inbounds {
            if ib.r#type != "tun" {
                continue;
            }
            let (pkt_to_stack_tx, pkt_to_stack_rx) = mpsc::channel::<Vec<u8>>(1024);
            let (pkt_to_dev_tx, pkt_to_dev_rx) = mpsc::channel::<Vec<u8>>(1024);

            let (iface_name, local_v4, mtu, dev_tasks, cleanup) =
                platform::open_tun_device(ib, pkt_to_stack_tx, pkt_to_dev_rx)
                    .with_context(|| format!("initialize TUN inbound [{}]", ib.tag))?;

            tracing::info!(
                "inbound/tun[{}]: started interface {} ({}, mtu={})",
                ib.tag,
                iface_name,
                local_v4,
                mtu
            );

            tasks.extend(dev_tasks);
            cleanups.push(cleanup);

            let ib_tag = if ib.tag.is_empty() {
                "tun-in".to_string()
            } else {
                ib.tag.clone()
            };

            let stack_handle = tokio::spawn(run_tun_packet_engine(
                ib_tag,
                local_v4,
                mtu,
                pkt_to_stack_rx,
                pkt_to_dev_tx,
                Arc::clone(&router),
                Arc::clone(&outbounds),
                Arc::clone(&proc_mapper),
            ));
            tasks.push(stack_handle);
        }

        Ok(Self { tasks, cleanups })
    }

    pub fn shutdown(&mut self) {
        for h in self.tasks.drain(..) {
            h.abort();
        }
        for c in self.cleanups.drain(..) {
            c();
        }
    }
}

impl Drop for TunManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ============================================================================
// Userspace L3/L4 Engine: Direct Fast-Path UDP/DNS/ICMP + `smoltcp` Any-IP TCP
// ============================================================================

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(256),
            tx_queue: VecDeque::with_capacity(256),
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

const MAX_UDP_NAT_SESSIONS: usize = 256;
const MAX_CONCURRENT_UDP_WORKERS: usize = 64;
const UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_ROUTE_CACHE_TTL_MS: u64 = 10_000;

type UdpNatKey = (Ipv4Addr, u16, String);
type UdpFlow4Tuple = (Ipv4Addr, u16, Ipv4Addr, u16);

#[derive(Clone)]
enum CachedUdpAction {
    Drop,
    Forward { tag: String, target: TargetAddr },
}

struct UdpNatEntry {
    id: u64,
    session: Arc<BoxUdpSession>,
    abort_rx: AbortHandle,
    last_active_ms: AtomicU64,
}

struct UdpNatTable {
    epoch: StdInstant,
    next_id: AtomicU64,
    entries: DashMap<UdpNatKey, Arc<UdpNatEntry>>,
    inflight: DashMap<UdpNatKey, Arc<AsyncMutex<()>>>,
    route_cache: DashMap<UdpFlow4Tuple, (u64, CachedUdpAction)>,
    worker_sem: Arc<Semaphore>,
}

impl UdpNatTable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            epoch: StdInstant::now(),
            next_id: AtomicU64::new(1),
            entries: DashMap::new(),
            inflight: DashMap::new(),
            route_cache: DashMap::new(),
            worker_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_UDP_WORKERS)),
        })
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    fn lookup_cached_route(&self, tuple: &UdpFlow4Tuple) -> Option<CachedUdpAction> {
        let now = self.now_ms();
        if let Some(ent) = self.route_cache.get(tuple) {
            if ent.value().0 > now {
                return Some(ent.value().1.clone());
            }
        }
        None
    }

    fn store_cached_route(&self, tuple: UdpFlow4Tuple, action: CachedUdpAction) {
        let now = self.now_ms();
        if self.route_cache.len() >= 512 {
            self.route_cache.retain(|_, v| v.0 > now);
            if self.route_cache.len() >= 512 {
                self.route_cache.clear();
            }
        }
        self.route_cache
            .insert(tuple, (now + UDP_ROUTE_CACHE_TTL_MS, action));
    }

    async fn get_or_open_session(
        self: &Arc<Self>,
        nat_key: UdpNatKey,
        dst_ip_fallback: Ipv4Addr,
        target: &TargetAddr,
        outbounds: &Arc<OutboundManager>,
        dev_tx: &mpsc::Sender<Vec<u8>>,
    ) -> Option<Arc<BoxUdpSession>> {
        let now = self.now_ms();
        if let Some(existing) = self.entries.get(&nat_key) {
            existing
                .last_active_ms
                .store(now, AtomicOrdering::Relaxed);
            return Some(Arc::clone(&existing.session));
        }

        // Single-flight lock per `(src_ip, src_port, tag)` so packet bursts never create duplicate UDP sockets!
        let gate = self
            .inflight
            .entry(nat_key.clone())
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone();
        let _guard = gate.lock().await;

        if let Some(existing) = self.entries.get(&nat_key) {
            self.inflight.remove(&nat_key);
            existing
                .last_active_ms
                .store(self.now_ms(), AtomicOrdering::Relaxed);
            return Some(Arc::clone(&existing.session));
        }

        let (new_sess, _) = match outbounds.open_udp_session(&nat_key.2, target).await {
            Ok(ok) => ok,
            Err(_) => {
                self.inflight.remove(&nat_key);
                return None;
            }
        };

        // Enforce strict LRU session cap so ephemeral UDP port scans can never accumulate thousands of sockets
        while self.entries.len() >= MAX_UDP_NAT_SESSIONS {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|e| e.value().last_active_ms.load(AtomicOrdering::Relaxed))
                .map(|e| (e.key().clone(), Arc::clone(e.value())));
            let Some((old_key, old_ent)) = oldest else {
                break;
            };
            self.entries.remove(&old_key);
            old_ent.abort_rx.abort();
        }

        let arc_sess = Arc::new(new_sess);
        let entry_id = self.next_id.fetch_add(1, AtomicOrdering::Relaxed);
        let s_rx = Arc::clone(&arc_sess);
        let tx_back = dev_tx.clone();
        let nat_clean = Arc::clone(self);
        let key_for_rx = nat_key.clone();
        let (src_ip, src_port, _) = nat_key.clone();

        let rx_join = tokio::spawn(async move {
            while let Ok(Ok((data, rsrc))) =
                tokio::time::timeout(UDP_NAT_IDLE_TIMEOUT, s_rx.recv_from()).await
            {
                if let Some(cur) = nat_clean.entries.get(&key_for_rx) {
                    cur.last_active_ms
                        .store(nat_clean.now_ms(), AtomicOrdering::Relaxed);
                }
                let r_ip = rsrc
                    .host
                    .parse::<Ipv4Addr>()
                    .unwrap_or(dst_ip_fallback);
                let pkt = build_ipv4_udp_packet(r_ip, rsrc.port, src_ip, src_port, &data);
                if tx_back.send(pkt).await.is_err() {
                    break;
                }
            }
            // Only remove if our exact entry_id is still the active occupant
            nat_clean
                .entries
                .remove_if(&key_for_rx, |_, v| v.id == entry_id);
        });

        let nat_entry = Arc::new(UdpNatEntry {
            id: entry_id,
            session: Arc::clone(&arc_sess),
            abort_rx: rx_join.abort_handle(),
            last_active_ms: AtomicU64::new(self.now_ms()),
        });
        self.entries.insert(nat_key.clone(), nat_entry);
        self.inflight.remove(&nat_key);
        Some(arc_sess)
    }
}

fn is_self_kernel_process(proc_info: &Option<tb_procmap::ProcessInfo>) -> bool {
    let Some(p) = proc_info else {
        return false;
    };
    p.pid == std::process::id()
        && (p.process_name.eq_ignore_ascii_case("traffic-box.exe")
            || p.process_name.eq_ignore_ascii_case("traffic-box"))
}

enum ProxyToSmol {
    Data(Vec<u8>),
    Eof,
    Abort,
}

struct ActiveSmolFlow {
    handle: SocketHandle,
    bridge_tx: mpsc::Sender<Vec<u8>>,
    bridge_rx: mpsc::Receiver<ProxyToSmol>,
    pending_to_smol: VecDeque<u8>,
    proxy_eof: bool,
    aborted: bool,
    client_eof_sent: bool,
    created_at: StdInstant,
    closing_since: Option<StdInstant>,
    last_active: StdInstant,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_tun_packet_engine(
    inbound_tag: String,
    local_v4: Ipv4Addr,
    mtu: u32,
    mut from_dev: mpsc::Receiver<Vec<u8>>,
    to_dev: mpsc::Sender<Vec<u8>>,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
    proc_mapper: Arc<ProcessMapper>,
) {
    let epoch = StdInstant::now();
    let smol_now = || {
        let ms = epoch.elapsed().as_millis() as i64;
        SmolInstant::from_millis(ms)
    };

    let mut device = VirtualIpDevice::new(mtu as usize);
    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let mut iface = Interface::new(cfg, &mut device, smol_now());
    let gw_octets = local_v4.octets();
    let gw_smol =
        smoltcp::wire::Ipv4Address::new(gw_octets[0], gw_octets[1], gw_octets[2], gw_octets[3]);
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        // IMPORTANT: In `smoltcp 0.12`, `any_ip` ingress checks `self.has_ip_addr(router_addr)`
        // using exact `probe.address() == router_addr` equality, while egress checks `cidr.contains_addr` (`/0`).
        // Therefore `IpCidr` MUST carry the exact `local_v4` gateway IP with prefix_len `0`!
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(gw_smol), 0));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(gw_smol);

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), ActiveSmolFlow> = HashMap::new();
    let udp_nat = UdpNatTable::new();

    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(64);
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    loop {
        tokio::select! {
            biased;
            maybe_pkt = from_dev.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                handle_inbound_ip_packet(
                    pkt,
                    &inbound_tag,
                    smol_now(),
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_flows,
                    &wake_tx,
                    &to_dev,
                    &udp_nat,
                    &router,
                    &outbounds,
                    &proc_mapper,
                );
                while let Ok(more) = from_dev.try_recv() {
                    handle_inbound_ip_packet(
                        more,
                        &inbound_tag,
                        smol_now(),
                        &mut iface,
                        &mut device,
                        &mut sockets,
                        &mut tcp_flows,
                        &wake_tx,
                        &to_dev,
                        &udp_nat,
                        &router,
                        &outbounds,
                        &proc_mapper,
                    );
                }
            }
            _ = wake_rx.recv() => {}
            _ = tick.tick() => {}
        }

        let now = smol_now();
        let _ = iface.poll(now, &mut device, &mut sockets);

        // Pump data between every active smoltcp TCP socket and its async proxy task
        let mut finished_keys = Vec::new();
        for (&key, flow) in tcp_flows.iter_mut() {
            let sock = sockets.get_mut::<SmolTcpSocket>(flow.handle);

            // 1. Read received application bytes out of smoltcp -> forward to proxy task with natural TCP window backpressure
            while sock.can_recv() && flow.bridge_tx.capacity() > 0 {
                let mut tmp = vec![0u8; 16384];
                match sock.recv_slice(&mut tmp) {
                    Ok(n) if n > 0 => {
                        tmp.truncate(n);
                        flow.last_active = StdInstant::now();
                        let _ = flow.bridge_tx.try_send(tmp);
                    }
                    _ => break,
                }
            }

            if !flow.client_eof_sent
                && !sock.can_recv()
                && flow.bridge_tx.capacity() > 0
                && matches!(
                    sock.state(),
                    SmolTcpState::CloseWait
                        | SmolTcpState::LastAck
                        | SmolTcpState::Closing
                        | SmolTcpState::TimeWait
                        | SmolTcpState::Closed
                )
            {
                flow.client_eof_sent = true;
                let _ = flow.bridge_tx.try_send(Vec::new());
            }

            // 2. Pull return bytes / EOF / Abort from proxy task -> write into smoltcp tx buffer
            while !flow.aborted && !flow.proxy_eof && flow.pending_to_smol.len() < 32768 {
                match flow.bridge_rx.try_recv() {
                    Ok(ProxyToSmol::Data(chunk)) => {
                        if chunk.is_empty() {
                            flow.proxy_eof = true;
                            break;
                        }
                        flow.last_active = StdInstant::now();
                        flow.pending_to_smol.extend(chunk);
                    }
                    Ok(ProxyToSmol::Eof) => {
                        flow.proxy_eof = true;
                        break;
                    }
                    Ok(ProxyToSmol::Abort) => {
                        flow.aborted = true;
                        flow.pending_to_smol.clear();
                        flow.pending_to_smol.shrink_to_fit();
                        sock.abort();
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.proxy_eof = true;
                        break;
                    }
                }
            }

            if !flow.aborted && !flow.pending_to_smol.is_empty() && sock.can_send() {
                let (s1, _) = flow.pending_to_smol.as_slices();
                if let Ok(sent) = sock.send_slice(s1) {
                    if sent > 0 {
                        flow.pending_to_smol.drain(..sent);
                        flow.last_active = StdInstant::now();
                    }
                }
            }

            if flow.pending_to_smol.is_empty() && flow.pending_to_smol.capacity() > 16384 {
                flow.pending_to_smol.shrink_to(4096);
            }

            if !flow.aborted && flow.proxy_eof && flow.pending_to_smol.is_empty() {
                sock.close();
                if flow.closing_since.is_none() {
                    flow.closing_since = Some(StdInstant::now());
                }
            }

            let state = sock.state();
            let should_reap = flow.aborted
                || matches!(state, SmolTcpState::Closed | SmolTcpState::TimeWait)
                || (matches!(state, SmolTcpState::Listen | SmolTcpState::SynReceived)
                    && flow.created_at.elapsed() > Duration::from_secs(10))
                || (flow.closing_since.is_some()
                    && ((sock.send_queue() == 0
                        && flow.last_active.elapsed() > Duration::from_secs(3))
                        || flow.closing_since.unwrap().elapsed() > Duration::from_secs(10)))
                || (matches!(
                    state,
                    SmolTcpState::FinWait1
                        | SmolTcpState::FinWait2
                        | SmolTcpState::Closing
                        | SmolTcpState::LastAck
                ) && flow.last_active.elapsed() > Duration::from_secs(15))
                || flow.last_active.elapsed() > Duration::from_secs(180);

            if should_reap {
                if !matches!(state, SmolTcpState::Closed | SmolTcpState::TimeWait) {
                    sock.abort();
                }
                finished_keys.push(key);
            }
        }

        // Poll BEFORE removing finished sockets so smoltcp emits any queued FIN / RST packets onto the wire!
        let _ = iface.poll(smol_now(), &mut device, &mut sockets);
        while let Some(tx_pkt) = device.tx_queue.pop_front() {
            let _ = to_dev.try_send(tx_pkt);
        }

        if !finished_keys.is_empty() {
            for k in finished_keys {
                if let Some(removed) = tcp_flows.remove(&k) {
                    sockets.remove(removed.handle);
                }
            }
            if tcp_flows.capacity() > 128 && tcp_flows.len() * 4 < tcp_flows.capacity() {
                tcp_flows.shrink_to(tcp_flows.len().max(64));
            }
            if device.rx_queue.is_empty() && device.rx_queue.capacity() > 512 {
                device.rx_queue.shrink_to(128);
            }
            if device.tx_queue.is_empty() && device.tx_queue.capacity() > 512 {
                device.tx_queue.shrink_to(128);
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn handle_inbound_ip_packet(
    pkt: Vec<u8>,
    inbound_tag: &str,
    now: SmolInstant,
    iface: &mut Interface,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'_>,
    tcp_flows: &mut HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), ActiveSmolFlow>,
    wake_tx: &mpsc::Sender<()>,
    to_dev: &mpsc::Sender<Vec<u8>>,
    udp_nat: &Arc<UdpNatTable>,
    router: &Arc<Router>,
    outbounds: &Arc<OutboundManager>,
    proc_mapper: &Arc<ProcessMapper>,
) {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ihl < 20 || total_len > pkt.len() || ihl > total_len {
        return;
    }
    let proto = pkt[9];
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

    // Never proxy multicast (224.0.0.0/4: SSDP, mDNS, LLMNR, IGMP), broadcast (255.255.255.255),
    // or unspecified (0.0.0.0) packets injected into the Layer-3 TUN adapter.
    if dst_ip.is_multicast()
        || dst_ip.is_broadcast()
        || dst_ip.is_unspecified()
        || src_ip.is_multicast()
        || src_ip.is_broadcast()
    {
        return;
    }

    let l4 = &pkt[ihl..total_len];

    match proto {
        1 => {
            // ICMPv4 Echo Request (type=8, code=0) -> immediate Echo Reply (type=0)
            if l4.len() >= 8 && l4[0] == 8 && l4[1] == 0 {
                let mut icmp_reply = l4.to_vec();
                icmp_reply[0] = 0; // Echo Reply
                icmp_reply[2] = 0;
                icmp_reply[3] = 0;
                let csum = internet_checksum(&icmp_reply);
                icmp_reply[2..4].copy_from_slice(&csum.to_be_bytes());
                let ip_reply = build_ipv4_packet(dst_ip, src_ip, 1, &icmp_reply);
                let _ = to_dev.try_send(ip_reply);
            }
        }
        17 => {
            // UDP Fast-Path (hijack-dns Fake-IP & single-flight bounded NAT UDP proxy)
            if l4.len() < 8 {
                return;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let ulen = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if ulen < 8 || ulen > l4.len() {
                return;
            }
            let tuple = (src_ip, src_port, dst_ip, dst_port);
            if dst_port != 53 {
                if let Some(CachedUdpAction::Drop) = udp_nat.lookup_cached_route(&tuple) {
                    return;
                }
            }

            // Backpressure guard: drop excess UDP flood packets at L3 rather than spawning unbounded tasks
            let Ok(permit) = Arc::clone(&udp_nat.worker_sem).try_acquire_owned() else {
                return;
            };

            let payload = l4[8..ulen].to_vec();
            let r = Arc::clone(router);
            let ob = Arc::clone(outbounds);
            let pm = Arc::clone(proc_mapper);
            let nat = Arc::clone(udp_nat);
            let dev_tx = to_dev.clone();
            let ib = inbound_tag.to_string();

            tokio::spawn(async move {
                let _permit = permit;

                // 1. Fast path for already-routed 4-tuple UDP streams (skips per-packet GetExtendedUdpTable syscall!)
                if dst_port != 53 {
                    if let Some(cached) = nat.lookup_cached_route(&tuple) {
                        match cached {
                            CachedUdpAction::Drop => return,
                            CachedUdpAction::Forward { tag, target } => {
                                let nat_key = (src_ip, src_port, tag);
                                if let Some(sess) = nat
                                    .get_or_open_session(nat_key, dst_ip, &target, &ob, &dev_tx)
                                    .await
                                {
                                    let _ = sess.send_to(&payload, &target).await;
                                }
                                return;
                            }
                        }
                    }
                }

                let proc_info = pm.lookup(true, src_port);
                if is_self_kernel_process(&proc_info) {
                    if dst_port != 53 {
                        nat.store_cached_route(tuple, CachedUdpAction::Drop);
                    }
                    return;
                }

                if dst_port == 53 {
                    let meta = DnsQueryMeta {
                        inbound_tag: ib,
                        process_name: proc_info
                            .as_ref()
                            .map(|p| p.process_name.clone())
                            .unwrap_or_default(),
                        process_path: proc_info
                            .as_ref()
                            .map(|p| p.exec_path.clone())
                            .unwrap_or_default(),
                        app_bundle_path: proc_info
                            .as_ref()
                            .map(|p| p.app_bundle_path.clone())
                            .unwrap_or_default(),
                    };
                    if let Ok(resp) = r.dns.exchange_wire_query(&payload, &meta).await {
                        let reply_pkt =
                            build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &resp);
                        let _ = dev_tx.send(reply_pkt).await;
                    }
                    return;
                }

                let mut ctx = RouteContext {
                    inbound_tag: ib.clone(),
                    auth_user: String::new(),
                    network: "udp".to_string(),
                    source_ip: Some(IpAddr::V4(src_ip)),
                    source_port: src_port,
                    dest_host: dst_ip.to_string(),
                    dest_ip: Some(IpAddr::V4(dst_ip)),
                    dest_port: dst_port,
                    sniffed_protocol: String::new(),
                    process: proc_info.clone(),
                };
                let sniffed_sni = sniff_udp_payload(&payload);
                if let Some(sn) = &sniffed_sni {
                    ctx.sniffed_protocol = sn.protocol.to_string();
                    ctx.dest_host = sn.domain.clone();
                }

                match r.route(&mut ctx).await {
                    RouteDecision::HijackDns => {
                        let meta = DnsQueryMeta {
                            inbound_tag: ib,
                            process_name: proc_info
                                .as_ref()
                                .map(|p| p.process_name.clone())
                                .unwrap_or_default(),
                            process_path: proc_info
                                .as_ref()
                                .map(|p| p.exec_path.clone())
                                .unwrap_or_default(),
                            app_bundle_path: proc_info
                                .as_ref()
                                .map(|p| p.app_bundle_path.clone())
                                .unwrap_or_default(),
                        };
                        if let Ok(resp) = r.dns.exchange_wire_query(&payload, &meta).await {
                            let reply_pkt =
                                build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &resp);
                            let _ = dev_tx.send(reply_pkt).await;
                        }
                    }
                    RouteDecision::Reject { .. } => {
                        nat.store_cached_route(tuple, CachedUdpAction::Drop);
                    }
                    RouteDecision::Outbound {
                        tag,
                        effective_host,
                        resolved_ip,
                        ..
                    } => {
                        let target_host = match (ob.is_direct_outbound(&tag), resolved_ip) {
                            (true, Some(ip)) if !r.dns.fakeip.is_fake_ip(ip) => ip.to_string(),
                            _ if !effective_host.is_empty() => effective_host,
                            _ => dst_ip.to_string(),
                        };
                        let target = TargetAddr::new(target_host, dst_port);
                        nat.store_cached_route(
                            tuple,
                            CachedUdpAction::Forward {
                                tag: tag.clone(),
                                target: target.clone(),
                            },
                        );
                        let nat_key = (src_ip, src_port, tag);
                        if let Some(sess) = nat
                            .get_or_open_session(nat_key, dst_ip, &target, &ob, &dev_tx)
                            .await
                        {
                            let _ = sess.send_to(&payload, &target).await;
                        }
                    }
                }
            });
        }
        6 => {
            // TCP via `smoltcp` Any-IP Virtual Stack
            if l4.len() < 20 {
                return;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            let is_syn_only = (flags & 0x12) == 0x02;
            let key = (src_ip, src_port, dst_ip, dst_port);

            let mut created_listen = false;
            if is_syn_only && !tcp_flows.contains_key(&key) {
                // Zero-allocation stateless RST+ACK fast-path for unconditionally rejected L3/L4/FakeIP TCP SYNs (e.g. port 853 DoT)
                if router.is_syn_fast_rejected(
                    inbound_tag,
                    IpAddr::V4(src_ip),
                    src_port,
                    IpAddr::V4(dst_ip),
                    dst_port,
                ) {
                    let syn_seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                    let rst_pkt = build_ipv4_tcp_rst_ack(
                        dst_ip,
                        dst_port,
                        src_ip,
                        src_port,
                        syn_seq.wrapping_add(1),
                    );
                    let _ = to_dev.try_send(rst_pkt);
                    return;
                }

                // Evict stale closing/idle flows if concurrent table reaches soft cap
                if tcp_flows.len() >= 1536 {
                    let evict_key = tcp_flows
                        .iter()
                        .filter(|(_, f)| {
                            f.closing_since.is_some()
                                || f.last_active.elapsed() > Duration::from_secs(5)
                        })
                        .min_by_key(|(_, f)| f.last_active)
                        .map(|(&k, _)| k);
                    if let Some(ek) = evict_key {
                        if let Some(evicted) = tcp_flows.remove(&ek) {
                            let s = sockets.get_mut::<SmolTcpSocket>(evicted.handle);
                            s.abort();
                            let _ = iface.poll(now, device, sockets);
                            sockets.remove(evicted.handle);
                        }
                    }
                }

                // 16 KiB RX + 32 KiB TX easily saturates multi-gigabit local virtual TUN (<0.05ms RTT)
                // while cutting per-flow smoltcp buffer footprint by >10x (48 KiB vs 512 KiB).
                let rx_buf = SmolSocketBuffer::new(vec![0u8; 16384]);
                let tx_buf = SmolSocketBuffer::new(vec![0u8; 32768]);
                let mut tcp_sock = SmolTcpSocket::new(rx_buf, tx_buf);
                tcp_sock.set_nagle_enabled(false);
                tcp_sock.set_ack_delay(None);
                tcp_sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
                tcp_sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(45)));
                let _ = tcp_sock.listen((IpAddress::Ipv4(dst_ip), dst_port));
                let handle = sockets.add(tcp_sock);

                let (to_proxy_tx, to_proxy_rx) = mpsc::channel::<Vec<u8>>(16);
                let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<ProxyToSmol>(16);

                let now_std = StdInstant::now();
                tcp_flows.insert(
                    key,
                    ActiveSmolFlow {
                        handle,
                        bridge_tx: to_proxy_tx,
                        bridge_rx: from_proxy_rx,
                        pending_to_smol: VecDeque::new(),
                        proxy_eof: false,
                        aborted: false,
                        client_eof_sent: false,
                        created_at: now_std,
                        closing_since: None,
                        last_active: now_std,
                    },
                );
                created_listen = true;

                let proc_info = proc_mapper.lookup(false, src_port);
                if is_self_kernel_process(&proc_info) {
                    if let Some(removed) = tcp_flows.remove(&key) {
                        sockets.remove(removed.handle);
                    }
                    return;
                }
                let r = Arc::clone(router);
                let ob = Arc::clone(outbounds);
                let ib = inbound_tag.to_string();
                let waker = wake_tx.clone();

                tokio::spawn(async move {
                    let _ = run_tun_tcp_proxy_tunnel(
                        ib,
                        SocketAddr::new(IpAddr::V4(src_ip), src_port),
                        dst_ip,
                        dst_port,
                        proc_info,
                        to_proxy_rx,
                        from_proxy_tx,
                        waker,
                        r,
                        ob,
                    )
                    .await;
                });
            }

            device.rx_queue.push_back(pkt[..total_len].to_vec());
            if created_listen {
                // Immediately bind this new Listen socket to its exact SYN 4-tuple before any next SYN arrives!
                let _ = iface.poll(now, device, sockets);
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tun_tcp_proxy_tunnel(
    inbound_tag: String,
    peer: SocketAddr,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    proc_info: Option<tb_procmap::ProcessInfo>,
    mut rx_from_smol: mpsc::Receiver<Vec<u8>>,
    tx_to_smol: mpsc::Sender<ProxyToSmol>,
    waker: mpsc::Sender<()>,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    // Wait up to 80ms for initial payload chunk so we can sniff TLS SNI / HTTP Host,
    // UNLESS Fake-IP already mapped `dst_ip` to a known domain and no protocol rule exists!
    let mut first_chunk: Option<Vec<u8>> = None;
    let mut sniffed_proto = String::new();
    let mut sniffed_domain = String::new();

    let need_sniff_wait = router.has_protocol_rules()
        || !router.dns.fakeip.is_fake_ip(IpAddr::V4(dst_ip))
        || router.dns.fakeip.lookup_domain(IpAddr::V4(dst_ip)).is_none();

    if need_sniff_wait {
        if let Ok(Some(chunk)) =
            tokio::time::timeout(Duration::from_millis(80), rx_from_smol.recv()).await
        {
            if let Some(sn) = sniff_tcp_payload(&chunk) {
                sniffed_proto = sn.protocol.to_string();
                sniffed_domain = sn.domain;
            }
            first_chunk = Some(chunk);
        }
    } else if let Ok(chunk) = rx_from_smol.try_recv() {
        if let Some(sn) = sniff_tcp_payload(&chunk) {
            sniffed_proto = sn.protocol.to_string();
            sniffed_domain = sn.domain;
        }
        first_chunk = Some(chunk);
    }

    let mut route_ctx = RouteContext {
        inbound_tag: inbound_tag.clone(),
        auth_user: String::new(),
        network: "tcp".to_string(),
        source_ip: Some(peer.ip()),
        source_port: peer.port(),
        dest_host: sniffed_domain,
        dest_ip: Some(IpAddr::V4(dst_ip)),
        dest_port: dst_port,
        sniffed_protocol: sniffed_proto,
        process: proc_info.clone(),
    };

    let (ob_tag, rule_summary, rule_payload, effective_host, resolved_ip) =
        match router.route(&mut route_ctx).await {
            RouteDecision::Reject { .. } | RouteDecision::HijackDns => {
                let _ = tx_to_smol.send(ProxyToSmol::Abort).await;
                let _ = waker.try_send(());
                return Ok(());
            }
            RouteDecision::Outbound {
                tag,
                rule_summary,
                rule_payload,
                effective_host,
                resolved_ip,
            } => (tag, rule_summary, rule_payload, effective_host, resolved_ip),
        };

    let display_host = if effective_host.is_empty() || effective_host.parse::<IpAddr>().is_ok() {
        String::new()
    } else {
        effective_host.clone()
    };

    let dial_host = match (outbounds.is_direct_outbound(&ob_tag), resolved_ip) {
        (true, Some(ip)) if !router.dns.fakeip.is_fake_ip(ip) => ip.to_string(),
        _ if !effective_host.is_empty() => effective_host.clone(),
        _ => dst_ip.to_string(),
    };
    let target = TargetAddr::new(dial_host, dst_port);

    let (remote_stream, chains) = match outbounds.dial_tcp_with_chain(&ob_tag, &target).await {
        Ok(res) => res,
        Err(e) => {
            tracing::error!("inbound/{inbound_tag}: using outbound/proxy[{ob_tag}]: {e:#}");
            let _ = tx_to_smol.send(ProxyToSmol::Abort).await;
            let _ = waker.try_send(());
            return Err(e);
        }
    };

    let meta = ConnectionMetadata {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_tag} (TUN)"),
        source_ip: peer.ip().to_string(),
        destination_ip: resolved_ip
            .unwrap_or(IpAddr::V4(dst_ip))
            .to_string(),
        source_port: peer.port().to_string(),
        destination_port: dst_port.to_string(),
        host: display_host,
        dns_mode: if router.dns.fakeip.is_fake_ip(IpAddr::V4(dst_ip)) {
            "fake-ip".to_string()
        } else {
            "normal".to_string()
        },
        process_path: proc_info
            .as_ref()
            .map(|p| {
                if !p.app_bundle_path.is_empty() {
                    p.app_bundle_path.clone()
                } else {
                    p.exec_path.clone()
                }
            })
            .unwrap_or_default(),
    };

    let (tracked_remote, cancel, _guard) =
        outbounds
            .tracker
            .register(remote_stream, meta, chains, rule_summary, rule_payload);
    let (mut remote_r, mut remote_w) = tokio::io::split(tracked_remote);

    let client_to_remote = async {
        if let Some(c0) = first_chunk {
            let _ = waker.try_send(());
            remote_w.write_all(&c0).await?;
            remote_w.flush().await?;
        }
        while let Some(chunk) = rx_from_smol.recv().await {
            let _ = waker.try_send(());
            if chunk.is_empty() {
                break;
            }
            remote_w.write_all(&chunk).await?;
            remote_w.flush().await?;
        }
        let _ = remote_w.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    let remote_to_client = async {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = remote_r.read(&mut buf).await?;
            if n == 0 {
                let _ = tx_to_smol.send(ProxyToSmol::Eof).await;
                let _ = waker.try_send(());
                break;
            }
            if tx_to_smol
                .send(ProxyToSmol::Data(buf[..n].to_vec()))
                .await
                .is_err()
            {
                break;
            }
            let _ = waker.try_send(());
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        _ = async { tokio::join!(client_to_remote, remote_to_client) } => {}
        _ = cancel.cancelled() => {
            let _ = tx_to_smol.send(ProxyToSmol::Abort).await;
            let _ = waker.try_send(());
        }
    }

    Ok(())
}

fn build_ipv4_tcp_rst_ack(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    ack_num: u32,
) -> Vec<u8> {
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
    tcp[8..12].copy_from_slice(&ack_num.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = 0x14; // RST | ACK

    let mut pseudo = Vec::with_capacity(32);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&(20u16).to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcsum = internet_checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcsum.to_be_bytes());

    build_ipv4_packet(src_ip, dst_ip, 6, &tcp)
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let mut udp = Vec::with_capacity(ulen as usize);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&ulen.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum optional in IPv4 (0 = disabled)
    udp.extend_from_slice(payload);
    build_ipv4_packet(src_ip, dst_ip, 17, &udp)
}

fn build_ipv4_packet(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, proto: u8, l4: &[u8]) -> Vec<u8> {
    let total_len = (20 + l4.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.push(0x45); // Version 4, IHL 5
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&rand::random::<u16>().to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt.push(64); // TTL
    pkt.push(proto);
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let hdr_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
    pkt.extend_from_slice(l4);
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn parse_tun_ipv4_config(ib: &InboundConfig) -> (Ipv4Net, u32, Vec<Ipv4Net>) {
    let cidr_str = ib
        .address
        .as_slice()
        .first()
        .or_else(|| ib.inet4_address.as_slice().first())
        .map(|s| s.as_str())
        .unwrap_or("198.51.100.1/30");
    let tun_net: Ipv4Net = cidr_str
        .parse()
        .unwrap_or_else(|_| "198.51.100.1/30".parse().unwrap());
    let mtu = ib.mtu.unwrap_or(1500).clamp(1280, 9000);

    let includes: Vec<Ipv4Net> = ib
        .route_address
        .as_slice()
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .collect();
    let excludes: Vec<Ipv4Net> = ib
        .route_exclude_address
        .as_slice()
        .iter()
        .filter_map(|s| s.parse::<Ipv4Net>().ok())
        .collect();

    let effective_routes = if ib.auto_route {
        subtract_ipv4_cidrs(&includes, &excludes)
    } else {
        Vec::new()
    };
    (tun_net, mtu, effective_routes)
}

/// Parses `networksetup -listnetworkserviceorder` stdout into `(service_name, bsd_device)` pairs,
/// ignoring disabled `(*)` services and entries without an underlying hardware BSD device.
#[cfg(any(target_os = "macos", test))]
fn parse_macos_network_service_order(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_service: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("An asterisk") {
            continue;
        }
        if let Some(rest) = line.strip_prefix('(') {
            if !line.contains("Hardware Port:") && !line.contains("Device:") {
                if let Some((num_part, svc_part)) = rest.split_once(')') {
                    let num_trim = num_part.trim();
                    let svc_trim = svc_part.trim();
                    if !num_trim.is_empty()
                        && num_trim.chars().all(|c| c.is_ascii_digit())
                        && !svc_trim.is_empty()
                    {
                        current_service = Some(svc_trim.to_string());
                    } else {
                        current_service = None;
                    }
                    continue;
                }
            }
            if let Some(svc) = current_service.take() {
                if let Some(dev_idx) = line.rfind("Device:") {
                    let after_dev = &line[dev_idx + "Device:".len()..];
                    let dev = after_dev.trim().trim_end_matches(')').trim();
                    if !dev.is_empty() {
                        out.push((svc, dev.to_string()));
                    }
                }
            }
        }
    }
    out
}

/// Builds an exact Darwin XNU `PF_ROUTE` (`RTM_VERSION = 5`) message binding an IPv4 host (`/32`)
/// or CIDR subnet (`< 32`) directly to a link-layer `utun` interface (`AF_LINK` = 18).
#[cfg(any(target_os = "macos", test))]
fn build_darwin_pf_route_msg(
    rtm_type: u8,
    net: Ipv4Net,
    if_index: u16,
    if_name: &str,
    pid: i32,
    seq: i32,
) -> ([u8; 144], usize) {
    const RTM_VERSION: u8 = 5;
    const RTF_UP: i32 = 0x1;
    const RTF_HOST: i32 = 0x4;
    const RTF_CLONING: i32 = 0x100;
    const RTF_STATIC: i32 = 0x800;
    const RTA_DST: i32 = 0x1;
    const RTA_GATEWAY: i32 = 0x2;
    const RTA_NETMASK: i32 = 0x4;
    const AF_INET_U8: u8 = 2;
    const AF_LINK_U8: u8 = 18;

    let is_host = net.prefix_len() >= 32;
    let msg_len: usize = if is_host { 128 } else { 144 };
    let flags: i32 = if is_host {
        RTF_UP | RTF_HOST | RTF_STATIC
    } else {
        RTF_UP | RTF_STATIC | RTF_CLONING
    };
    let addrs: i32 = if is_host {
        RTA_DST | RTA_GATEWAY
    } else {
        RTA_DST | RTA_GATEWAY | RTA_NETMASK
    };

    let mut buf = [0u8; 144];
    // struct rt_msghdr (92 bytes on Darwin)
    buf[0..2].copy_from_slice(&(msg_len as u16).to_ne_bytes());
    buf[2] = RTM_VERSION;
    buf[3] = rtm_type;
    buf[4..6].copy_from_slice(&if_index.to_ne_bytes());
    buf[8..12].copy_from_slice(&flags.to_ne_bytes());
    buf[12..16].copy_from_slice(&addrs.to_ne_bytes());
    buf[16..20].copy_from_slice(&pid.to_ne_bytes());
    buf[20..24].copy_from_slice(&seq.to_ne_bytes());

    // RTA_DST: struct sockaddr_in (16 bytes @ offset 92)
    let dst_octets = if is_host {
        net.addr().octets()
    } else {
        net.network().octets()
    };
    buf[92] = 16; // sin_len
    buf[93] = AF_INET_U8; // sin_family
    buf[96..100].copy_from_slice(&dst_octets);

    // RTA_GATEWAY: struct sockaddr_dl (20 bytes @ offset 108)
    let name_bytes = if_name.as_bytes();
    let nlen = name_bytes.len().min(12);
    buf[108] = 20; // sdl_len
    buf[109] = AF_LINK_U8; // sdl_family
    buf[110..112].copy_from_slice(&if_index.to_ne_bytes()); // sdl_index
    buf[113] = nlen as u8; // sdl_nlen
    buf[116..116 + nlen].copy_from_slice(&name_bytes[..nlen]); // sdl_data

    // RTA_NETMASK: struct sockaddr_in (16 bytes @ offset 128)
    if !is_host {
        buf[128] = 16; // sin_len
        buf[129] = AF_INET_U8; // sin_family
        buf[132..136].copy_from_slice(&net.netmask().octets());
    }

    (buf, msg_len)
}

// ============================================================================
// Platform TUN Device Implementations (macOS `utun` & Windows `WinTun`)
// ============================================================================

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::collections::HashSet;
    use std::ffi::{CStr, CString};
    use std::os::fd::RawFd;
    use std::process::Command;
    use tokio::io::unix::AsyncFd;

    const AF_SYSTEM: libc::c_int = 32;
    const PF_SYSTEM: libc::c_int = AF_SYSTEM;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    const RTM_ADD: u8 = 1;
    const RTM_DELETE: u8 = 2;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }

    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    struct RawFdWrapper(RawFd);
    impl std::os::fd::AsRawFd for RawFdWrapper {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }
    impl Drop for RawFdWrapper {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    fn open_pf_route_socket() -> RawFd {
        unsafe {
            let s = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_INET);
            if s >= 0 {
                let zero: libc::c_int = 0;
                let _ = libc::setsockopt(
                    s,
                    libc::SOL_SOCKET,
                    libc::SO_USELOOPBACK,
                    &zero as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            s
        }
    }

    fn pf_route_apply(
        route_fd: RawFd,
        rtm_type: u8,
        net: Ipv4Net,
        if_index: u16,
        if_name: &str,
        pid: i32,
        seq: &mut i32,
    ) -> bool {
        *seq = seq.wrapping_add(1);
        let (msg, msg_len) =
            build_darwin_pf_route_msg(rtm_type, net, if_index, if_name, pid, *seq);
        let rc = unsafe {
            libc::write(
                route_fd,
                msg.as_ptr() as *const libc::c_void,
                msg_len,
            )
        };
        if rc >= 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if rtm_type == RTM_ADD && code == libc::EEXIST => true,
            Some(code) if rtm_type == RTM_DELETE && code == libc::ESRCH => true,
            _ => false,
        }
    }

    fn active_physical_ipv4_bsd_devices() -> HashSet<String> {
        let mut active = HashSet::new();
        unsafe {
            let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
            if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
                return active;
            }
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                cur = ifa.ifa_next;
                if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                    continue;
                }
                let flags = ifa.ifa_flags as libc::c_int;
                if (flags & libc::IFF_UP) == 0
                    || (flags & libc::IFF_LOOPBACK) != 0
                    || (flags & libc::IFF_POINTOPOINT) != 0
                {
                    continue;
                }
                if (*ifa.ifa_addr).sa_family as libc::c_int != libc::AF_INET {
                    continue;
                }
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let oct = ip.octets();
                if oct[0] == 0
                    || oct[0] == 127
                    || (oct[0] == 169 && oct[1] == 254)
                    || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                {
                    continue;
                }
                if let Ok(name) = CStr::from_ptr(ifa.ifa_name).to_str() {
                    if !name.is_empty() && !name.starts_with("utun") {
                        active.insert(name.to_string());
                    }
                }
            }
            libc::freeifaddrs(ifap);
        }
        active
    }

    fn detect_target_macos_dns_services() -> Vec<String> {
        let active_devs = active_physical_ipv4_bsd_devices();
        if !active_devs.is_empty() {
            if let Ok(order_out) = Command::new("/usr/sbin/networksetup")
                .arg("-listnetworkserviceorder")
                .output()
            {
                let text = String::from_utf8_lossy(&order_out.stdout);
                let mut matched = Vec::new();
                for (svc, dev) in parse_macos_network_service_order(&text) {
                    if active_devs.contains(&dev) && !matched.contains(&svc) {
                        matched.push(svc);
                    }
                }
                if !matched.is_empty() {
                    return matched;
                }
            }
        }

        // Fallback: enumerate services via `-listallnetworkservices` + `-getinfo`
        let mut fallback = Vec::new();
        if let Ok(list_out) = Command::new("/usr/sbin/networksetup")
            .arg("-listallnetworkservices")
            .output()
        {
            let text = String::from_utf8_lossy(&list_out.stdout);
            for raw_svc in text.lines() {
                let svc = raw_svc.trim();
                if svc.is_empty() || svc.starts_with('*') || svc.starts_with("An asterisk") {
                    continue;
                }
                let has_v4 = Command::new("/usr/sbin/networksetup")
                    .args(["-getinfo", svc])
                    .output()
                    .map(|o| {
                        String::from_utf8_lossy(&o.stdout).lines().any(|ln| {
                            let t = ln.trim();
                            t.starts_with("IP address:")
                                && !t.ends_with("none")
                                && t.split(':')
                                    .nth(1)
                                    .map(|v| v.trim().contains('.'))
                                    .unwrap_or(false)
                        })
                    })
                    .unwrap_or(false);
                if has_v4 {
                    fallback.push(svc.to_string());
                }
            }
        }
        fallback
    }

    #[allow(clippy::type_complexity)]
    pub fn open_tun_device(
        ib: &InboundConfig,
        to_stack: mpsc::Sender<Vec<u8>>,
        mut from_stack: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(
        String,
        Ipv4Addr,
        u32,
        Vec<JoinHandle<()>>,
        Box<dyn FnOnce() + Send>,
    )> {
        let (tun_net, mtu, routes) = parse_tun_ipv4_config(ib);
        let local_ip = tun_net.addr();
        let peer_ip = Ipv4Addr::from(u32::from(local_ip) + 1);

        let requested_unit: u32 = ib
            .interface_name
            .as_deref()
            .and_then(|n| n.strip_prefix("utun"))
            .and_then(|num| num.parse::<u32>().ok())
            .map(|u| u + 1)
            .unwrap_or(0);

        let (fd, actual_name) = unsafe {
            let fd = libc::socket(PF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL);
            if fd < 0 {
                bail!(
                    "open PF_SYSTEM utun socket failed: {}",
                    std::io::Error::last_os_error()
                );
            }
            let mut info = CtlInfo {
                ctl_id: 0,
                ctl_name: [0u8; 96],
            };
            let name_bytes = b"com.apple.net.utun_control";
            info.ctl_name[..name_bytes.len()].copy_from_slice(name_bytes);
            if libc::ioctl(fd, CTLIOCGINFO, &mut info) < 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("ioctl CTLIOCGINFO utun_control failed: {err}");
            }

            let try_connect = |unit: u32| -> i32 {
                let addr = SockaddrCtl {
                    sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
                    sc_family: AF_SYSTEM as u8,
                    ss_sysaddr: AF_SYS_CONTROL,
                    sc_id: info.ctl_id,
                    sc_unit: unit,
                    sc_reserved: [0; 5],
                };
                libc::connect(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
                )
            };

            if try_connect(requested_unit) < 0 && (requested_unit == 0 || try_connect(0) < 0) {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("connect utun device failed (root privilege required): {err}");
            }

            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);

            let mut ifname_buf = [0u8; 64];
            let mut ifname_len: libc::socklen_t = 64;
            if libc::getsockopt(
                fd,
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                ifname_buf.as_mut_ptr() as *mut libc::c_void,
                &mut ifname_len,
            ) < 0
            {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                bail!("getsockopt UTUN_OPT_IFNAME failed: {err}");
            }
            let nul = ifname_buf
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(ifname_len as usize);
            let name = String::from_utf8_lossy(&ifname_buf[..nul]).to_string();
            (fd, name)
        };

        // Configure utun IPv4 address, netmask & MTU
        let mask = tun_net.netmask().to_string();
        let status = Command::new("/sbin/ifconfig")
            .args([
                &actual_name,
                "inet",
                &local_ip.to_string(),
                &peer_ip.to_string(),
                "netmask",
                &mask,
                "mtu",
                &mtu.to_string(),
                "up",
            ])
            .status()
            .context("execute /sbin/ifconfig on utun")?;
        if !status.success() {
            unsafe {
                libc::close(fd);
            }
            bail!("/sbin/ifconfig failed on {actual_name}");
        }

        // Install all split IPv4 routes in-process via a single BSD PF_ROUTE socket (<1.5ms for 400+ CIDRs,
        // eliminating 400+ sequential `/sbin/route` subprocess forks on macOS VPN coexistence!).
        let if_index: u16 = CString::new(actual_name.as_str())
            .ok()
            .map(|cs| unsafe { libc::if_nametoindex(cs.as_ptr()) as u16 })
            .unwrap_or(0);
        let peer_host_str = peer_ip.to_string();
        let peer_host_net = Ipv4Net::new(peer_ip, 32).unwrap();
        let mut installed_nets: Vec<Ipv4Net> = Vec::with_capacity(routes.len() + 1);
        let route_fd = if if_index != 0 {
            open_pf_route_socket()
        } else {
            -1
        };

        if route_fd >= 0 {
            let pid = std::process::id() as i32;
            let mut seq: i32 = 0;
            if pf_route_apply(
                route_fd,
                RTM_ADD,
                peer_host_net,
                if_index,
                &actual_name,
                pid,
                &mut seq,
            ) {
                installed_nets.push(peer_host_net);
            }
            for &net in &routes {
                if pf_route_apply(route_fd, RTM_ADD, net, if_index, &actual_name, pid, &mut seq) {
                    installed_nets.push(net);
                }
            }
            unsafe {
                libc::close(route_fd);
            }
        } else {
            if Command::new("/sbin/route")
                .args(["-n", "add", "-host", &peer_host_str, "-interface", &actual_name])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                installed_nets.push(peer_host_net);
            }
            for &net in &routes {
                let cidr = net.to_string();
                if Command::new("/sbin/route")
                    .args(["-n", "add", "-net", &cidr, "-interface", &actual_name])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                {
                    installed_nets.push(net);
                }
            }
        }

        // When `auto_route` is enabled, temporarily point active physical macOS network services' DNS
        // to `peer_ip` (e.g. 198.51.100.2 inside utun) so pure-TUN mode (with System Proxy disabled)
        // hijacks DNS queries even when the router's DHCP DNS is a private LAN IP (192.168.x.1 / 10.x.x.1).
        let mut saved_dns_services: Vec<(String, Vec<String>)> = Vec::new();
        if ib.auto_route {
            for svc in detect_target_macos_dns_services() {
                let prev_servers: Vec<String> = Command::new("/usr/sbin/networksetup")
                    .args(["-getdnsservers", &svc])
                    .output()
                    .map(|o| {
                        let s = String::from_utf8_lossy(&o.stdout);
                        if s.contains("There aren't any DNS Servers") {
                            Vec::new()
                        } else {
                            s.lines()
                                .map(str::trim)
                                .filter(|ip| !ip.is_empty() && !ip.starts_with("198.51.100."))
                                .map(String::from)
                                .collect()
                        }
                    })
                    .unwrap_or_default();

                let set_ok = Command::new("/usr/sbin/networksetup")
                    .args(["-setdnsservers", &svc, &peer_host_str])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if set_ok {
                    saved_dns_services.push((svc, prev_servers));
                }
            }
        }

        #[allow(deprecated)]
        let async_fd = Arc::new(AsyncFd::new(RawFdWrapper(fd))?);
        let reader_fd = Arc::clone(&async_fd);
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok(mut guard) = reader_fd.readable().await else {
                    break;
                };
                match guard.try_io(|inner| {
                    let n = unsafe {
                        libc::read(
                            inner.get_ref().0,
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                        )
                    };
                    if n < 0 {
                        Err(std::io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(n)) if n > 4 => {
                        // First 4 bytes are network-order BSD AF family (`AF_INET = 2`)
                        if buf[3] == (libc::AF_INET as u8)
                            && to_stack.send(buf[4..n].to_vec()).await.is_err() {
                                break;
                            }
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) => break,
                    Err(_would_block) => continue,
                }
            }
        });

        let writer_fd = Arc::clone(&async_fd);
        let writer_task = tokio::spawn(async move {
            let mut frame = Vec::with_capacity(65540);
            while let Some(pkt) = from_stack.recv().await {
                if pkt.is_empty() {
                    continue;
                }
                let af: u32 = if (pkt[0] >> 4) == 6 {
                    libc::AF_INET6 as u32
                } else {
                    libc::AF_INET as u32
                };
                frame.clear();
                frame.extend_from_slice(&af.to_be_bytes());
                frame.extend_from_slice(&pkt);

                loop {
                    let Ok(mut guard) = writer_fd.writable().await else {
                        return;
                    };
                    match guard.try_io(|inner| {
                        let n = unsafe {
                            libc::write(
                                inner.get_ref().0,
                                frame.as_ptr() as *const libc::c_void,
                                frame.len(),
                            )
                        };
                        if n < 0 {
                            Err(std::io::Error::last_os_error())
                        } else {
                            Ok(n as usize)
                        }
                    }) {
                        Ok(_) => break,
                        Err(_would_block) => continue,
                    }
                }
            }
        });

        let cleanup_ifname = actual_name.clone();
        let cleanup = Box::new(move || {
            for (svc, prev) in saved_dns_services {
                let mut args = vec!["-setdnsservers".to_string(), svc];
                if prev.is_empty() {
                    args.push("Empty".to_string());
                } else {
                    args.extend(prev);
                }
                let _ = Command::new("/usr/sbin/networksetup").args(&args).output();
            }
            if !installed_nets.is_empty() {
                let del_fd = if if_index != 0 {
                    open_pf_route_socket()
                } else {
                    -1
                };
                if del_fd >= 0 {
                    let pid = std::process::id() as i32;
                    let mut seq: i32 = 100_000;
                    for net in installed_nets {
                        let _ = pf_route_apply(
                            del_fd,
                            RTM_DELETE,
                            net,
                            if_index,
                            &cleanup_ifname,
                            pid,
                            &mut seq,
                        );
                    }
                    unsafe {
                        libc::close(del_fd);
                    }
                }
            }
        });

        Ok((
            actual_name,
            local_ip,
            mtu,
            vec![reader_task, writer_task],
            cleanup,
        ))
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use md5::{Digest, Md5};
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2,
        DeleteUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpForwardEntry,
        InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry, SetIpInterfaceEntry,
        SetUnicastIpAddressEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;
    const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
    const DNS_SETTING_IPV6: u64 = 0x0001;
    const DNS_SETTING_NAMESERVER: u64 = 0x0002;
    const DNS_SETTING_REGISTER_ADAPTER_NAME: u64 = 0x0020;

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
    }

    #[repr(C)]
    struct DnsInterfaceSettings {
        version: u32,
        flags: u64,
        domain: *const u16,
        name_server: *const u16,
        search_list: *const u16,
        registration_enabled: u32,
        register_adapter_name: u32,
        enable_llmnr: u32,
        query_adapter_name: u32,
        profile_name_server: *const u16,
    }

    const _: [(); 16] = [(); std::mem::size_of::<Guid>()];
    #[cfg(target_pointer_width = "64")]
    const _: [(); 64] = [(); std::mem::size_of::<DnsInterfaceSettings>()];

    #[derive(Clone, Copy)]
    struct SendableRouteRow(MIB_IPFORWARD_ROW2);
    unsafe impl Send for SendableRouteRow {}

    #[derive(Clone, Copy)]
    struct SendableAddrRow(MIB_UNICASTIPADDRESS_ROW);
    unsafe impl Send for SendableAddrRow {}

    fn deterministic_wintun_guid(name: &str) -> Guid {
        let mut hasher = Md5::new();
        hasher.update(b"wintun");
        hasher.update(name.as_bytes());
        let sum = hasher.finalize();
        Guid {
            d1: u32::from_le_bytes([sum[0], sum[1], sum[2], sum[3]]),
            d2: u16::from_le_bytes([sum[4], sum[5]]),
            d3: u16::from_le_bytes([sum[6], sum[7]]),
            d4: [sum[8], sum[9], sum[10], sum[11], sum[12], sum[13], sum[14], sum[15]],
        }
    }

    /// Configures WinTun adapter DNS directly in-process via `iphlpapi.dll` (`SetInterfaceDnsSettings`, Win10 1809+ / Win11),
    /// eliminating synchronous `netsh.exe` startup stalls during PnP adapter registration.
    unsafe fn try_set_interface_dns_in_process(
        adapter_luid: &NET_LUID_LH,
        fallback_guid: Guid,
        ipv4_dns: &str,
    ) -> bool {
        type ConvertLuidToGuidFn =
            unsafe extern "system" fn(*const NET_LUID_LH, *mut Guid) -> u32;
        type SetInterfaceDnsSettingsFn =
            unsafe extern "system" fn(Guid, *const DnsInterfaceSettings) -> u32;

        let dll_w: [u16; 13] = [
            b'i' as u16, b'p' as u16, b'h' as u16, b'l' as u16, b'p' as u16, b'a' as u16,
            b'p' as u16, b'i' as u16, b'.' as u16, b'd' as u16, b'l' as u16, b'l' as u16, 0,
        ];
        let mut h_mod = GetModuleHandleW(dll_w.as_ptr());
        if h_mod.is_null() {
            h_mod = LoadLibraryW(dll_w.as_ptr());
        }
        if h_mod.is_null() {
            return false;
        }
        let Some(set_dns_proc) = GetProcAddress(h_mod, c"SetInterfaceDnsSettings".as_ptr().cast()) else {
            return false;
        };
        let set_dns: SetInterfaceDnsSettingsFn = std::mem::transmute(set_dns_proc);

        let mut target_guid = fallback_guid;
        if let Some(conv_proc) = GetProcAddress(h_mod, c"ConvertInterfaceLuidToGuid".as_ptr().cast()) {
            let conv: ConvertLuidToGuidFn = std::mem::transmute(conv_proc);
            let mut resolved: Guid = std::mem::zeroed();
            if conv(adapter_luid as *const _, &mut resolved as *mut _) == 0 {
                target_guid = resolved;
            }
        }

        let ns_w: Vec<u16> = ipv4_dns.encode_utf16().chain(std::iter::once(0)).collect();
        let empty_w: [u16; 1] = [0];

        let v4_settings = DnsInterfaceSettings {
            version: DNS_INTERFACE_SETTINGS_VERSION1,
            flags: DNS_SETTING_NAMESERVER | DNS_SETTING_REGISTER_ADAPTER_NAME,
            domain: std::ptr::null(),
            name_server: ns_w.as_ptr(),
            search_list: std::ptr::null(),
            registration_enabled: 0,
            register_adapter_name: 0,
            enable_llmnr: 0,
            query_adapter_name: 0,
            profile_name_server: std::ptr::null(),
        };
        let rc_v4 = set_dns(target_guid, &v4_settings as *const _);

        let v6_settings = DnsInterfaceSettings {
            version: DNS_INTERFACE_SETTINGS_VERSION1,
            flags: DNS_SETTING_IPV6 | DNS_SETTING_NAMESERVER,
            domain: std::ptr::null(),
            name_server: empty_w.as_ptr(),
            search_list: std::ptr::null(),
            registration_enabled: 0,
            register_adapter_name: 0,
            enable_llmnr: 0,
            query_adapter_name: 0,
            profile_name_server: std::ptr::null(),
        };
        let _ = set_dns(target_guid, &v6_settings as *const _);

        rc_v4 == 0
    }

    /// Bounded fallback for pre-1809 Windows 10 systems lacking `SetInterfaceDnsSettings`:
    /// never blocks longer than `max_wait`.
    fn run_netsh_dns_bounded(adapter_name: &str, gateway_ip: &Ipv4Addr, max_wait: Duration) {
        let Ok(mut child) = Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "interface",
                "ipv4",
                "set",
                "dnsservers",
                &format!("name={adapter_name}"),
                "source=static",
                &format!("address={gateway_ip}"),
                "register=none",
                "validate=no",
            ])
            .spawn()
        else {
            return;
        };

        let deadline = StdInstant::now() + max_wait;
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => {
                    if StdInstant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn open_tun_device(
        ib: &InboundConfig,
        to_stack: mpsc::Sender<Vec<u8>>,
        mut from_stack: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(
        String,
        Ipv4Addr,
        u32,
        Vec<JoinHandle<()>>,
        Box<dyn FnOnce() + Send>,
    )> {
        let (tun_net, mtu, routes) = parse_tun_ipv4_config(ib);
        let local_ip = tun_net.addr();
        let adapter_name = ib
            .interface_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "MyHomeIP Tunnel".to_string());

        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let dll_path = exe_dir
            .as_ref()
            .map(|d| d.join("wintun.dll"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::path::PathBuf::from("wintun.dll"));

        unsafe {
            let lib = Arc::new(
                libloading::Library::new(&dll_path)
                    .with_context(|| format!("load wintun.dll from {}", dll_path.display()))?,
            );

            let create_adapter: libloading::Symbol<
                unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> WintunAdapterHandle,
            > = lib.get(b"WintunCreateAdapter\0")?;
            let close_adapter: libloading::Symbol<unsafe extern "system" fn(WintunAdapterHandle)> =
                lib.get(b"WintunCloseAdapter\0")?;
            let start_session: libloading::Symbol<
                unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle,
            > = lib.get(b"WintunStartSession\0")?;
            let end_session: libloading::Symbol<unsafe extern "system" fn(WintunSessionHandle)> =
                lib.get(b"WintunEndSession\0")?;
            let get_adapter_luid: libloading::Symbol<
                unsafe extern "system" fn(WintunAdapterHandle, *mut NET_LUID_LH),
            > = lib.get(b"WintunGetAdapterLUID\0")?;
            let get_read_event: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle) -> *mut c_void,
            > = lib.get(b"WintunGetReadWaitEvent\0")?;
            let recv_pkt: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8,
            > = lib.get(b"WintunReceivePacket\0")?;
            let release_recv: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *const u8),
            > = lib.get(b"WintunReleaseReceivePacket\0")?;
            let alloc_send: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8,
            > = lib.get(b"WintunAllocateSendPacket\0")?;
            let send_pkt: libloading::Symbol<
                unsafe extern "system" fn(WintunSessionHandle, *const u8),
            > = lib.get(b"WintunSendPacket\0")?;

            let name_w: Vec<u16> = adapter_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let tunnel_w: Vec<u16> = "MyHomeIP"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let guid = deterministic_wintun_guid(&adapter_name);

            let adapter = create_adapter(name_w.as_ptr(), tunnel_w.as_ptr(), &guid);
            if adapter.is_null() {
                bail!("WintunCreateAdapter failed (Administrator privilege required)");
            }
            let session = start_session(adapter, 0x20_0000);
            if session.is_null() {
                close_adapter(adapter);
                bail!("WintunStartSession failed");
            }

            let mut adapter_luid: NET_LUID_LH = std::mem::zeroed();
            get_adapter_luid(adapter, &mut adapter_luid);

            // 1. Configure static IPv4 address in-process (<0.2ms, zero DAD delay via IpDadStatePreferred)
            let mut addr_row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut addr_row);
            addr_row.InterfaceLuid = adapter_luid;
            addr_row.Address.Ipv4.sin_family = AF_INET;
            addr_row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(local_ip.octets());
            addr_row.OnLinkPrefixLength = tun_net.prefix_len();
            addr_row.DadState = IpDadStatePreferred;
            let addr_rc = CreateUnicastIpAddressEntry(&addr_row);
            if addr_rc == ERROR_OBJECT_ALREADY_EXISTS {
                let _ = SetUnicastIpAddressEntry(&addr_row);
            }
            let sendable_addr = SendableAddrRow(addr_row);

            // 2. Configure MTU and interface metric=1 in-process via SetIpInterfaceEntry (<0.2ms)
            let mut if_row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut if_row);
            if_row.Family = AF_INET;
            if_row.InterfaceLuid = adapter_luid;
            if GetIpInterfaceEntry(&mut if_row) == 0 {
                if_row.NlMtu = mtu;
                if_row.SitePrefixLength = 0;
                if ib.auto_route {
                    if_row.UseAutomaticMetric = 0;
                    if_row.Metric = 1;
                }
                let _ = SetIpInterfaceEntry(&mut if_row);
            }

            // 3. Add all split IPv4 routes in-process via CreateIpForwardEntry2 (<1ms total instead of 180x netsh.exe!)
            let gateway_ip = Ipv4Addr::from(u32::from(local_ip) + 1);
            let mut added_routes: Vec<SendableRouteRow> = Vec::with_capacity(routes.len());
            for net in &routes {
                let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
                InitializeIpForwardEntry(&mut row);
                row.InterfaceLuid = adapter_luid;
                row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
                row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                    u32::from_ne_bytes(net.network().octets());
                row.DestinationPrefix.PrefixLength = net.prefix_len();
                row.NextHop.Ipv4.sin_family = AF_INET;
                row.NextHop.Ipv4.sin_addr.S_un.S_addr =
                    u32::from_ne_bytes(gateway_ip.octets());
                row.Metric = 0;
                let rc = CreateIpForwardEntry2(&row);
                // 0 = NO_ERROR, 5010 = ERROR_OBJECT_ALREADY_EXISTS
                if rc == 0 || rc == ERROR_OBJECT_ALREADY_EXISTS {
                    added_routes.push(SendableRouteRow(row));
                }
            }

            // 4. Point WinTun adapter DNS to synthetic hijack-dns peer IP in-process via SetInterfaceDnsSettings
            // (eliminating synchronous netsh.exe PnP stalls on Win10 1809+ / Win11; bounded 2.5s fallback otherwise).
            let mut used_inproc_dns = false;
            if ib.auto_route {
                let gw_str = gateway_ip.to_string();
                if try_set_interface_dns_in_process(&adapter_luid, guid, &gw_str) {
                    used_inproc_dns = true;
                } else {
                    run_netsh_dns_bounded(&adapter_name, &gateway_ip, Duration::from_millis(2500));
                }
            }

            let stop_flag = Arc::new(AtomicBool::new(false));
            let session_usize = session as usize;
            let adapter_usize = adapter as usize;
            let read_event_usize = get_read_event(session) as usize;
            let recv_fn = *recv_pkt;
            let rel_fn = *release_recv;
            let alloc_fn = *alloc_send;
            let send_fn = *send_pkt;
            let end_fn = *end_session;
            let close_fn = *close_adapter;

            let stop_rx = Arc::clone(&stop_flag);
            let lib_rx = Arc::clone(&lib);
            std::thread::spawn(move || {
                let _keep = lib_rx;
                let sess = session_usize as WintunSessionHandle;
                let evt = read_event_usize as *mut c_void;
                while !stop_rx.load(Ordering::Acquire) {
                    let mut pkt_size = 0u32;
                    let ptr = recv_fn(sess, &mut pkt_size);
                    if !ptr.is_null() {
                        let slice = std::slice::from_raw_parts(ptr, pkt_size as usize).to_vec();
                        rel_fn(sess, ptr);
                        if to_stack.blocking_send(slice).is_err() {
                            break;
                        }
                    } else {
                        WaitForSingleObject(evt, 50);
                    }
                }
            });

            let stop_tx = Arc::clone(&stop_flag);
            let lib_tx = Arc::clone(&lib);
            let writer_task = tokio::spawn(async move {
                let _keep = lib_tx;
                while let Some(pkt) = from_stack.recv().await {
                    if stop_tx.load(Ordering::Acquire) {
                        break;
                    }
                    let sess = session_usize as WintunSessionHandle;
                    let ptr = alloc_fn(sess, pkt.len() as u32);
                    if !ptr.is_null() {
                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
                        send_fn(sess, ptr);
                    }
                }
            });

            let cleanup_luid_val = adapter_luid.Value;
            let cleanup = Box::new(move || {
                let _keep = lib;
                stop_flag.store(true, Ordering::Release);
                if used_inproc_dns {
                    let luid = NET_LUID_LH {
                        Value: cleanup_luid_val,
                    };
                    let _ = try_set_interface_dns_in_process(&luid, guid, "");
                }
                for r in added_routes {
                    let _ = DeleteIpForwardEntry2(&r.0);
                }
                let _ = DeleteUnicastIpAddressEntry(&sendable_addr.0);
                end_fn(session_usize as WintunSessionHandle);
                close_fn(adapter_usize as WintunAdapterHandle);
            });

            Ok((adapter_name, local_ip, mtu, vec![writer_task], cleanup))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;
    #[allow(clippy::type_complexity)]
    pub fn open_tun_device(
        _ib: &InboundConfig,
        _to_stack: mpsc::Sender<Vec<u8>>,
        _from_stack: mpsc::Receiver<Vec<u8>>,
    ) -> Result<(
        String,
        Ipv4Addr,
        u32,
        Vec<JoinHandle<()>>,
        Box<dyn FnOnce() + Send>,
    )> {
        bail!("TUN is supported on macOS and Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
    use tb_dns::{
        build_dns_query, parse_dns_answer_ips, DnsEngine, QTYPE_A, QTYPE_AAAA, QTYPE_HTTPS,
        QTYPE_SVCB,
    };
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn cidr_subtraction_excludes_private_and_vpn_ranges() {
        let inc = vec![
            "0.0.0.0/1".parse().unwrap(),
            "128.0.0.0/1".parse().unwrap(),
        ];
        let exc = vec![
            "10.0.0.0/8".parse().unwrap(),
            "100.64.0.0/10".parse().unwrap(),
            "192.168.0.0/16".parse().unwrap(),
        ];
        let res = subtract_ipv4_cidrs(&inc, &exc);
        assert!(res.iter().any(|n| n.contains(&Ipv4Addr::new(1, 1, 1, 1))));
        assert!(res.iter().any(|n| n.contains(&Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!res.iter().any(|n| n.contains(&Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!res
            .iter()
            .any(|n| n.contains(&Ipv4Addr::new(100, 100, 100, 100))));
        assert!(!res
            .iter()
            .any(|n| n.contains(&Ipv4Addr::new(192, 168, 1, 1))));
    }

    fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // ServerName extension (0x0000)
        let mut sni_ext_data = Vec::new();
        let list_len = (3 + sni_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_data);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        ch_body.extend_from_slice(&[0x11u8; 32]); // random
        ch_body.push(0x00); // session_id len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        ch_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        ch_body.push(0x01); // compression_methods len
        ch_body.push(0x00); // null compression
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let ch_len = ch_body.len() as u32;
        hs.push(((ch_len >> 16) & 0xff) as u8);
        hs.push(((ch_len >> 8) & 0xff) as u8);
        hs.push((ch_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[allow(clippy::too_many_arguments)]
    async fn drive_raw_tun_tcp_exchange(
        client_ip: Ipv4Addr,
        client_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        tx_payload: &[u8],
        expected_rx_len: usize,
        to_tun: &mpsc::Sender<Vec<u8>>,
        from_tun: &mut mpsc::Receiver<Vec<u8>>,
    ) -> Vec<u8> {
        let epoch = StdInstant::now();
        let now_fn = || SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);

        let mut c_dev = VirtualIpDevice::new(1500);
        let mut c_cfg = SmolConfig::new(HardwareAddress::Ip);
        c_cfg.random_seed = 0x5152_5354;
        let mut c_iface = Interface::new(c_cfg, &mut c_dev, now_fn());
        let co = client_ip.octets();
        c_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::v4(co[0], co[1], co[2], co[3]),
                30,
            ));
        });
        let _ = c_iface
            .routes_mut()
            .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(198, 51, 100, 1));

        let mut c_sockets = SocketSet::new(vec![]);
        let mut c_sock = SmolTcpSocket::new(
            SmolSocketBuffer::new(vec![0u8; 262144]),
            SmolSocketBuffer::new(vec![0u8; 262144]),
        );
        c_sock.set_nagle_enabled(false);
        c_sock.set_ack_delay(None);
        let d_oct = dst_ip.octets();
        c_sock
            .connect(
                c_iface.context(),
                (
                    IpAddress::v4(d_oct[0], d_oct[1], d_oct[2], d_oct[3]),
                    dst_port,
                ),
                (IpAddress::v4(co[0], co[1], co[2], co[3]), client_port),
            )
            .expect("client smoltcp connect");
        let c_handle = c_sockets.add(c_sock);

        let mut sent_offset = 0usize;
        let mut fin_sent = false;
        let mut received = Vec::with_capacity(expected_rx_len);
        let deadline = StdInstant::now() + Duration::from_secs(8);

        while received.len() < expected_rx_len {
            assert!(
                StdInstant::now() < deadline,
                "TUN raw IPv4 TCP exchange timed out (sent {}/{}, received {}/{})",
                sent_offset,
                tx_payload.len(),
                received.len(),
                expected_rx_len
            );

            let _ = c_iface.poll(now_fn(), &mut c_dev, &mut c_sockets);
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                to_tun.send(pkt).await.expect("send raw IPv4 packet to TUN");
            }

            {
                let sock = c_sockets.get_mut::<SmolTcpSocket>(c_handle);
                while sent_offset < tx_payload.len() && sock.can_send() {
                    let n = sock
                        .send_slice(&tx_payload[sent_offset..])
                        .expect("client send_slice");
                    if n == 0 {
                        break;
                    }
                    sent_offset += n;
                }
                if sent_offset == tx_payload.len() && !fin_sent && sock.may_send() {
                    sock.close();
                    fin_sent = true;
                }
                while sock.can_recv() {
                    let mut tmp = vec![0u8; 32768];
                    let n = sock.recv_slice(&mut tmp).expect("client recv_slice");
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&tmp[..n]);
                }
            }

            let _ = c_iface.poll(now_fn(), &mut c_dev, &mut c_sockets);
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                to_tun.send(pkt).await.expect("send raw IPv4 packet to TUN");
            }

            if received.len() >= expected_rx_len {
                break;
            }

            match tokio::time::timeout(Duration::from_millis(5), from_tun.recv()).await {
                Ok(Some(rx_pkt)) => {
                    c_dev.rx_queue.push_back(rx_pkt);
                    while let Ok(more) = from_tun.try_recv() {
                        c_dev.rx_queue.push_back(more);
                    }
                }
                Ok(None) => panic!("TUN packet engine closed unexpectedly"),
                Err(_) => {}
            }
        }
        received
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tun_raw_ipv4_tcp_handshake_tls_sni_fakeip_dns_direct_and_backpressure() {
        // 1. Start mock upstream target TCP server that echoes back deterministic 512 KiB payload
        let target_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_ln.local_addr().unwrap().port();

        const UPLOAD_BODY_LEN: usize = 512 * 1024;
        const DOWNLOAD_LEN: usize = 512 * 1024;

        let ch_prefix = build_minimal_tls_client_hello("morepilot.nodesk.example");
        let expected_total_upload = ch_prefix.len() + UPLOAD_BODY_LEN;

        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = target_ln.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = vec![0u8; 32768];
                    while let Ok(n) = s.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if buf == b"PING_FAKEIP_DIRECT\n" {
                            let _ = s.write_all(b"PONG_FAKEIP_DIRECT\n").await;
                            let _ = s.shutdown().await;
                            return;
                        }
                        if buf.starts_with(b"FLOW-") && buf.len() >= 10 {
                            let mut ack = b"ACK-".to_vec();
                            ack.extend_from_slice(&buf[..10]);
                            let _ = s.write_all(&ack).await;
                            let _ = s.shutdown().await;
                            return;
                        }
                    }
                    if buf.len() == expected_total_upload {
                        let mut reply = vec![0u8; DOWNLOAD_LEN];
                        for (i, b) in reply.iter_mut().enumerate() {
                            *b = ((i * 31 + 7) & 0xff) as u8;
                        }
                        let _ = s.write_all(&reply).await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });

        // 2. Start mock `dns-direct` UDP DNS server that resolves `.invalid` domain to 127.0.0.1
        // (`.invalid` is guaranteed by RFC 6761 to NEVER resolve via OS `getaddrinfo()`!)
        let dns_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let dns_port = dns_sock.local_addr().unwrap().port();
        let dns_hits = Arc::new(AtomicUsize::new(0));
        {
            let sock = Arc::clone(&dns_sock);
            let hits = Arc::clone(&dns_hits);
            tokio::spawn(async move {
                let mut qbuf = [0u8; 512];
                while let Ok((n, peer)) = sock.recv_from(&mut qbuf).await {
                    if n < 17 {
                        continue;
                    }
                    hits.fetch_add(1, AtomicOrdering::Relaxed);
                    let mut pos = 12usize;
                    while pos < n && qbuf[pos] != 0 {
                        pos += 1 + (qbuf[pos] as usize);
                    }
                    let qend = (pos + 5).min(n);
                    let mut resp = Vec::with_capacity(qend + 16);
                    resp.extend_from_slice(&[
                        qbuf[0], qbuf[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
                        0x00,
                    ]);
                    resp.extend_from_slice(&qbuf[12..qend]);
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
                        127, 0, 0, 1,
                    ]);
                    let _ = sock.send_to(&resp, peer).await;
                }
            });
        }

        // 3. Build KernelConfig with Fake-IP + `dns-direct` (`default_domain_resolver`) + `block` final route
        let raw_cfg = serde_json::json!({
            "dns": {
                "servers": [
                    {
                        "tag": "dns-direct",
                        "type": "udp",
                        "server": "127.0.0.1",
                        "server_port": dns_port
                    },
                    {
                        "tag": "dns-fakeip",
                        "type": "fakeip",
                        "inet4_range": "198.18.0.0/15"
                    }
                ],
                "rules": [
                    {
                        "action": "predefined",
                        "inbound": ["tun-test"],
                        "query_type": ["HTTPS", "SVCB"],
                        "rcode": "NOERROR"
                    },
                    {
                        "inbound": ["tun-test"],
                        "query_type": ["A", "AAAA"],
                        "server": "dns-fakeip"
                    }
                ],
                "final": "dns-direct"
            },
            "outbounds": [
                { "type": "direct", "tag": "direct-nic" },
                { "type": "block", "tag": "block" }
            ],
            "route": {
                "default_domain_resolver": "dns-direct",
                "rules": [
                    { "inbound": ["tun-test"], "port": [53], "action": "hijack-dns" },
                    { "inbound": ["tun-test"], "action": "sniff" },
                    {
                        "domain_suffix": ["nodesk.example", "intranet-only.invalid"],
                        "outbound": "direct-nic"
                    },
                    {
                        "ip_cidr": ["127.0.0.1/32"],
                        "port": [target_port],
                        "outbound": "direct-nic"
                    }
                ],
                "final": "block"
            }
        });
        let cfg: KernelConfig = serde_json::from_value(raw_cfg).unwrap();
        let rule_sets = Router::load_rule_sets(&cfg).unwrap();
        let outbounds = OutboundManager::from_kernel_config(&cfg).unwrap();
        let dns =
            DnsEngine::from_kernel_config(&cfg, Arc::clone(&outbounds), Arc::clone(&rule_sets))
                .unwrap();
        let resolver_arc: Arc<dyn tb_outbound::OutboundDomainResolver> = Arc::clone(&dns) as _;
        outbounds.set_domain_resolver(Arc::downgrade(&resolver_arc));
        let router =
            Router::from_kernel_config(&cfg, Arc::clone(&dns), Arc::clone(&outbounds), rule_sets)
                .unwrap();
        let proc_mapper = Arc::new(ProcessMapper::new());

        let (to_tun_tx, to_tun_rx) = mpsc::channel::<Vec<u8>>(4096);
        let (from_tun_tx, mut from_tun_rx) = mpsc::channel::<Vec<u8>>(4096);

        let engine_task = tokio::spawn(run_tun_packet_engine(
            "tun-test".to_string(),
            Ipv4Addr::new(198, 51, 100, 1),
            1500,
            to_tun_rx,
            from_tun_tx,
            router,
            outbounds,
            proc_mapper,
        ));

        // === Subtest A: Real-IP destination + TLS ClientHello SNI (`morepilot.nodesk.example`) + 512 KiB bi-directional transfer ===
        let mut full_upload = ch_prefix.clone();
        for i in 0..UPLOAD_BODY_LEN {
            full_upload.push(((i * 17 + 3) & 0xff) as u8);
        }
        let downloaded = drive_raw_tun_tcp_exchange(
            Ipv4Addr::new(198, 51, 100, 2),
            40100,
            Ipv4Addr::new(127, 0, 0, 1),
            target_port,
            &full_upload,
            DOWNLOAD_LEN,
            &to_tun_tx,
            &mut from_tun_rx,
        )
        .await;
        assert_eq!(downloaded.len(), DOWNLOAD_LEN);
        for (i, &b) in downloaded.iter().enumerate() {
            assert_eq!(b, ((i * 31 + 7) & 0xff) as u8, "byte mismatch at offset {i}");
        }
        // Because dst_ip (127.0.0.1) was already a real non-Fake-IP, `direct-nic` reused it directly with zero DNS queries!
        assert_eq!(dns_hits.load(AtomicOrdering::Relaxed), 0);

        // === Subtest B: Preceding `HTTPS/SVCB predefined NOERROR` rule must ONLY match HTTPS/SVCB and NEVER swallow `A` Fake-IP! ===
        for (idx, blocked_qtype) in [QTYPE_HTTPS, QTYPE_SVCB, QTYPE_AAAA].into_iter().enumerate() {
            let qwire = build_dns_query("api.intranet-only.invalid", blocked_qtype);
            let qpkt = build_ipv4_udp_packet(
                Ipv4Addr::new(198, 51, 100, 2),
                52900 + idx as u16,
                Ipv4Addr::new(198, 51, 100, 2),
                53,
                &qwire,
            );
            to_tun_tx.send(qpkt).await.unwrap();
            let r_ip = tokio::time::timeout(Duration::from_secs(2), from_tun_rx.recv())
                .await
                .expect("timeout waiting for HTTPS/SVCB/AAAA DNS reply")
                .expect("TUN closed");
            let r_ihl = ((r_ip[0] & 0x0f) as usize) * 4;
            let r_dns = &r_ip[r_ihl + 8..];
            assert_eq!(r_dns[3] & 0x0f, 0, "expected NOERROR rcode");
            let answers = parse_dns_answer_ips(r_dns, blocked_qtype).unwrap();
            assert!(
                answers.is_empty(),
                "expected 0 answers for qtype {blocked_qtype}, got {answers:?}"
            );
        }

        let dns_wire = build_dns_query("api.intranet-only.invalid", QTYPE_A);
        let udp_dns_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 51, 100, 2),
            53000,
            Ipv4Addr::new(198, 51, 100, 1),
            53,
            &dns_wire,
        );
        to_tun_tx.send(udp_dns_pkt).await.unwrap();
        let dns_ip_reply = tokio::time::timeout(Duration::from_secs(2), from_tun_rx.recv())
            .await
            .expect("timeout waiting for TUN hijack-dns reply")
            .expect("TUN closed");
        assert_eq!(dns_ip_reply[9], 17, "expected UDP DNS response");
        let ihl = ((dns_ip_reply[0] & 0x0f) as usize) * 4;
        let dns_payload = &dns_ip_reply[ihl + 8..];
        let fake_ips = parse_dns_answer_ips(dns_payload, QTYPE_A).unwrap();
        let IpAddr::V4(fake_v4) = fake_ips[0] else {
            panic!("expected IPv4 Fake-IP");
        };
        assert_eq!(fake_v4.octets()[0], 198);
        assert!(fake_v4.octets()[1] == 18 || fake_v4.octets()[1] == 19);

        let pong = drive_raw_tun_tcp_exchange(
            Ipv4Addr::new(198, 51, 100, 2),
            40101,
            fake_v4,
            target_port,
            b"PING_FAKEIP_DIRECT\n",
            b"PONG_FAKEIP_DIRECT\n".len(),
            &to_tun_tx,
            &mut from_tun_rx,
        )
        .await;
        assert_eq!(&pong, b"PONG_FAKEIP_DIRECT\n");
        assert!(
            dns_hits.load(AtomicOrdering::Relaxed) >= 1,
            "expected direct-nic to resolve Fake-IP domain via dns-direct OutboundDomainResolver"
        );

        // === Subtest C: Truly simultaneous burst of 4 TCP SYNs to identical (dst_ip, dst_port) ===
        {
            let epoch = StdInstant::now();
            let now_fn = || SmolInstant::from_millis(epoch.elapsed().as_millis() as i64);
            let mut c_dev = VirtualIpDevice::new(1500);
            let mut c_cfg = SmolConfig::new(HardwareAddress::Ip);
            c_cfg.random_seed = 0x7788_99aa;
            let mut c_iface = Interface::new(c_cfg, &mut c_dev, now_fn());
            c_iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 51, 100, 2), 30));
            });
            let _ = c_iface
                .routes_mut()
                .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(198, 51, 100, 1));

            let mut c_sockets = SocketSet::new(vec![]);
            let ports = [41001u16, 41002, 41003, 41004];
            let mut handles = Vec::new();
            for &p in &ports {
                let mut s = SmolTcpSocket::new(
                    SmolSocketBuffer::new(vec![0u8; 65536]),
                    SmolSocketBuffer::new(vec![0u8; 65536]),
                );
                s.connect(
                    c_iface.context(),
                    (IpAddress::v4(127, 0, 0, 1), target_port),
                    (IpAddress::v4(198, 51, 100, 2), p),
                )
                .unwrap();
                handles.push((p, c_sockets.add(s), false, Vec::<u8>::new()));
            }
            // Emit all 4 SYN packets in a single burst into TUN before reading any reply!
            let _ = c_iface.poll(now_fn(), &mut c_dev, &mut c_sockets);
            assert_eq!(c_dev.tx_queue.len(), 4, "expected 4 simultaneous SYN packets");
            while let Some(pkt) = c_dev.tx_queue.pop_front() {
                to_tun_tx.send(pkt).await.unwrap();
            }

            let deadline = StdInstant::now() + Duration::from_secs(6);
            while handles.iter().any(|(_, _, _, rx)| rx.len() < 14) {
                assert!(StdInstant::now() < deadline, "simultaneous 4-SYN burst timed out");
                let _ = c_iface.poll(now_fn(), &mut c_dev, &mut c_sockets);
                for (p, h, sent, rx) in &mut handles {
                    let sock = c_sockets.get_mut::<SmolTcpSocket>(*h);
                    if !*sent && sock.can_send() {
                        let msg = format!("FLOW-{p}");
                        assert_eq!(sock.send_slice(msg.as_bytes()).unwrap(), msg.len());
                        sock.close();
                        *sent = true;
                    }
                    while sock.can_recv() {
                        let mut tmp = [0u8; 64];
                        let n = sock.recv_slice(&mut tmp).unwrap();
                        if n == 0 {
                            break;
                        }
                        rx.extend_from_slice(&tmp[..n]);
                    }
                }
                let _ = c_iface.poll(now_fn(), &mut c_dev, &mut c_sockets);
                while let Some(pkt) = c_dev.tx_queue.pop_front() {
                    to_tun_tx.send(pkt).await.unwrap();
                }
                if let Ok(Some(rx_pkt)) =
                    tokio::time::timeout(Duration::from_millis(5), from_tun_rx.recv()).await
                {
                    c_dev.rx_queue.push_back(rx_pkt);
                    while let Ok(more) = from_tun_rx.try_recv() {
                        c_dev.rx_queue.push_back(more);
                    }
                }
            }
            for (p, _, _, rx) in &handles {
                assert_eq!(rx, format!("ACK-FLOW-{p}").as_bytes());
            }
        }

        drop(to_tun_tx);
        let _ = engine_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn udp_burst_multicast_and_ephemeral_port_storm_never_explodes_sockets() {
        let echo_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_udp.local_addr().unwrap().port();
        let echo_rx_count = Arc::new(AtomicUsize::new(0));
        let echo_cnt_bg = Arc::clone(&echo_rx_count);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
                echo_cnt_bg.fetch_add(1, AtomicOrdering::Relaxed);
                let _ = echo_udp.send_to(&buf[..n], peer).await;
            }
        });

        let raw_cfg = serde_json::json!({
            "outbounds": [{ "type": "direct", "tag": "direct-nic" }],
            "route": { "final": "direct-nic" }
        });
        let kcfg: KernelConfig = serde_json::from_value(raw_cfg).unwrap();
        let rs = Router::load_rule_sets(&kcfg).unwrap();
        let ob = OutboundManager::from_kernel_config(&kcfg).unwrap();
        let dns = DnsEngine::from_kernel_config(&kcfg, Arc::clone(&ob), Arc::clone(&rs)).unwrap();
        let router = Router::from_kernel_config(&kcfg, dns, Arc::clone(&ob), rs).unwrap();
        let pm = Arc::new(ProcessMapper::new());

        let (to_tun_tx, to_tun_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (from_tun_tx, mut from_tun_rx) = mpsc::channel::<Vec<u8>>(2048);
        let replies = Arc::new(AtomicUsize::new(0));
        let replies_bg = Arc::clone(&replies);
        tokio::spawn(async move {
            while from_tun_rx.recv().await.is_some() {
                replies_bg.fetch_add(1, AtomicOrdering::Relaxed);
            }
        });

        let engine = tokio::spawn(run_tun_packet_engine(
            "tun-test".to_string(),
            Ipv4Addr::new(198, 51, 100, 1),
            1500,
            to_tun_rx,
            from_tun_tx,
            router,
            ob,
            pm,
        ));

        // 1. Multicast SSDP / mDNS & broadcast storm -> must be dropped immediately at ingress (0 echo hits)
        for i in 0..200u16 {
            let ssdp = build_ipv4_udp_packet(
                Ipv4Addr::new(198, 51, 100, 2),
                45000 + i,
                Ipv4Addr::new(239, 255, 255, 250),
                1900,
                b"M-SEARCH * HTTP/1.1\r\n",
            );
            let bcast = build_ipv4_udp_packet(
                Ipv4Addr::new(198, 51, 100, 2),
                46000 + i,
                Ipv4Addr::new(255, 255, 255, 255),
                echo_port,
                b"BCAST",
            );
            to_tun_tx.send(ssdp).await.unwrap();
            to_tun_tx.send(bcast).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(echo_rx_count.load(AtomicOrdering::Relaxed), 0);

        // 2. Simultaneous 300-packet burst from a SINGLE (src_ip, src_port) -> single-flight NAT must forward cleanly
        for _ in 0..300 {
            let pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(198, 51, 100, 2),
                47777,
                Ipv4Addr::new(127, 0, 0, 1),
                echo_port,
                b"GAMEDATA",
            );
            to_tun_tx.send(pkt).await.unwrap();
        }

        // 3. 400 ephemeral UDP ports (> MAX_UDP_NAT_SESSIONS = 256) -> LRU eviction must cap active sockets
        for p in 48000..48400u16 {
            let pkt = build_ipv4_udp_packet(
                Ipv4Addr::new(198, 51, 100, 2),
                p,
                Ipv4Addr::new(127, 0, 0, 1),
                echo_port,
                b"PING",
            );
            to_tun_tx.send(pkt).await.unwrap();
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(replies.load(AtomicOrdering::Relaxed) >= 50);

        drop(to_tun_tx);
        engine.abort();
    }

    #[test]
    fn parses_macos_network_service_order_and_skips_disabled_or_virtual() {
        let sample = "\
An asterisk (*) denotes that a network service is disabled.
(1) USB JTAG/serial debug unit 3
(Hardware Port: USB JTAG/serial debug unit, Device: usbmodem101)

(*) Disabled Ethernet
(Hardware Port: Ethernet, Device: en5)

(6) Wi-Fi
(Hardware Port: Wi-Fi, Device: en0)

(8) Tailscale
(Hardware Port: io.tailscale.ipn.macsys, Device: )
";
        let parsed = parse_macos_network_service_order(sample);
        assert_eq!(
            parsed,
            vec![
                (
                    "USB JTAG/serial debug unit 3".to_string(),
                    "usbmodem101".to_string()
                ),
                ("Wi-Fi".to_string(), "en0".to_string()),
            ]
        );
    }

    #[test]
    fn builds_exact_darwin_pf_route_messages_and_merges_overlapping_excludes() {
        // 1. Verify Darwin XNU PF_ROUTE binary layout for both /32 host and /9 CIDR routes
        let host_net: Ipv4Net = "198.51.100.2/32".parse().unwrap();
        let (h_msg, h_len) =
            build_darwin_pf_route_msg(1, host_net, 36, "utun99", 1234, 7);
        assert_eq!(h_len, 128);
        assert_eq!(u16::from_ne_bytes([h_msg[0], h_msg[1]]), 128);
        assert_eq!(h_msg[2], 5); // RTM_VERSION
        assert_eq!(h_msg[3], 1); // RTM_ADD
        assert_eq!(u16::from_ne_bytes([h_msg[4], h_msg[5]]), 36); // rtm_index
        assert_eq!(
            i32::from_ne_bytes([h_msg[8], h_msg[9], h_msg[10], h_msg[11]]),
            0x1 | 0x4 | 0x800
        ); // RTF_UP | RTF_HOST | RTF_STATIC
        assert_eq!(
            i32::from_ne_bytes([h_msg[12], h_msg[13], h_msg[14], h_msg[15]]),
            0x1 | 0x2
        ); // RTA_DST | RTA_GATEWAY
        assert_eq!(&h_msg[96..100], &[198, 51, 100, 2]);
        assert_eq!(h_msg[108], 20); // sockaddr_dl len
        assert_eq!(h_msg[109], 18); // AF_LINK
        assert_eq!(h_msg[113], 6); // "utun99".len()
        assert_eq!(&h_msg[116..122], b"utun99");

        let cidr_net: Ipv4Net = "1.0.0.0/9".parse().unwrap();
        let (c_msg, c_len) =
            build_darwin_pf_route_msg(1, cidr_net, 36, "utun99", 1234, 8);
        assert_eq!(c_len, 144);
        assert_eq!(u16::from_ne_bytes([c_msg[0], c_msg[1]]), 144);
        assert_eq!(
            i32::from_ne_bytes([c_msg[8], c_msg[9], c_msg[10], c_msg[11]]),
            0x1 | 0x800 | 0x100
        ); // RTF_UP | RTF_STATIC | RTF_CLONING
        assert_eq!(
            i32::from_ne_bytes([c_msg[12], c_msg[13], c_msg[14], c_msg[15]]),
            0x1 | 0x2 | 0x4
        ); // RTA_DST | RTA_GATEWAY | RTA_NETMASK
        assert_eq!(&c_msg[96..100], &[1, 0, 0, 0]);
        assert_eq!(&c_msg[132..136], &[255, 128, 0, 0]);

        // 2. Verify overlapping & adjacent VPN excludes normalize cleanly on both macOS and Windows
        let inc = vec!["10.0.0.0/8".parse().unwrap(), "198.51.200.0/24".parse().unwrap()];
        let exc = vec![
            "10.8.0.0/24".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(), // broader exclude listed AFTER narrower VPN route
            "198.51.200.0/25".parse().unwrap(),
            "198.51.200.128/25".parse().unwrap(), // adjacent halves covering entire /24
        ];
        let remaining = subtract_ipv4_cidrs(&inc, &exc);
        assert!(
            remaining.is_empty(),
            "expected merged/pruned excludes to cover all includes, got {remaining:?}"
        );
    }
}
