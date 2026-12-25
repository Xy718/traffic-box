use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Computes `include_nets \ exclude_nets` via exact binary CIDR tree subtraction
/// so TUN split routes never hijack `route_exclude_address` or corporate VPN subnets!
pub fn subtract_ipv4_cidrs(includes: &[Ipv4Net], excludes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut current: Vec<Ipv4Net> = if includes.is_empty() {
        vec![
            "0.0.0.0/1".parse().unwrap(),
            "128.0.0.0/1".parse().unwrap(),
        ]
    } else {
        includes.to_vec()
    };

    for ex in excludes {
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
            let (pkt_to_stack_tx, pkt_to_stack_rx) = mpsc::channel::<Vec<u8>>(4096);
            let (pkt_to_dev_tx, pkt_to_dev_rx) = mpsc::channel::<Vec<u8>>(4096);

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

struct ActiveSmolFlow {
    handle: SocketHandle,
    bridge_tx: mpsc::Sender<Vec<u8>>,
    bridge_rx: mpsc::Receiver<Vec<u8>>,
    pending_to_smol: VecDeque<u8>,
    proxy_eof: bool,
    last_active: StdInstant,
}

#[allow(clippy::too_many_arguments)]
async fn run_tun_packet_engine(
    inbound_tag: String,
    _local_v4: Ipv4Addr,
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
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 0), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(smoltcp::wire::Ipv4Address::new(198, 51, 100, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_flows: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), ActiveSmolFlow> = HashMap::new();
    let udp_nat: Arc<DashMap<(Ipv4Addr, u16, String), Arc<BoxUdpSession>>> =
        Arc::new(DashMap::new());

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

            // 1. Read received application bytes out of smoltcp -> forward to proxy task
            if sock.can_recv() {
                let mut tmp = vec![0u8; 32768];
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        tmp.truncate(n);
                        flow.last_active = StdInstant::now();
                        let _ = flow.bridge_tx.try_send(tmp);
                    }
                }
            }

            // 2. Pull return bytes from proxy task -> write into smoltcp tx buffer
            while flow.pending_to_smol.len() < 65536 {
                match flow.bridge_rx.try_recv() {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            flow.proxy_eof = true;
                            break;
                        }
                        flow.last_active = StdInstant::now();
                        flow.pending_to_smol.extend(chunk);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        flow.proxy_eof = true;
                        break;
                    }
                }
            }

            if !flow.pending_to_smol.is_empty() && sock.can_send() {
                let (s1, _) = flow.pending_to_smol.as_slices();
                if let Ok(sent) = sock.send_slice(s1) {
                    if sent > 0 {
                        flow.pending_to_smol.drain(..sent);
                        flow.last_active = StdInstant::now();
                    }
                }
            }

            if flow.proxy_eof && flow.pending_to_smol.is_empty() {
                sock.close();
            }

            let state = sock.state();
            if matches!(state, SmolTcpState::Closed | SmolTcpState::TimeWait)
                || flow.last_active.elapsed() > Duration::from_secs(300)
            {
                finished_keys.push(key);
            }
        }

        for k in finished_keys {
            if let Some(removed) = tcp_flows.remove(&k) {
                sockets.remove(removed.handle);
            }
        }

        // Poll again so newly queued outgoing segments are emitted immediately
        let _ = iface.poll(smol_now(), &mut device, &mut sockets);
        while let Some(tx_pkt) = device.tx_queue.pop_front() {
            let _ = to_dev.try_send(tx_pkt);
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn handle_inbound_ip_packet(
    pkt: Vec<u8>,
    inbound_tag: &str,
    device: &mut VirtualIpDevice,
    sockets: &mut SocketSet<'_>,
    tcp_flows: &mut HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), ActiveSmolFlow>,
    wake_tx: &mpsc::Sender<()>,
    to_dev: &mpsc::Sender<Vec<u8>>,
    udp_nat: &Arc<DashMap<(Ipv4Addr, u16, String), Arc<BoxUdpSession>>>,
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
            // UDP Fast-Path (hijack-dns Fake-IP & NAT UDP proxy)
            if l4.len() < 8 {
                return;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let ulen = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if ulen < 8 || ulen > l4.len() {
                return;
            }
            let payload = l4[8..ulen].to_vec();

            let r = Arc::clone(router);
            let ob = Arc::clone(outbounds);
            let pm = Arc::clone(proc_mapper);
            let nat = Arc::clone(udp_nat);
            let dev_tx = to_dev.clone();
            let ib = inbound_tag.to_string();

            tokio::spawn(async move {
                let proc_info = pm.lookup(true, src_port);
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
                        let reply_pkt = build_ipv4_udp_packet(dst_ip, dst_port, src_ip, src_port, &resp);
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
                if let Some(sn) = sniff_udp_payload(&payload) {
                    ctx.sniffed_protocol = sn.protocol.to_string();
                    ctx.dest_host = sn.domain;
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
                    RouteDecision::Reject { .. } => {}
                    RouteDecision::Outbound {
                        tag,
                        effective_host,
                        ..
                    } => {
                        let target = TargetAddr::new(
                            if effective_host.is_empty() {
                                dst_ip.to_string()
                            } else {
                                effective_host
                            },
                            dst_port,
                        );
                        let nat_key = (src_ip, src_port, tag.clone());
                        let sess = if let Some(s) = nat.get(&nat_key) {
                            Arc::clone(s.value())
                        } else {
                            let Ok((new_sess, _)) = ob.open_udp_session(&tag, &target).await else {
                                return;
                            };
                            let arc_s = Arc::new(new_sess);
                            nat.insert(nat_key.clone(), Arc::clone(&arc_s));
                            let s_rx = Arc::clone(&arc_s);
                            let tx_back = dev_tx.clone();
                            let nat_clean = Arc::clone(&nat);
                            tokio::spawn(async move {
                                while let Ok(Ok((data, rsrc))) =
                                    tokio::time::timeout(Duration::from_secs(90), s_rx.recv_from())
                                        .await
                                {
                                    let r_ip = rsrc
                                        .host
                                        .parse::<Ipv4Addr>()
                                        .unwrap_or(dst_ip);
                                    let pkt = build_ipv4_udp_packet(
                                        r_ip,
                                        rsrc.port,
                                        src_ip,
                                        src_port,
                                        &data,
                                    );
                                    if tx_back.send(pkt).await.is_err() {
                                        break;
                                    }
                                }
                                nat_clean.remove(&nat_key);
                            });
                            arc_s
                        };
                        let _ = sess.send_to(&payload, &target).await;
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

            if is_syn_only && !tcp_flows.contains_key(&key) {
                let rx_buf = SmolSocketBuffer::new(vec![0u8; 65536]);
                let tx_buf = SmolSocketBuffer::new(vec![0u8; 65536]);
                let mut tcp_sock = SmolTcpSocket::new(rx_buf, tx_buf);
                tcp_sock.set_nagle_enabled(false);
                tcp_sock.set_ack_delay(None);
                let _ = tcp_sock.listen((IpAddress::Ipv4(dst_ip), dst_port));
                let handle = sockets.add(tcp_sock);

                let (to_proxy_tx, to_proxy_rx) = mpsc::channel::<Vec<u8>>(256);
                let (from_proxy_tx, from_proxy_rx) = mpsc::channel::<Vec<u8>>(256);

                tcp_flows.insert(
                    key,
                    ActiveSmolFlow {
                        handle,
                        bridge_tx: to_proxy_tx,
                        bridge_rx: from_proxy_rx,
                        pending_to_smol: VecDeque::new(),
                        proxy_eof: false,
                        last_active: StdInstant::now(),
                    },
                );

                let proc_info = proc_mapper.lookup(false, src_port);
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
    tx_to_smol: mpsc::Sender<Vec<u8>>,
    waker: mpsc::Sender<()>,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    // Wait up to 80ms for initial payload chunk so we can sniff TLS SNI / HTTP Host!
    let mut first_chunk: Option<Vec<u8>> = None;
    let mut sniffed_proto = String::new();
    let mut sniffed_domain = String::new();

    if let Ok(Some(chunk)) =
        tokio::time::timeout(Duration::from_millis(80), rx_from_smol.recv()).await
    {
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
                let _ = tx_to_smol.send(Vec::new()).await;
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

    let target = TargetAddr::new(
        if effective_host.is_empty() {
            dst_ip.to_string()
        } else {
            effective_host.clone()
        },
        dst_port,
    );

    let (remote_stream, chains) = match outbounds.dial_tcp_with_chain(&ob_tag, &target).await {
        Ok(res) => res,
        Err(e) => {
            let _ = tx_to_smol.send(Vec::new()).await;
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
        host: if target.host.parse::<IpAddr>().is_ok() {
            String::new()
        } else {
            target.host.clone()
        },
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
            remote_w.write_all(&c0).await?;
            remote_w.flush().await?;
        }
        while let Some(chunk) = rx_from_smol.recv().await {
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
        let mut buf = vec![0u8; 32768];
        loop {
            let n = remote_r.read(&mut buf).await?;
            if n == 0 {
                let _ = tx_to_smol.send(Vec::new()).await;
                let _ = waker.try_send(());
                break;
            }
            if tx_to_smol.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
            let _ = waker.try_send(());
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::select! {
        _ = async { tokio::join!(client_to_remote, remote_to_client) } => {}
        _ = cancel.cancelled() => {
            let _ = tx_to_smol.send(Vec::new()).await;
            let _ = waker.try_send(());
        }
    }

    Ok(())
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

// ============================================================================
// Platform TUN Device Implementations (macOS `utun` & Windows `WinTun`)
// ============================================================================

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::os::fd::RawFd;
    use std::process::Command;
    use tokio::io::unix::AsyncFd;

    const AF_SYSTEM: libc::c_int = 32;
    const PF_SYSTEM: libc::c_int = AF_SYSTEM;
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const AF_SYS_CONTROL: u16 = 2;
    const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;
    const UTUN_OPT_IFNAME: libc::c_int = 2;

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

        let mut installed_routes = Vec::new();
        let peer_host_str = peer_ip.to_string();
        let added_peer_host = Command::new("/sbin/route")
            .args(["-n", "add", "-host", &peer_host_str, "-interface", &actual_name])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        for net in &routes {
            let cidr = net.to_string();
            let ok = Command::new("/sbin/route")
                .args(["-n", "add", "-net", &cidr, "-interface", &actual_name])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if ok {
                installed_routes.push(cidr);
            }
        }

        // When `auto_route` is enabled, temporarily point active physical macOS network services' DNS
        // to `peer_ip` (e.g. 198.51.100.2 inside utun) so pure-TUN mode (with System Proxy disabled)
        // hijacks DNS queries even when the router's DHCP DNS is a private LAN IP (192.168.x.1 / 10.x.x.1).
        let mut saved_dns_services: Vec<(String, Vec<String>)> = Vec::new();
        if ib.auto_route {
            if let Ok(list_out) = Command::new("/usr/sbin/networksetup")
                .arg("-listallnetworkservices")
                .output()
            {
                let text = String::from_utf8_lossy(&list_out.stdout);
                for raw_svc in text.lines() {
                    let svc = raw_svc.trim();
                    if svc.is_empty()
                        || svc.starts_with('*')
                        || svc.starts_with("An asterisk")
                    {
                        continue;
                    }
                    // Only configure active connected services carrying an IPv4 address
                    let has_v4 = Command::new("/usr/sbin/networksetup")
                        .args(["-getinfo", svc])
                        .output()
                        .map(|o| {
                            String::from_utf8_lossy(&o.stdout).lines().any(|ln| {
                                let t = ln.trim();
                                t.starts_with("IP address:")
                                    && !t.ends_with("none")
                                    && t.split(':').nth(1).map(|v| v.trim().contains('.')).unwrap_or(false)
                            })
                        })
                        .unwrap_or(false);
                    if !has_v4 {
                        continue;
                    }

                    let prev_servers: Vec<String> = Command::new("/usr/sbin/networksetup")
                        .args(["-getdnsservers", svc])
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
                        .args(["-setdnsservers", svc, &peer_host_str])
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false);
                    if set_ok {
                        saved_dns_services.push((svc.to_string(), prev_servers));
                    }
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
            if added_peer_host {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", "-host", &peer_host_str, "-interface", &cleanup_ifname])
                    .output();
            }
            for cidr in installed_routes {
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", "-net", &cidr, "-interface", &cleanup_ifname])
                    .output();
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
    use std::ffi::c_void;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    #[repr(C)]
    struct Guid {
        d1: u32,
        d2: u16,
        d3: u16,
        d4: [u8; 8],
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
            let tunnel_w: Vec<u16> = "TrafficBox"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let guid = Guid {
                d1: 0x7472_6166,
                d2: 0x6669,
                d3: 0x6362,
                d4: [0x6f, 0x78, 0x00, 0x01, 0x20, 0x26, 0x03, 0x00],
            };

            let adapter = create_adapter(name_w.as_ptr(), tunnel_w.as_ptr(), &guid);
            if adapter.is_null() {
                bail!("WintunCreateAdapter failed (Administrator privilege required)");
            }
            let session = start_session(adapter, 0x40_0000);
            if session.is_null() {
                close_adapter(adapter);
                bail!("WintunStartSession failed");
            }

            // Configure static IP, mask, and MTU via `netsh`
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "address",
                    &format!("name={adapter_name}"),
                    "source=static",
                    &format!("addr={local_ip}"),
                    &format!("mask={}", tun_net.netmask()),
                ])
                .output();
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &adapter_name,
                    &format!("mtu={mtu}"),
                    "store=active",
                ])
                .output();

            let gateway_ip = Ipv4Addr::from(u32::from(local_ip) + 1);
            if ib.auto_route {
                let _ = Command::new("netsh")
                    .args([
                        "interface",
                        "ipv4",
                        "set",
                        "interface",
                        &adapter_name,
                        "metric=1",
                    ])
                    .output();
                let _ = Command::new("netsh")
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
                    .output();
            }
            let mut added_routes = Vec::new();
            for net in &routes {
                let cidr = net.to_string();
                let ok = Command::new("netsh")
                    .args([
                        "interface",
                        "ipv4",
                        "add",
                        "route",
                        &cidr,
                        &adapter_name,
                        &gateway_ip.to_string(),
                        "metric=1",
                    ])
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                if ok {
                    added_routes.push(cidr);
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

            let clean_name = adapter_name.clone();
            let cleanup = Box::new(move || {
                let _keep = lib;
                stop_flag.store(true, Ordering::Release);
                for cidr in added_routes {
                    let _ = Command::new("netsh")
                        .args([
                            "interface",
                            "ipv4",
                            "delete",
                            "route",
                            &cidr,
                            &clean_name,
                        ])
                        .output();
                }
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
}
