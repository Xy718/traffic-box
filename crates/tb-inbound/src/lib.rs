use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dashmap::DashMap;
use tb_config::{AuthUser, InboundConfig, KernelConfig};
use tb_outbound::{
    BoxStream, BoxUdpSession, ConnectionMetadata, OutboundManager, PrefixedStream, TargetAddr,
};
use tb_procmap::ProcessMapper;
use tb_router::{sniff_tcp_payload, sniff_udp_payload, RouteContext, RouteDecision, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

pub struct InboundServer {
    handles: Vec<JoinHandle<()>>,
}

impl InboundServer {
    pub async fn start_all(
        cfg: &KernelConfig,
        router: Arc<Router>,
        outbounds: Arc<OutboundManager>,
        proc_mapper: Arc<ProcessMapper>,
    ) -> Result<Self> {
        let mut handles = Vec::new();
        for ib in &cfg.inbounds {
            match ib.r#type.as_str() {
                "mixed" | "socks" | "http" => {
                    let listen_ip = ib.listen.as_deref().unwrap_or("127.0.0.1");
                    let port = ib.listen_port.unwrap_or(0);
                    let bind_addr = format!("{listen_ip}:{port}");
                    let listener = TcpListener::bind(&bind_addr)
                        .await
                        .with_context(|| format!("bind inbound [{}] on {bind_addr}", ib.tag))?;
                    tracing::info!(
                        "inbound/{}[{}]: tcp server started at {}",
                        ib.r#type,
                        ib.tag,
                        listener.local_addr()?
                    );

                    let ib_cfg = ib.clone();
                    let r = Arc::clone(&router);
                    let ob = Arc::clone(&outbounds);
                    let pm = Arc::clone(&proc_mapper);
                    handles.push(tokio::spawn(async move {
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    let _ = stream.set_nodelay(true);
                                    let ib_c = ib_cfg.clone();
                                    let r_c = Arc::clone(&r);
                                    let ob_c = Arc::clone(&ob);
                                    let pm_c = Arc::clone(&pm);
                                    tokio::spawn(async move {
                                        if let Err(e) = handle_inbound_client(
                                            stream, peer, &ib_c, r_c, ob_c, pm_c,
                                        )
                                        .await
                                        {
                                            tracing::debug!(
                                                "inbound/{}[{}] client {} closed: {}",
                                                ib_c.r#type,
                                                ib_c.tag,
                                                peer,
                                                e
                                            );
                                        }
                                    });
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "inbound/{}[{}] accept error: {}",
                                        ib_cfg.r#type,
                                        ib_cfg.tag,
                                        e
                                    );
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                            }
                        }
                    }));
                }
                "tun" => {
                    // Handled by `tb-tun` crate
                }
                _ => {}
            }
        }
        Ok(Self { handles })
    }

    pub fn shutdown(&mut self) {
        for h in self.handles.drain(..) {
            h.abort();
        }
    }
}

impl Drop for InboundServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn handle_inbound_client(
    stream: TcpStream,
    peer: SocketAddr,
    ib: &InboundConfig,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
    proc_mapper: Arc<ProcessMapper>,
) -> Result<()> {
    let proc_info = proc_mapper.lookup_tcp(peer);

    let mut first = [0u8; 1];
    stream.peek(&mut first).await.context("peek first byte")?;

    if first[0] == 0x05 && ib.r#type != "http" {
        handle_socks5_inbound(stream, peer, proc_info, ib, router, outbounds).await
    } else if ib.r#type != "socks" {
        handle_http_inbound(stream, peer, proc_info, ib, router, outbounds).await
    } else {
        bail!("unexpected non-SOCKS5 byte 0x{:02x}", first[0]);
    }
}

async fn handle_socks5_inbound(
    mut stream: TcpStream,
    peer: SocketAddr,
    proc_info: Option<tb_procmap::ProcessInfo>,
    ib: &InboundConfig,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    let mut ver_nm = [0u8; 2];
    stream.read_exact(&mut ver_nm).await?;
    if ver_nm[0] != 0x05 {
        bail!("invalid SOCKS5 version");
    }
    let mut methods = vec![0u8; ver_nm[1] as usize];
    stream.read_exact(&mut methods).await?;

    let mut auth_user = String::new();
    if !ib.users.is_empty() {
        if !methods.contains(&0x02) {
            let _ = stream.write_all(&[0x05, 0xFF]).await;
            bail!("SOCKS5 client did not offer username/password auth");
        }
        stream.write_all(&[0x05, 0x02]).await?;
        let mut sub_ver = [0u8; 2];
        stream.read_exact(&mut sub_ver).await?;
        let ulen = sub_ver[1] as usize;
        let mut ubytes = vec![0u8; ulen];
        stream.read_exact(&mut ubytes).await?;
        let mut plen_b = [0u8; 1];
        stream.read_exact(&mut plen_b).await?;
        let mut pbytes = vec![0u8; plen_b[0] as usize];
        stream.read_exact(&mut pbytes).await?;

        let uname = String::from_utf8_lossy(&ubytes).to_string();
        let upass = String::from_utf8_lossy(&pbytes).to_string();
        if !verify_user(&ib.users, &uname, &upass) {
            let _ = stream.write_all(&[0x01, 0x01]).await;
            bail!("SOCKS5 invalid credentials for user '{uname}'");
        }
        auth_user = uname;
        stream.write_all(&[0x01, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0x00]).await?;
    }

    let mut req_hdr = [0u8; 4];
    stream.read_exact(&mut req_hdr).await?;
    let cmd = req_hdr[1];
    let atyp = req_hdr[3];
    let target = read_socks5_target(&mut stream, atyp).await?;

    match cmd {
        0x01 => {
            // TCP CONNECT: reply success immediately so TLS/HTTP client sends first packet for SNI sniffing!
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            stream.flush().await?;

            dispatch_tcp_tunnel(
                Box::new(stream),
                peer,
                &ib.tag,
                "SOCKS5",
                &auth_user,
                target,
                proc_info,
                true,
                router,
                outbounds,
            )
            .await
        }
        0x03 => {
            // UDP ASSOCIATE
            let bind_ip = stream
                .local_addr()
                .map(|a| a.ip())
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            let udp_sock = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
            let relay_local = udp_sock.local_addr()?;

            let mut reply = vec![0x05, 0x00, 0x00];
            TargetAddr::from_socket_addr(relay_local).encode_socks5(&mut reply)?;
            stream.write_all(&reply).await?;
            stream.flush().await?;

            run_socks5_udp_associate(
                stream,
                udp_sock,
                peer,
                ib.tag.clone(),
                auth_user,
                proc_info,
                router,
                outbounds,
            )
            .await
        }
        other => {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS5 command 0x{other:02x}");
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_socks5_udp_associate(
    mut ctrl_tcp: TcpStream,
    udp_sock: Arc<UdpSocket>,
    peer: SocketAddr,
    inbound_tag: String,
    auth_user: String,
    proc_info: Option<tb_procmap::ProcessInfo>,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    let sessions: Arc<DashMap<String, Arc<BoxUdpSession>>> = Arc::new(DashMap::new());
    let client_udp_addr: Arc<tokio::sync::RwLock<Option<SocketAddr>>> =
        Arc::new(tokio::sync::RwLock::new(None));

    let udp_loop = {
        let udp = Arc::clone(&udp_sock);
        let sessions = Arc::clone(&sessions);
        let client_addr_slot = Arc::clone(&client_udp_addr);
        async move {
            let mut buf = vec![0u8; 16384];
            while let Ok((n, src)) = udp.recv_from(&mut buf).await {
                if n < 8 || buf[2] != 0 {
                    continue;
                }
                *client_addr_slot.write().await = Some(src);
                let Ok((mut target, hdr_len)) = TargetAddr::decode_socks5_from_slice(&buf[3..n])
                else {
                    continue;
                };
                let payload = &buf[3 + hdr_len..n];

                let mut ctx = RouteContext {
                    inbound_tag: inbound_tag.clone(),
                    auth_user: auth_user.clone(),
                    network: "udp".to_string(),
                    source_ip: Some(peer.ip()),
                    source_port: src.port(),
                    dest_host: target.host.clone(),
                    dest_ip: target.host.parse().ok(),
                    dest_port: target.port,
                    sniffed_protocol: String::new(),
                    process: proc_info.clone(),
                };
                if let Some(sniffed) = sniff_udp_payload(payload) {
                    ctx.sniffed_protocol = sniffed.protocol.to_string();
                    if ctx.dest_ip.is_some() {
                        ctx.dest_host = sniffed.domain;
                    }
                }

                match router.route(&mut ctx).await {
                    RouteDecision::HijackDns => {
                        let meta = tb_dns::DnsQueryMeta {
                            inbound_tag: inbound_tag.clone(),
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
                        if let Ok(resp) = router.dns.exchange_wire_query(payload, &meta).await {
                            let mut pkt = vec![0, 0, 0];
                            if target.encode_socks5(&mut pkt).is_ok() {
                                pkt.extend_from_slice(&resp);
                                let _ = udp.send_to(&pkt, src).await;
                            }
                        }
                    }
                    RouteDecision::Reject { .. } => {}
                    RouteDecision::Outbound {
                        tag,
                        effective_host,
                        resolved_ip,
                        ..
                    } => {
                        if outbounds.is_direct_outbound(&tag) {
                            if let Some(ip) = resolved_ip {
                                target.host = ip.to_string();
                            } else if !effective_host.is_empty() {
                                target.host = effective_host;
                            }
                        } else if !effective_host.is_empty() {
                            target.host = effective_host;
                        }
                        let sess = if let Some(s) = sessions.get(&tag) {
                            Arc::clone(s.value())
                        } else {
                            let arc_sess = match outbounds.open_udp_session(&tag, &target).await {
                                Ok((new_sess, _)) => Arc::new(new_sess),
                                Err(e) => {
                                    tracing::warn!("open_udp_session[{tag}] failed: {e:#}");
                                    continue;
                                }
                            };
                            sessions.insert(tag.clone(), Arc::clone(&arc_sess));
                            let sess_rx = Arc::clone(&arc_sess);
                            let udp_tx = Arc::clone(&udp);
                            let cslot = Arc::clone(&client_addr_slot);
                            tokio::spawn(async move {
                                while let Ok((data, rsrc)) = sess_rx.recv_from().await {
                                    if let Some(caddr) = *cslot.read().await {
                                        let mut pkt = vec![0, 0, 0];
                                        if rsrc.encode_socks5(&mut pkt).is_ok() {
                                            pkt.extend_from_slice(&data);
                                            let _ = udp_tx.send_to(&pkt, caddr).await;
                                        }
                                    }
                                }
                            });
                            arc_sess
                        };
                        if let Err(e) = sess.send_to(payload, &target).await {
                            tracing::warn!("udp send_to[{tag}] failed: {e:#}");
                        }
                    }
                }
            }
        }
    };

    let mut eof_probe = [0u8; 16];
    tokio::select! {
        _ = ctrl_tcp.read(&mut eof_probe) => {}
        _ = udp_loop => {}
    }
    Ok(())
}

async fn handle_http_inbound(
    mut stream: TcpStream,
    peer: SocketAddr,
    proc_info: Option<tb_procmap::ProcessInfo>,
    ib: &InboundConfig,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    let mut hdr_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let hdr_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF reading HTTP proxy request");
        }
        hdr_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if hdr_buf.len() > 32768 {
            bail!("HTTP proxy header exceeded 32 KiB");
        }
    };

    let head_str = String::from_utf8_lossy(&hdr_buf[..hdr_end]);
    let mut lines = head_str.lines();
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("empty HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_uri = parts.next().unwrap_or("");
    let http_ver = parts.next().unwrap_or("HTTP/1.1");

    let mut headers_map: HashMap<String, String> = HashMap::new();
    let mut raw_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            raw_headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let mut auth_user = String::new();
    if !ib.users.is_empty() {
        let Some(pauth) = headers_map.get("proxy-authorization") else {
            let _ = stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"traffic-box\"\r\nContent-Length: 0\r\n\r\n")
                .await;
            bail!("missing Proxy-Authorization");
        };
        let b64 = pauth.strip_prefix("Basic ").unwrap_or(pauth).trim();
        let decoded = STANDARD.decode(b64).unwrap_or_default();
        let cred = String::from_utf8_lossy(&decoded);
        let (u, p) = cred.split_once(':').unwrap_or((&cred, ""));
        if !verify_user(&ib.users, u, p) {
            let _ = stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                .await;
            bail!("invalid HTTP proxy credentials");
        }
        auth_user = u.to_string();
    }

    let leftover_body = hdr_buf[hdr_end..].to_vec();

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = if raw_uri.contains(':') {
            TargetAddr::parse_host_port(raw_uri)?
        } else {
            TargetAddr::new(raw_uri, 443)
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        stream.flush().await?;

        let client_box: BoxStream = if leftover_body.is_empty() {
            Box::new(stream)
        } else {
            Box::new(PrefixedStream::new(leftover_body, stream))
        };

        dispatch_tcp_tunnel(
            client_box,
            peer,
            &ib.tag,
            "HTTP Connect",
            &auth_user,
            target,
            proc_info,
            true,
            router,
            outbounds,
        )
        .await
    } else {
        // Plain HTTP proxy request (e.g. `GET http://example.com/foo HTTP/1.1`)
        let (target, origin_path) = parse_plain_http_proxy_uri(raw_uri, headers_map.get("host"))?;
        let mut rebuilt = format!("{method} {origin_path} {http_ver}\r\n");
        for (k, v) in &raw_headers {
            let kl = k.to_ascii_lowercase();
            if kl == "proxy-authorization" || kl == "proxy-connection" {
                continue;
            }
            rebuilt.push_str(&format!("{k}: {v}\r\n"));
        }
        rebuilt.push_str("\r\n");
        let mut initial_bytes = rebuilt.into_bytes();
        initial_bytes.extend_from_slice(&leftover_body);

        let client_box: BoxStream = Box::new(PrefixedStream::new(initial_bytes, stream));
        dispatch_tcp_tunnel(
            client_box,
            peer,
            &ib.tag,
            "HTTP",
            &auth_user,
            target,
            proc_info,
            false,
            router,
            outbounds,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn dispatch_tcp_tunnel(
    mut client_stream: BoxStream,
    peer: SocketAddr,
    inbound_tag: &str,
    conn_type_label: &str,
    auth_user: &str,
    mut target: TargetAddr,
    proc_info: Option<tb_procmap::ProcessInfo>,
    try_sniff: bool,
    router: Arc<Router>,
    outbounds: Arc<OutboundManager>,
) -> Result<()> {
    let mut dest_ip: Option<IpAddr> = target.host.parse().ok();
    let mut sniffed_proto = String::new();

    // If destination is a literal IP (including Fake-IP or TUN TCP) and `try_sniff` is enabled,
    // wait briefly up to 80ms for client's initial TLS ClientHello / HTTP Host bytes!
    if try_sniff && (dest_ip.is_some() || target.host.is_empty()) {
        let mut peek_buf = vec![0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(80), client_stream.read(&mut peek_buf)).await
        {
            if n > 0 {
                peek_buf.truncate(n);
                if let Some(sn) = sniff_tcp_payload(&peek_buf) {
                    sniffed_proto = sn.protocol.to_string();
                    target.host = sn.domain;
                }
                client_stream = Box::new(PrefixedStream::new(peek_buf, client_stream));
            }
        }
    }

    let mut route_ctx = RouteContext {
        inbound_tag: inbound_tag.to_string(),
        auth_user: auth_user.to_string(),
        network: "tcp".to_string(),
        source_ip: Some(peer.ip()),
        source_port: peer.port(),
        dest_host: if dest_ip.is_some() && sniffed_proto.is_empty() {
            String::new()
        } else {
            target.host.clone()
        },
        dest_ip,
        dest_port: target.port,
        sniffed_protocol: sniffed_proto,
        process: proc_info.clone(),
    };

    let decision = router.route(&mut route_ctx).await;
    let (ob_tag, rule_summary, rule_payload, effective_host, resolved_ip) = match decision {
        RouteDecision::Reject { rule_summary } => {
            let _ = client_stream.shutdown().await;
            bail!("rejected by {rule_summary}");
        }
        RouteDecision::HijackDns => {
            // DNS-over-TCP (RFC 1035 2-byte length prefix)
            let mut lbuf = [0u8; 2];
            client_stream.read_exact(&mut lbuf).await?;
            let qlen = u16::from_be_bytes(lbuf) as usize;
            let mut qpkt = vec![0u8; qlen];
            client_stream.read_exact(&mut qpkt).await?;
            let meta = tb_dns::DnsQueryMeta {
                inbound_tag: inbound_tag.to_string(),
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
            let resp = router.dns.exchange_wire_query(&qpkt, &meta).await?;
            client_stream
                .write_all(&(resp.len() as u16).to_be_bytes())
                .await?;
            client_stream.write_all(&resp).await?;
            client_stream.flush().await?;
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

    if !effective_host.is_empty() {
        target.host = effective_host.clone();
    }
    if resolved_ip.is_some() {
        dest_ip = resolved_ip;
    }
    let display_host = if target.host.parse::<IpAddr>().is_ok() {
        String::new()
    } else {
        target.host.clone()
    };
    let dial_target = match (outbounds.is_direct_outbound(&ob_tag), dest_ip) {
        (true, Some(ip)) if !router.dns.fakeip.is_fake_ip(ip) => {
            TargetAddr::new(ip.to_string(), target.port)
        }
        _ => target.clone(),
    };

    let is_delay_probe = inbound_tag == "in-delay-probe";
    let dial_res = if is_delay_probe {
        tb_outbound::with_silent_probe(outbounds.dial_tcp_with_chain(&ob_tag, &dial_target)).await
    } else {
        outbounds.dial_tcp_with_chain(&ob_tag, &dial_target).await
    };
    let (remote_stream, chains) = match dial_res {
        Ok(ok) => ok,
        Err(e) => {
            if is_delay_probe {
                tracing::debug!("inbound/{inbound_tag}: using outbound/proxy[{ob_tag}]: {e:#}");
            } else {
                tracing::error!("inbound/{inbound_tag}: using outbound/proxy[{ob_tag}]: {e:#}");
            }
            return Err(e);
        }
    };

    let meta = ConnectionMetadata {
        network: "tcp".to_string(),
        conn_type: format!("{inbound_tag} ({conn_type_label})"),
        source_ip: peer.ip().to_string(),
        destination_ip: dest_ip.map(|i| i.to_string()).unwrap_or_default(),
        source_port: peer.port().to_string(),
        destination_port: target.port.to_string(),
        host: display_host,
        dns_mode: "normal".to_string(),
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

    let (mut tracked_remote, cancel, _guard) =
        outbounds
            .tracker
            .register(remote_stream, meta, chains, rule_summary, rule_payload);

    tokio::select! {
        res = tokio::io::copy_bidirectional_with_sizes(&mut client_stream, &mut tracked_remote, 16384, 16384) => {
            let _ = res;
        }
        _ = cancel.cancelled() => {
            let _ = client_stream.shutdown().await;
            let _ = tracked_remote.shutdown().await;
        }
    }

    Ok(())
}

fn verify_user(users: &[AuthUser], uname: &str, upass: &str) -> bool {
    users
        .iter()
        .any(|u| u.username == uname && u.password == upass)
}

async fn read_socks5_target(stream: &mut TcpStream, atyp: u8) -> Result<TargetAddr> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok(TargetAddr::new(ip.to_string(), port))
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            stream.read_exact(&mut b).await?;
            let host = String::from_utf8_lossy(&b[..l[0] as usize]).to_string();
            let port = u16::from_be_bytes([b[l[0] as usize], b[l[0] as usize + 1]]);
            Ok(TargetAddr::new(host, port))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let arr: [u8; 16] = b[..16].try_into().unwrap();
            let ip = Ipv6Addr::from(arr);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::new(ip.to_string(), port))
        }
        other => bail!("invalid SOCKS5 ATYP 0x{other:02x}"),
    }
}

fn parse_plain_http_proxy_uri(
    raw_uri: &str,
    host_header: Option<&String>,
) -> Result<(TargetAddr, String)> {
    if raw_uri.starts_with("http://") || raw_uri.starts_with("https://") {
        let parsed = url::Url::parse(raw_uri).context("parse HTTP proxy URI")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("HTTP URI missing host"))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let mut origin = parsed.path().to_string();
        if origin.is_empty() {
            origin.push('/');
        }
        if let Some(q) = parsed.query() {
            origin.push('?');
            origin.push_str(q);
        }
        Ok((TargetAddr::new(host, port), origin))
    } else if let Some(h) = host_header {
        let target = if h.contains(':') {
            TargetAddr::parse_host_port(h)?
        } else {
            TargetAddr::new(h.as_str(), 80)
        };
        Ok((target, raw_uri.to_string()))
    } else {
        bail!("HTTP request missing Host header")
    }
}
