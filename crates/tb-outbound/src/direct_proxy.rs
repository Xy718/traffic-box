use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use socket2::{Domain, Protocol, Socket, Type};
use tb_config::OutboundConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio::sync::Mutex;

use crate::transport::{
    wrap_outbound_stream, BoxStream, BoxUdpSession, PrefixedStream, TargetAddr, UdpRelaySession,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[async_trait]
pub trait OutboundDomainResolver: Send + Sync {
    async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>>;
}

tokio::task_local! {
    static CURRENT_OUTBOUND_RESOLVER: Weak<dyn OutboundDomainResolver>;
    static IN_DNS_UPSTREAM_DIAL: bool;
}

pub async fn with_outbound_resolver<F: Future>(
    resolver: Option<Weak<dyn OutboundDomainResolver>>,
    fut: F,
) -> F::Output {
    if let Some(weak) = resolver {
        CURRENT_OUTBOUND_RESOLVER.scope(weak, fut).await
    } else {
        fut.await
    }
}

pub async fn without_outbound_resolver<F: Future>(fut: F) -> F::Output {
    IN_DNS_UPSTREAM_DIAL.scope(true, fut).await
}

pub fn current_outbound_resolver_weak() -> Option<Weak<dyn OutboundDomainResolver>> {
    CURRENT_OUTBOUND_RESOLVER
        .try_with(|w| w.clone())
        .ok()
}

#[inline]
pub fn is_rfc2544_fake_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

/// Dials a direct TCP socket, honoring optional `bind_interface` and `inet4_bind_address`
/// so traffic bypasses `utun` / `WinTun` virtual interfaces cleanly without routing loops.
pub async fn dial_direct_tcp(
    target: &TargetAddr,
    bind_interface: Option<&str>,
    inet4_bind_address: Option<&str>,
) -> Result<BoxStream> {
    let addrs = resolve_target_addrs(target).await?;
    let mut last_err = None;
    for addr in addrs {
        match dial_single_socket(addr, bind_interface, inet4_bind_address).await {
            Ok(s) => return Ok(Box::new(s)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("failed to resolve target {target}")))
}

pub async fn resolve_target_addrs(target: &TargetAddr) -> Result<Vec<SocketAddr>> {
    resolve_target_addrs_with(target, current_outbound_resolver_weak().as_ref()).await
}

pub async fn resolve_target_addrs_with(
    target: &TargetAddr,
    explicit_resolver: Option<&Weak<dyn OutboundDomainResolver>>,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = target.host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, target.port)]);
    }
    if target.host.eq_ignore_ascii_case("localhost") {
        return Ok(vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            target.port,
        )]);
    }

    let in_dns_dial = IN_DNS_UPSTREAM_DIAL.try_with(|v| *v).unwrap_or(false);
    if !in_dns_dial {
        if let Some(resolver) = explicit_resolver.and_then(|w| w.upgrade()) {
            if let Ok(ips) = resolver.resolve_host(&target.host).await {
                let mut v4 = Vec::new();
                let mut v6 = Vec::new();
                for ip in ips {
                    if is_rfc2544_fake_ip(ip) {
                        continue;
                    }
                    let sa = SocketAddr::new(ip, target.port);
                    if sa.is_ipv4() {
                        v4.push(sa);
                    } else {
                        v6.push(sa);
                    }
                }
                v4.extend(v6);
                if !v4.is_empty() {
                    return Ok(v4);
                }
            }
        }
    }

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let resolved = lookup_host((target.host.as_str(), target.port))
        .await
        .with_context(|| format!("DNS lookup failed for {}", target.host))?;
    for sa in resolved {
        if is_rfc2544_fake_ip(sa.ip()) {
            continue;
        }
        if sa.is_ipv4() {
            v4.push(sa);
        } else {
            v6.push(sa);
        }
    }
    v4.extend(v6);
    if v4.is_empty() {
        bail!(
            "DNS returned zero non-Fake-IP addresses for {}",
            target.host
        );
    }
    Ok(v4)
}

async fn dial_single_socket(
    addr: SocketAddr,
    bind_interface: Option<&str>,
    inet4_bind_address: Option<&str>,
) -> Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_nodelay(true);
    let _ = sock.set_keepalive(true);

    if !addr.ip().is_loopback() {
        if inet4_bind_address.unwrap_or("").trim().is_empty() {
            let any_addr: SocketAddr = if addr.is_ipv4() {
                "0.0.0.0:0".parse().unwrap()
            } else {
                "[::]:0".parse().unwrap()
            };
            let _ = sock.bind(&any_addr.into());
        }
        bind_socket_to_interface(&sock, addr.is_ipv4(), bind_interface, inet4_bind_address)?;
    }

    let std_sock: std::net::TcpStream = sock.into();
    let tsock = tokio::net::TcpSocket::from_std_stream(std_sock);
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, tsock.connect(addr))
        .await
        .with_context(|| format!("connect timeout to {addr}"))?
        .with_context(|| format!("connect failed to {addr}"))?;
    Ok(stream)
}

pub fn bind_udp_socket(
    ipv4: bool,
    bind_interface: Option<&str>,
    inet4_bind_address: Option<&str>,
) -> Result<UdpSocket> {
    let domain = if ipv4 { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if inet4_bind_address.unwrap_or("").trim().is_empty() {
        let any_addr: SocketAddr = if ipv4 {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        sock.bind(&any_addr.into())?;
    }
    bind_socket_to_interface(&sock, ipv4, bind_interface, inet4_bind_address)?;
    let std_udp: std::net::UdpSocket = sock.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

fn bind_socket_to_interface(
    sock: &Socket,
    ipv4: bool,
    bind_interface: Option<&str>,
    inet4_bind_address: Option<&str>,
) -> Result<()> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;
        if let Some(iface) = bind_interface.filter(|s| !s.trim().is_empty()) {
            if let Ok(cstr) = CString::new(iface.trim()) {
                unsafe {
                    let idx = libc::if_nametoindex(cstr.as_ptr());
                    if idx != 0 {
                        if ipv4 {
                            let _ = libc::setsockopt(
                                sock.as_raw_fd(),
                                libc::IPPROTO_IP,
                                libc::IP_BOUND_IF,
                                &idx as *const _ as *const libc::c_void,
                                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                            );
                        } else {
                            let _ = libc::setsockopt(
                                sock.as_raw_fd(),
                                libc::IPPROTO_IPV6,
                                libc::IPV6_BOUND_IF,
                                &idx as *const _ as *const libc::c_void,
                                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                            );
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_MULTICAST_IF, IPV6_UNICAST_IF,
            IP_MULTICAST_IF, IP_UNICAST_IF,
        };
        if let Some(iface) = bind_interface.filter(|s| !s.trim().is_empty()) {
            let idx = resolve_windows_interface_index(iface.trim());
            if idx != 0 {
                unsafe {
                    if ipv4 {
                        let be_idx = idx.to_be();
                        let _ = setsockopt(
                            sock.as_raw_socket() as usize,
                            IPPROTO_IP,
                            IP_UNICAST_IF,
                            &be_idx as *const _ as *const u8,
                            4,
                        );
                        let _ = setsockopt(
                            sock.as_raw_socket() as usize,
                            IPPROTO_IP,
                            IP_MULTICAST_IF,
                            &be_idx as *const _ as *const u8,
                            4,
                        );
                    } else {
                        let _ = setsockopt(
                            sock.as_raw_socket() as usize,
                            IPPROTO_IPV6,
                            IPV6_UNICAST_IF,
                            &idx as *const _ as *const u8,
                            4,
                        );
                        let _ = setsockopt(
                            sock.as_raw_socket() as usize,
                            IPPROTO_IPV6,
                            IPV6_MULTICAST_IF,
                            &idx as *const _ as *const u8,
                            4,
                        );
                    }
                }
            }
        }
    }

    let _ = bind_interface;
    if ipv4 {
        if let Some(ip_str) = inet4_bind_address.filter(|s| !s.trim().is_empty()) {
            if let Ok(ip) = ip_str.trim().parse::<Ipv4Addr>() {
                sock.bind(&SocketAddr::new(IpAddr::V4(ip), 0).into())?;
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn resolve_windows_interface_index(iface: &str) -> u32 {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        if_nametoindex, ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let clean = iface.trim();
    if clean.is_empty() {
        return 0;
    }

    // 1. Primary path: Windows friendly adapter alias (e.g. "WLAN", "以太网", "Ethernet", "WLAN 2")
    let wide: Vec<u16> = clean.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        if ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) == 0 {
            let mut idx = 0u32;
            if ConvertInterfaceLuidToIndex(&luid, &mut idx) == 0 && idx != 0 {
                return idx;
            }
        }
    }

    // 2. Fallback: ANSI NDIS interface name (e.g. "wireless_32768", "ethernet_32768")
    if let Ok(cstr) = std::ffi::CString::new(clean) {
        let idx = unsafe { if_nametoindex(cstr.as_ptr() as *const u8) };
        if idx != 0 {
            return idx;
        }
    }

    // 3. Fallback: explicit numeric interface index string
    clean.parse::<u32>().unwrap_or(0)
}

pub struct DirectUdpSession {
    sock: UdpSocket,
    has_interface_bind: bool,
    lo_sock: std::sync::OnceLock<UdpSocket>,
    resolver: Option<Weak<dyn OutboundDomainResolver>>,
}

impl DirectUdpSession {
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        bind_interface: Option<&str>,
        inet4_bind_address: Option<&str>,
    ) -> Result<BoxUdpSession> {
        Self::new_with_resolver(
            bind_interface,
            inet4_bind_address,
            current_outbound_resolver_weak(),
        )
    }

    pub fn new_with_resolver(
        bind_interface: Option<&str>,
        inet4_bind_address: Option<&str>,
        resolver: Option<Weak<dyn OutboundDomainResolver>>,
    ) -> Result<BoxUdpSession> {
        let sock = bind_udp_socket(true, bind_interface, inet4_bind_address)?;
        let has_interface_bind = bind_interface.map(|s| !s.trim().is_empty()).unwrap_or(false)
            || inet4_bind_address.map(|s| !s.trim().is_empty()).unwrap_or(false);
        Ok(Box::new(Self {
            sock,
            has_interface_bind,
            lo_sock: std::sync::OnceLock::new(),
            resolver,
        }))
    }
}

#[async_trait]
impl UdpRelaySession for DirectUdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let addrs = resolve_target_addrs_with(
            target,
            self.resolver
                .as_ref()
                .or(current_outbound_resolver_weak().as_ref()),
        )
        .await?;
        let dst = addrs
            .into_iter()
            .find(|a| a.is_ipv4())
            .ok_or_else(|| anyhow!("no IPv4 address for UDP target {target}"))?;
        if dst.ip().is_loopback() && self.has_interface_bind {
            if self.lo_sock.get().is_none() {
                if let Ok(s) = bind_udp_socket(true, None, None) {
                    let _ = self.lo_sock.set(s);
                }
            }
            if let Some(lo) = self.lo_sock.get() {
                lo.send_to(payload, dst).await?;
                return Ok(());
            }
        }
        self.sock.send_to(payload, dst).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        if let Some(lo) = self.lo_sock.get() {
            let mut buf_main = vec![0u8; 4096];
            let mut buf_lo = vec![0u8; 4096];
            tokio::select! {
                res = self.sock.recv_from(&mut buf_main) => {
                    let (n, src) = res?;
                    buf_main.truncate(n);
                    Ok((buf_main, TargetAddr::from_socket_addr(src)))
                }
                res = lo.recv_from(&mut buf_lo) => {
                    let (n, src) = res?;
                    buf_lo.truncate(n);
                    Ok((buf_lo, TargetAddr::from_socket_addr(src)))
                }
            }
        } else {
            let mut buf = vec![0u8; 4096];
            let (n, src) = self.sock.recv_from(&mut buf).await?;
            buf.truncate(n);
            Ok((buf, TargetAddr::from_socket_addr(src)))
        }
    }
}

/// Performs a SOCKS5 `CONNECT` handshake over `stream` (supports 2-hop / N-hop in-memory `detour`!).
pub async fn handshake_socks5_tcp(
    mut stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    stream = wrap_outbound_stream(stream, ob, server_host).await?;

    let user = ob.username.as_deref().unwrap_or("");
    let pass = ob.password.as_deref().unwrap_or("");
    let has_auth = !user.is_empty() || !pass.is_empty();

    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    stream.flush().await?;

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .context("read SOCKS5 method negotiation")?;
    if method_resp[0] != 0x05 {
        bail!("SOCKS5 invalid version byte 0x{:02x}", method_resp[0]);
    }
    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                bail!("SOCKS5 username/password exceeds 255 bytes");
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            stream.write_all(&auth_req).await?;
            stream.flush().await?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .context("read SOCKS5 auth response")?;
            if auth_resp[1] != 0x00 {
                bail!("SOCKS5 authentication rejected (status=0x{:02x})", auth_resp[1]);
            }
        }
        0xFF => bail!("SOCKS5 server rejected all auth methods"),
        other => bail!("SOCKS5 unsupported auth method 0x{other:02x}"),
    }

    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // CONNECT
    target.encode_socks5(&mut req)?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .context("read SOCKS5 CONNECT reply header")?;
    if hdr[0] != 0x05 {
        bail!("SOCKS5 invalid reply version 0x{:02x}", hdr[0]);
    }
    if hdr[1] != 0x00 {
        bail!("SOCKS5 CONNECT failed with reply code 0x{:02x}", hdr[1]);
    }
    skip_socks5_bound_addr(&mut stream, hdr[3]).await?;
    Ok(stream)
}

async fn skip_socks5_bound_addr(stream: &mut BoxStream, atyp: u8) -> Result<TargetAddr> {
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
            let ip = std::net::Ipv6Addr::from(arr);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok(TargetAddr::new(ip.to_string(), port))
        }
        other => bail!("invalid SOCKS5 bound ATYP 0x{other:02x}"),
    }
}

/// SOCKS5 `UDP ASSOCIATE` session for direct SOCKS5 UDP relay.
pub struct Socks5UdpSession {
    _ctrl: Arc<Mutex<BoxStream>>,
    udp: UdpSocket,
    relay_addr: SocketAddr,
}

impl Socks5UdpSession {
    pub async fn connect(mut ctrl: BoxStream, ob: &OutboundConfig) -> Result<BoxUdpSession> {
        let server_host = ob.server.as_deref().unwrap_or("127.0.0.1");
        let user = ob.username.as_deref().unwrap_or("");
        let pass = ob.password.as_deref().unwrap_or("");
        let has_auth = !user.is_empty() || !pass.is_empty();

        if has_auth {
            ctrl.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            ctrl.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut mr = [0u8; 2];
        ctrl.read_exact(&mut mr).await?;
        if mr[1] == 0x02 {
            let ub = user.as_bytes();
            let pb = pass.as_bytes();
            let mut ar = Vec::with_capacity(3 + ub.len() + pb.len());
            ar.push(0x01);
            ar.push(ub.len() as u8);
            ar.extend_from_slice(ub);
            ar.push(pb.len() as u8);
            ar.extend_from_slice(pb);
            ctrl.write_all(&ar).await?;
            let mut resp = [0u8; 2];
            ctrl.read_exact(&mut resp).await?;
            if resp[1] != 0x00 {
                bail!("SOCKS5 UDP ASSOCIATE auth failed");
            }
        } else if mr[1] != 0x00 {
            bail!("SOCKS5 UDP ASSOCIATE unsupported method 0x{:02x}", mr[1]);
        }

        // UDP ASSOCIATE 0.0.0.0:0
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut hdr = [0u8; 4];
        ctrl.read_exact(&mut hdr).await?;
        if hdr[1] != 0x00 {
            bail!("SOCKS5 UDP ASSOCIATE failed: 0x{:02x}", hdr[1]);
        }
        let mut bound = skip_socks5_bound_addr(&mut ctrl, hdr[3]).await?;
        if bound.host == "0.0.0.0" || bound.host == "::" || bound.host.is_empty() {
            bound.host = server_host.to_string();
        }
        let addrs = resolve_target_addrs(&bound).await?;
        let relay_addr = addrs[0];
        let udp = UdpSocket::bind(if relay_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        Ok(Box::new(Self {
            _ctrl: Arc::new(Mutex::new(ctrl)),
            udp,
            relay_addr,
        }))
    }
}

#[async_trait]
impl UdpRelaySession for Socks5UdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let mut pkt = Vec::with_capacity(16 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG=0
        target.encode_socks5(&mut pkt)?;
        pkt.extend_from_slice(payload);
        self.udp.send_to(&pkt, self.relay_addr).await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut buf = vec![0u8; 65535];
        let (n, _) = self.udp.recv_from(&mut buf).await?;
        if n < 8 || buf[2] != 0 {
            bail!("invalid SOCKS5 UDP datagram");
        }
        let (src, hdr_len) = TargetAddr::decode_socks5_from_slice(&buf[3..n])?;
        Ok((buf[3 + hdr_len..n].to_vec(), src))
    }
}

/// Performs an HTTP/1.1 `CONNECT` handshake over `stream` (supports TLS/uTLS & 2-hop `detour`!).
pub async fn handshake_http_connect(
    mut stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    stream = wrap_outbound_stream(stream, ob, server_host).await?;

    let authority = target.to_string();
    let user = ob.username.as_deref().unwrap_or("");
    let pass = ob.password.as_deref().unwrap_or("");

    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if !user.is_empty() || !pass.is_empty() {
        let token = STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let hdr_end = loop {
        let n = stream
            .read(&mut tmp)
            .await
            .context("read HTTP CONNECT response")?;
        if n == 0 {
            bail!("unexpected EOF waiting for HTTP CONNECT 200 response");
        }
        resp.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if resp.len() > 16384 {
            bail!("HTTP CONNECT response header exceeded 16 KiB");
        }
    };

    let head_str = String::from_utf8_lossy(&resp[..hdr_end]);
    let status_line = head_str.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if code != 200 {
        bail!("HTTP CONNECT rejected: {status_line}");
    }

    if resp.len() > hdr_end {
        let extra = resp[hdr_end..].to_vec();
        Ok(Box::new(PrefixedStream::new(extra, stream)))
    } else {
        Ok(stream)
    }
}
