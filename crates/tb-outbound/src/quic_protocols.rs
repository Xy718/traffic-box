use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use blake2::digest::{Update as Blake2Update, VariableOutput};
use blake2::Blake2bVar;
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex as SyncMutex;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig as QuinnClientConfig, Connection as QuinnConnection, Endpoint,
    EndpointConfig, TokioRuntime, TransportConfig as QuinnTransportConfig, UdpPoller,
};
use rand::{Rng, RngCore};
use tb_config::OutboundConfig;
use tb_utls::{build_rustls_client_config, TlsClientSettings};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::direct_proxy::{bind_udp_socket, resolve_target_addrs};
use crate::transport::{build_tls_settings, BoxStream, BoxUdpSession, TargetAddr, UdpRelaySession};

// ============================================================================
// Custom AsyncUdpSocket for Hysteria2 Salamander Obfuscation + Port Hopping
// ============================================================================

#[derive(Debug)]
struct TokioUdpPoller {
    sock: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for TokioUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}

struct HoppingSalamanderSocket {
    sock: Arc<tokio::net::UdpSocket>,
    salamander_psk: Option<Vec<u8>>,
    primary_peer: SocketAddr,
    hop_ports: Vec<u16>,
    hop_interval: Duration,
    hop_state: SyncMutex<(Instant, u16)>,
}

impl fmt::Debug for HoppingSalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HoppingSalamanderSocket")
            .field("primary_peer", &self.primary_peer)
            .field("salamander", &self.salamander_psk.is_some())
            .field("hop_ports_count", &self.hop_ports.len())
            .finish()
    }
}

impl HoppingSalamanderSocket {
    fn new(
        sock: tokio::net::UdpSocket,
        salamander_psk: Option<Vec<u8>>,
        primary_peer: SocketAddr,
        hop_ports: Vec<u16>,
        hop_interval: Duration,
    ) -> Self {
        let initial_port = if hop_ports.is_empty() {
            primary_peer.port()
        } else {
            hop_ports[rand::thread_rng().gen_range(0..hop_ports.len())]
        };
        Self {
            sock: Arc::new(sock),
            salamander_psk,
            primary_peer,
            hop_ports,
            hop_interval,
            hop_state: SyncMutex::new((Instant::now(), initial_port)),
        }
    }

    fn target_destination(&self, orig: SocketAddr) -> SocketAddr {
        if self.hop_ports.is_empty() || orig.ip() != self.primary_peer.ip() {
            return orig;
        }
        let mut st = self.hop_state.lock();
        if st.0.elapsed() >= self.hop_interval {
            st.0 = Instant::now();
            st.1 = self.hop_ports[rand::thread_rng().gen_range(0..self.hop_ports.len())];
        }
        SocketAddr::new(self.primary_peer.ip(), st.1)
    }
}

fn salamander_blake2b_256(psk: &[u8], salt8: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2bVar::new(32).unwrap();
    hasher.update(psk);
    hasher.update(salt8);
    let mut out = [0u8; 32];
    hasher.finalize_variable(&mut out).unwrap();
    out
}

impl AsyncUdpSocket for HoppingSalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TokioUdpPoller {
            sock: Arc::clone(&self.sock),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let dst = self.target_destination(transmit.destination);
        let seg_size = transmit
            .segment_size
            .unwrap_or(transmit.contents.len().max(1));

        for chunk in transmit.contents.chunks(seg_size) {
            if let Some(psk) = &self.salamander_psk {
                let mut salt = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut salt);
                let key = salamander_blake2b_256(psk, &salt);
                let mut obfs = Vec::with_capacity(8 + chunk.len());
                obfs.extend_from_slice(&salt);
                for (i, &b) in chunk.iter().enumerate() {
                    obfs.push(b ^ key[i & 31]);
                }
                self.sock.try_send_to(&obfs, dst)?;
            } else {
                self.sock.try_send_to(chunk, dst)?;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.sock.poll_recv_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }

            if let Some(psk) = &self.salamander_psk {
                let mut tmp = [0u8; 4096];
                match self.sock.try_recv_from(&mut tmp) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                    Ok((n, mut src)) => {
                        if !self.hop_ports.is_empty() && src.ip() == self.primary_peer.ip() {
                            src = self.primary_peer;
                        }
                        if n <= 8 {
                            continue;
                        }
                        let key = salamander_blake2b_256(psk, &tmp[..8]);
                        let plen = (n - 8).min(bufs[0].len());
                        for i in 0..plen {
                            bufs[0][i] = tmp[8 + i] ^ key[i & 31];
                        }
                        meta[0] = RecvMeta {
                            addr: src,
                            len: plen,
                            stride: plen,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                }
            } else {
                match self.sock.try_recv_from(&mut bufs[0]) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(e) => return Poll::Ready(Err(e)),
                    Ok((n, mut src)) => {
                        if !self.hop_ports.is_empty() && src.ip() == self.primary_peer.ip() {
                            src = self.primary_peer;
                        }
                        meta[0] = RecvMeta {
                            addr: src,
                            len: n,
                            stride: n,
                            ecn: None,
                            dst_ip: None,
                        };
                        return Poll::Ready(Ok(1));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
}

// ============================================================================
// QUIC Varint Helpers (RFC 9000)
// ============================================================================

fn put_quic_varint(dst: &mut Vec<u8>, val: u64) {
    if val <= 63 {
        dst.push(val as u8);
    } else if val <= 16383 {
        dst.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val <= 1_073_741_823 {
        dst.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        dst.extend_from_slice(&(val | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn read_quic_varint_slice(buf: &[u8], cur: &mut usize) -> Result<u64> {
    if *cur >= buf.len() {
        bail!("unexpected EOF reading QUIC varint");
    }
    let first = buf[*cur];
    let len = 1usize << (first >> 6);
    if *cur + len > buf.len() {
        bail!("truncated QUIC varint");
    }
    let mut val = (first & 0x3f) as u64;
    for i in 1..len {
        val = (val << 8) | (buf[*cur + i] as u64);
    }
    *cur += len;
    Ok(val)
}

async fn read_quic_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let mut b0 = [0u8; 1];
    tokio::io::AsyncReadExt::read_exact(r, &mut b0).await?;
    let len = 1usize << (b0[0] >> 6);
    let mut val = (b0[0] & 0x3f) as u64;
    if len > 1 {
        let mut rest = [0u8; 8];
        tokio::io::AsyncReadExt::read_exact(r, &mut rest[..len - 1]).await?;
        for &byte in &rest[..(len - 1)] {
            val = (val << 8) | (byte as u64);
        }
    }
    Ok(val)
}

// ============================================================================
// Hysteria2 Client (QUIC + Salamander + Port Hopping + HTTP/3 /auth + UDP)
// ============================================================================

pub struct Hysteria2Client {
    ob: OutboundConfig,
    bind_interface: Option<String>,
    inet4_bind_address: Option<String>,
    conn_slot: tokio::sync::Mutex<Option<Arc<Hy2ActiveConn>>>,
}

type Hy2UdpSessions = SyncMutex<HashMap<u32, mpsc::UnboundedSender<(Vec<u8>, TargetAddr)>>>;
type Hy2UdpFragMap = HashMap<(u32, u16), (u8, TargetAddr, HashMap<u8, Vec<u8>>)>;

struct Hy2ActiveConn {
    _endpoint: Endpoint,
    quic_conn: QuinnConnection,
    udp_sessions: Hy2UdpSessions,
    active_streams: AtomicUsize,
    next_udp_sid: AtomicU32,
    next_pkt_id: std::sync::atomic::AtomicU16,
}

impl Hysteria2Client {
    pub fn new(
        ob: OutboundConfig,
        bind_interface: Option<String>,
        inet4_bind_address: Option<String>,
    ) -> Self {
        Self {
            ob,
            bind_interface,
            inet4_bind_address,
            conn_slot: tokio::sync::Mutex::new(None),
        }
    }

    async fn get_or_connect(&self) -> Result<Arc<Hy2ActiveConn>> {
        let mut guard = self.conn_slot.lock().await;
        if let Some(prev) = guard.take() {
            if prev.quic_conn.close_reason().is_none() {
                *guard = Some(Arc::clone(&prev));
                return Ok(prev);
            }
        }
        let fresh = self.dial_new_quic().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn dial_new_quic(&self) -> Result<Arc<Hy2ActiveConn>> {
        let server_host = self.ob.server.as_deref().unwrap_or("");
        let server_port = self.ob.server_port.unwrap_or(443);
        let addrs = resolve_target_addrs(&TargetAddr::new(server_host, server_port)).await?;
        let peer_addr = addrs[0];

        let mut tls_settings = if let Some(t) = &self.ob.tls {
            build_tls_settings(t, server_host, None)?
        } else {
            TlsClientSettings {
                server_name: server_host.to_string(),
                ..Default::default()
            }
        };
        if tls_settings.alpn.is_empty() {
            tls_settings.alpn = vec!["h3".to_string()];
        }
        let sni_host = if tls_settings.server_name.is_empty() {
            server_host.to_string()
        } else {
            tls_settings.server_name.clone()
        };

        let rustls_cfg = build_rustls_client_config(&tls_settings);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| anyhow!("build Hysteria2 QUIC TLS config: {e}"))?;
        let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));

        let mut transport = QuinnTransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(35).try_into().unwrap()));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.stream_receive_window(quinn::VarInt::from_u32(2 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
        transport.send_window(8 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(512 * 1024));
        transport.datagram_send_buffer_size(512 * 1024);
        client_cfg.transport_config(Arc::new(transport));

        let eff_iface = if peer_addr.ip().is_loopback() {
            None
        } else {
            self.bind_interface.as_deref()
        };
        let eff_bind = if peer_addr.ip().is_loopback() {
            None
        } else {
            self.inet4_bind_address.as_deref()
        };
        let udp = bind_udp_socket(peer_addr.is_ipv4(), eff_iface, eff_bind)?;

        let salamander_psk = self.ob.obfs.as_ref().and_then(|o| {
            if o.r#type.eq_ignore_ascii_case("salamander") && !o.password.is_empty() {
                Some(o.password.as_bytes().to_vec())
            } else {
                None
            }
        });

        let hop_ports = parse_port_ranges(self.ob.server_ports.as_slice());
        let hop_interval = parse_go_duration_secs(self.ob.hop_interval.as_deref(), 30);

        let custom_sock = Arc::new(HoppingSalamanderSocket::new(
            udp,
            salamander_psk,
            peer_addr,
            hop_ports,
            hop_interval,
        ));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            custom_sock,
            Arc::new(TokioRuntime),
        )
        .context("create Hysteria2 QUIC endpoint")?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint
            .connect(peer_addr, &sni_host)
            .context("start Hysteria2 QUIC handshake")?;
        let quic_conn = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .context("Hysteria2 QUIC handshake timeout")?
            .context("Hysteria2 QUIC handshake failed")?;

        // Perform RFC 9114 HTTP/3 `/auth` handshake
        let rx_bps = (self.ob.down_mbps.unwrap_or(0) as u64) * 1_000_000 / 8;
        hy2_http3_authenticate(
            &quic_conn,
            self.ob.password.as_deref().unwrap_or(""),
            rx_bps,
        )
        .await?;

        let active = Arc::new(Hy2ActiveConn {
            _endpoint: endpoint,
            quic_conn: quic_conn.clone(),
            udp_sessions: SyncMutex::new(HashMap::new()),
            active_streams: AtomicUsize::new(0),
            next_udp_sid: AtomicU32::new(1),
            next_pkt_id: std::sync::atomic::AtomicU16::new(1),
        });

        // Active-stream-aware keep-alive & idle reaper: keeps active node warm while any TCP/UDP stream
        // is open, and cleanly closes unselected URLTest QUIC connections after ~20s of zero streams!
        let weak_ka = Arc::downgrade(&active);
        let ka_conn = quic_conn.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.tick().await;
            let mut idle_ticks = 0u32;
            loop {
                interval.tick().await;
                if ka_conn.close_reason().is_some() {
                    break;
                }
                let Some(act) = weak_ka.upgrade() else {
                    ka_conn.close(0u32.into(), b"dropped");
                    break;
                };
                if act.active_streams.load(Ordering::Relaxed) > 0 {
                    idle_ticks = 0;
                } else {
                    idle_ticks += 1;
                    if idle_ticks >= 2 {
                        ka_conn.close(0u32.into(), b"idle");
                        break;
                    }
                }
            }
        });

        // Spawn QUIC Datagram receiver loop for Hysteria2 UDP (using Weak to avoid reference cycles)
        let weak_rx = Arc::downgrade(&active);
        let dgram_conn = quic_conn;
        tokio::spawn(async move {
            let mut frags: Hy2UdpFragMap = HashMap::new();
            while let Ok(dgram) = dgram_conn.read_datagram().await {
                let Some(active_rx) = weak_rx.upgrade() else {
                    break;
                };
                if dgram.len() < 9 {
                    continue;
                }
                let sid = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
                let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
                let frag_id = dgram[6];
                let frag_cnt = dgram[7];
                let mut cur = 8usize;
                let Ok(alen) = read_quic_varint_slice(&dgram, &mut cur) else {
                    continue;
                };
                let alen = alen as usize;
                if cur + alen > dgram.len() {
                    continue;
                }
                let addr_str = String::from_utf8_lossy(&dgram[cur..cur + alen]).to_string();
                let Ok(src_target) = TargetAddr::parse_host_port(&addr_str) else {
                    continue;
                };
                let payload = dgram[cur + alen..].to_vec();

                let full_payload = if frag_cnt <= 1 {
                    Some((payload, src_target))
                } else {
                    let ent = frags
                        .entry((sid, pkt_id))
                        .or_insert_with(|| (frag_cnt, src_target.clone(), HashMap::new()));
                    ent.2.insert(frag_id, payload);
                    if ent.2.len() == frag_cnt as usize {
                        let (_, tgt, mut parts) = frags.remove(&(sid, pkt_id)).unwrap();
                        let mut joined = Vec::new();
                        let mut ok = true;
                        for idx in 0..frag_cnt {
                            if let Some(p) = parts.remove(&idx) {
                                joined.extend_from_slice(&p);
                            } else {
                                ok = false;
                                break;
                            }
                        }
                        if ok { Some((joined, tgt)) } else { None }
                    } else {
                        if frags.len() > 256 {
                            frags.clear();
                        }
                        None
                    }
                };

                if let Some((data, src)) = full_payload {
                    let tx_opt = active_rx.udp_sessions.lock().get(&sid).cloned();
                    if let Some(tx) = tx_opt {
                        let _ = tx.send((data, src));
                    }
                }
            }
        });

        Ok(active)
    }

    pub async fn dial_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let active = self.get_or_connect().await?;
        let (mut send, recv) = active
            .quic_conn
            .open_bi()
            .await
            .context("open Hysteria2 QUIC stream")?;

        let addr_str = target.to_string();
        let pad_len: usize = rand::thread_rng().gen_range(32..=96);
        let pad_bytes = vec![b'a'; pad_len];

        let mut req = Vec::with_capacity(16 + addr_str.len() + pad_len);
        put_quic_varint(&mut req, 0x401); // FrameTypeTCPRequest
        put_quic_varint(&mut req, addr_str.len() as u64);
        req.extend_from_slice(addr_str.as_bytes());
        put_quic_varint(&mut req, pad_len as u64);
        req.extend_from_slice(&pad_bytes);

        send.write_all(&req)
            .await
            .context("write Hysteria2 TCPRequest")?;

        active.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hy2TcpStream {
            send,
            recv,
            _active: active,
            resp_checked: false,
            resp_buf: BytesMut::new(),
            app_in: BytesMut::new(),
        }))
    }

    pub async fn open_udp(&self) -> Result<BoxUdpSession> {
        let active = self.get_or_connect().await?;
        let sid = active.next_udp_sid.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        active.udp_sessions.lock().insert(sid, tx);
        active.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hy2UdpSession {
            sid,
            active,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

struct Hy2TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _active: Arc<Hy2ActiveConn>,
    resp_checked: bool,
    resp_buf: BytesMut,
    app_in: BytesMut,
}

impl Drop for Hy2TcpStream {
    fn drop(&mut self) {
        self._active.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Hy2TcpStream {
    fn try_parse_tcp_response(&mut self) -> io::Result<()> {
        if self.resp_checked || self.resp_buf.len() < 3 {
            return Ok(());
        }
        let status = self.resp_buf[0];
        let mut cur = 1usize;
        let Ok(mlen) = read_quic_varint_slice(&self.resp_buf, &mut cur) else {
            return Ok(());
        };
        let mlen = mlen as usize;
        if cur + mlen >= self.resp_buf.len() {
            return Ok(());
        }
        let msg = String::from_utf8_lossy(&self.resp_buf[cur..cur + mlen]).to_string();
        cur += mlen;
        let Ok(plen) = read_quic_varint_slice(&self.resp_buf, &mut cur) else {
            return Ok(());
        };
        let plen = plen as usize;
        if cur + plen > self.resp_buf.len() {
            return Ok(());
        }
        cur += plen;
        let _ = self.resp_buf.split_to(cur);
        self.resp_checked = true;
        if status != 0 {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("Hysteria2 remote TCP error: {msg}"),
            ));
        }
        if !self.resp_buf.is_empty() {
            self.app_in.extend_from_slice(&self.resp_buf.split());
        }
        Ok(())
    }
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.try_parse_tcp_response()?;
            if !this.app_in.is_empty() {
                let n = buf.remaining().min(this.app_in.len());
                buf.put_slice(&this.app_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.resp_checked {
                return Pin::new(&mut this.recv).poll_read(cx, buf);
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.recv).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Hysteria2 stream closed before TCPResponse",
                        )));
                    }
                    this.resp_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send).poll_shutdown(cx)
    }
}

struct Hy2UdpSession {
    sid: u32,
    active: Arc<Hy2ActiveConn>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, TargetAddr)>>,
}

impl Drop for Hy2UdpSession {
    fn drop(&mut self) {
        self.active.udp_sessions.lock().remove(&self.sid);
        self.active.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait]
impl UdpRelaySession for Hy2UdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let addr_str = target.to_string();
        let pkt_id = self.active.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let max_dgram = self
            .active
            .quic_conn
            .max_datagram_size()
            .unwrap_or(1200)
            .saturating_sub(16 + addr_str.len())
            .max(512);

        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(max_dgram).collect()
        };
        let frag_cnt = chunks.len() as u8;
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut pkt = Vec::with_capacity(14 + addr_str.len() + chunk.len());
            pkt.extend_from_slice(&self.sid.to_be_bytes());
            pkt.extend_from_slice(&pkt_id.to_be_bytes());
            pkt.push(idx as u8);
            pkt.push(frag_cnt);
            put_quic_varint(&mut pkt, addr_str.len() as u64);
            pkt.extend_from_slice(addr_str.as_bytes());
            pkt.extend_from_slice(chunk);
            self.active
                .quic_conn
                .send_datagram(Bytes::from(pkt))
                .context("send Hysteria2 QUIC datagram")?;
        }
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("Hysteria2 UDP session closed"))
    }
}

/// Minimal, zero-dependency RFC 9114 HTTP/3 + RFC 9204 QPACK `/auth` handshake for Hysteria2!
async fn hy2_http3_authenticate(
    quic_conn: &QuinnConnection,
    password: &str,
    rx_bps: u64,
) -> Result<()> {
    // 1. Open HTTP/3 Client Control Stream (type 0x00) and send minimal RFC 9114 SETTINGS frame (type 0x04).
    // Note: Hysteria2 relays UDP over raw RFC 9000 QUIC Datagrams (`quic.Config.EnableDatagrams`),
    // NOT RFC 9297 HTTP/3 Datagrams (`http3.Server.EnableDatagrams == false`), so we must NOT send
    // `SETTINGS_H3_DATAGRAM = 1` on the HTTP/3 control stream!
    let mut ctrl = quic_conn
        .open_uni()
        .await
        .context("open H3 control stream")?;
    let ctrl_bytes = [0x00u8, 0x04, 0x00];
    ctrl.write_all(&ctrl_bytes).await?;

    // Drain server uni streams (control / QPACK encoder/decoder) in background so flow control stays clean
    let conn_bg = quic_conn.clone();
    tokio::spawn(async move {
        // Keep `ctrl` open for connection lifetime!
        let _keep_ctrl = ctrl;
        while let Ok(mut uni) = conn_bg.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 256];
                while tokio::io::AsyncReadExt::read(&mut uni, &mut sink)
                    .await
                    .unwrap_or(0)
                    > 0
                {}
            });
        }
    });

    // 2. Open bidirectional HTTP/3 request stream 0 and send `POST https://hysteria/auth`
    let (mut req_send, mut req_recv) = quic_conn
        .open_bi()
        .await
        .context("open Hysteria2 H3 /auth stream")?;

    let pad_len: usize = rand::thread_rng().gen_range(32..=96);
    let padding: String = (0..pad_len).map(|_| 'x').collect();
    let rx_str = rx_bps.to_string();

    let mut qpack = Vec::with_capacity(192);
    qpack.push(0x00); // Required Insert Count = 0
    qpack.push(0x00); // Delta Base = 0
    qpack.push(0xc0 | 20); // :method = POST (static idx 20)
    qpack.push(0xc0 | 23); // :scheme = https (static idx 23)
    qpack_push_static_name_ref(&mut qpack, 0, b"hysteria"); // :authority = hysteria
    qpack_push_static_name_ref(&mut qpack, 1, b"/auth"); // :path = /auth
    qpack_push_literal(&mut qpack, b"user-agent", b"traffic-box/0.1.0");
    qpack_push_literal(&mut qpack, b"hysteria-auth", password.as_bytes());
    qpack_push_literal(&mut qpack, b"hysteria-cc-rx", rx_str.as_bytes());
    qpack_push_literal(&mut qpack, b"hysteria-padding", padding.as_bytes());

    let mut h3_frame = Vec::with_capacity(8 + qpack.len());
    put_quic_varint(&mut h3_frame, 0x01); // H3 Frame: HEADERS
    put_quic_varint(&mut h3_frame, qpack.len() as u64);
    h3_frame.extend_from_slice(&qpack);

    req_send.write_all(&h3_frame).await?;
    req_send.finish()?;

    // 3. Read HTTP/3 response frames until HEADERS (`0x01`) is received
    loop {
        let ftype = read_quic_varint_async(&mut req_recv).await?;
        let flen = read_quic_varint_async(&mut req_recv).await? as usize;
        if flen > 65536 {
            bail!("Hysteria2 /auth H3 response frame oversize: {flen}");
        }
        let mut fbody = vec![0u8; flen];
        tokio::io::AsyncReadExt::read_exact(&mut req_recv, &mut fbody).await?;
        if ftype == 0x01 {
            let status = qpack_extract_status(&fbody)?;
            if status != 233 {
                bail!("Hysteria2 authentication failed with HTTP status {status}");
            }
            return Ok(());
        }
    }
}

fn qpack_push_int(dst: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        dst.push(first_mask | (val as u8));
    } else {
        dst.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            dst.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        dst.push(val as u8);
    }
}

fn qpack_push_static_name_ref(dst: &mut Vec<u8>, static_idx: usize, value: &[u8]) {
    // 01 N(0) T(1) + 4-bit index => 0x50
    qpack_push_int(dst, 0x50, 4, static_idx);
    // H(0) + 7-bit length
    qpack_push_int(dst, 0x00, 7, value.len());
    dst.extend_from_slice(value);
}

fn qpack_push_literal(dst: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // 001 N(0) H(0) + 3-bit name length => 0x20
    qpack_push_int(dst, 0x20, 3, name.len());
    dst.extend_from_slice(name);
    // H(0) + 7-bit value length
    qpack_push_int(dst, 0x00, 7, value.len());
    dst.extend_from_slice(value);
}

fn qpack_read_int(buf: &[u8], cur: &mut usize, prefix_bits: u8) -> Result<usize> {
    if *cur >= buf.len() {
        bail!("QPACK integer EOF");
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[*cur] & mask) as usize;
    *cur += 1;
    if val < (mask as usize) {
        return Ok(val);
    }
    let mut shift = 0usize;
    loop {
        if *cur >= buf.len() {
            bail!("QPACK integer continuation EOF");
        }
        let b = buf[*cur];
        *cur += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    Ok(val)
}

fn qpack_read_str(buf: &[u8], cur: &mut usize, prefix_bits: u8) -> Result<String> {
    if *cur >= buf.len() {
        bail!("QPACK string EOF");
    }
    let huffman = (buf[*cur] & (1u8 << prefix_bits)) != 0;
    let slen = qpack_read_int(buf, cur, prefix_bits)?;
    if *cur + slen > buf.len() {
        bail!("QPACK string exceeds frame");
    }
    let raw = &buf[*cur..*cur + slen];
    *cur += slen;
    if huffman {
        hpack_huffman_decode(raw)
    } else {
        Ok(String::from_utf8_lossy(raw).to_string())
    }
}

/// Extracts `:status` integer from a QPACK static-only response header block!
fn qpack_extract_status(block: &[u8]) -> Result<u16> {
    if block.len() < 3 {
        bail!("QPACK block too short");
    }
    let mut cur = 0usize;
    let _ric = qpack_read_int(block, &mut cur, 7)?;
    let _db = qpack_read_int(block, &mut cur, 7)?;

    while cur < block.len() {
        let b = block[cur];
        if (b & 0x80) != 0 {
            // Indexed field line: 1 T(1=static) + 6-bit index
            let is_static = (b & 0x40) != 0;
            let idx = qpack_read_int(block, &mut cur, 6)?;
            if is_static {
                let code = match idx {
                    24 => Some(103),
                    25 => Some(200),
                    26 => Some(304),
                    27 => Some(404),
                    28 => Some(503),
                    63 => Some(100),
                    64 => Some(204),
                    65 => Some(206),
                    66 => Some(302),
                    67 => Some(400),
                    68 => Some(403),
                    69 => Some(421),
                    70 => Some(425),
                    71 => Some(500),
                    _ => None,
                };
                if let Some(c) = code {
                    return Ok(c);
                }
            }
        } else if (b & 0xC0) == 0x40 {
            // Literal field line with name reference: 01 N T + 4-bit index
            let is_static = (b & 0x10) != 0;
            let idx = qpack_read_int(block, &mut cur, 4)?;
            let val = qpack_read_str(block, &mut cur, 7)?;
            // Static indices 24..=28 and 63..=71 all have name `:status`!
            if is_static && (matches!(idx, 24..=28) || matches!(idx, 63..=71)) {
                if let Ok(code) = val.trim().parse::<u16>() {
                    return Ok(code);
                }
            }
        } else if (b & 0xE0) == 0x20 {
            // Literal field line with literal name: 001 N H + 3-bit name len
            let name = qpack_read_str(block, &mut cur, 3)?;
            let val = qpack_read_str(block, &mut cur, 7)?;
            if name == ":status" {
                if let Ok(code) = val.trim().parse::<u16>() {
                    return Ok(code);
                }
            }
        } else {
            break;
        }
    }
    bail!("Hysteria2 H3 response missing :status header")
}

/// Complete RFC 7541 Appendix B Huffman decoder (used by Go `quic-go/http3` QPACK responses!).
fn hpack_huffman_decode(src: &[u8]) -> Result<String> {
    // (code, bit_len) for ASCII symbols 0..=255 per RFC 7541 Appendix B
    const TABLE: [(u32, u8); 256] = [
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28),
        (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24),
        (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28),
        (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28),
        (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28),
        (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
        (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8),
        (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5),
        (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7),
        (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6),
        (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7),
        (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7),
        (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7),
        (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
        (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
        (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13),
        (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
        (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22),
        (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23),
        (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22),
        (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
        (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22),
        (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21),
        (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23),
        (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
        (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21),
        (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22),
        (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22),
        (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
        (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22),
        (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26),
        (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24),
        (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
        (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21),
        (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27),
        (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20),
        (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
        (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24),
        (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27),
        (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27),
        (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
        (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
    ];

    let mut out = Vec::with_capacity(src.len() * 2);
    let mut acc: u64 = 0;
    let mut bits: u8 = 0;
    for &byte in src {
        acc = (acc << 8) | (byte as u64);
        bits += 8;
        'outer: loop {
            if bits < 5 {
                break;
            }
            for (sym, &(code, clen)) in TABLE.iter().enumerate() {
                if bits >= clen {
                    let top = ((acc >> (bits - clen)) & ((1u64 << clen) - 1)) as u32;
                    if top == code {
                        out.push(sym as u8);
                        bits -= clen;
                        acc &= (1u64 << bits) - 1;
                        continue 'outer;
                    }
                }
            }
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

fn parse_port_ranges(specs: &[String]) -> Vec<u16> {
    let mut ports = Vec::new();
    for spec in specs {
        for part in spec.split(',') {
            let trimmed = part.trim();
            if let Some((a, b)) = trimmed.split_once(':').or_else(|| trimmed.split_once('-')) {
                if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                    let start = lo.min(hi);
                    let end = lo.max(hi);
                    for p in start..=end {
                        ports.push(p);
                        if ports.len() >= 4096 {
                            return ports;
                        }
                    }
                }
            } else if let Ok(p) = trimmed.parse::<u16>() {
                ports.push(p);
            }
        }
    }
    ports
}

fn parse_go_duration_secs(raw: Option<&str>, default_secs: u64) -> Duration {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Duration::from_secs(default_secs);
    };
    if let Some(num) = s.strip_suffix("ms") {
        if let Ok(ms) = num.parse::<u64>() {
            return Duration::from_millis(ms.max(100));
        }
    } else if let Some(num) = s.strip_suffix('s') {
        if let Ok(sec) = num.parse::<u64>() {
            return Duration::from_secs(sec.max(1));
        }
    } else if let Some(num) = s.strip_suffix('m') {
        if let Ok(min) = num.parse::<u64>() {
            return Duration::from_secs(min.max(1) * 60);
        }
    }
    Duration::from_secs(default_secs)
}

// ============================================================================
// TUIC v5 Client (QUIC + TLS Exporter Auth + Bi-Stream Connect + Datagram/Uni UDP)
// ============================================================================

const TUIC_VERSION: u8 = 0x05;
const TUIC_CMD_AUTHENTICATE: u8 = 0x00;
const TUIC_CMD_CONNECT: u8 = 0x01;
const TUIC_CMD_PACKET: u8 = 0x02;
const TUIC_CMD_DISSOCIATE: u8 = 0x03;
const TUIC_CMD_HEARTBEAT: u8 = 0x04;

pub struct TuicV5Client {
    ob: OutboundConfig,
    uuid_bytes: [u8; 16],
    bind_interface: Option<String>,
    inet4_bind_address: Option<String>,
    conn_slot: tokio::sync::Mutex<Option<Arc<TuicActiveConn>>>,
}

type TuicUdpSessions = SyncMutex<HashMap<u16, mpsc::UnboundedSender<(Vec<u8>, TargetAddr)>>>;

struct TuicActiveConn {
    _endpoint: Endpoint,
    quic_conn: QuinnConnection,
    udp_quic_stream_mode: bool,
    udp_sessions: TuicUdpSessions,
    active_streams: AtomicUsize,
    next_assoc_id: AtomicU16,
    next_pkt_id: AtomicU16,
}

impl TuicV5Client {
    pub fn new(
        ob: OutboundConfig,
        bind_interface: Option<String>,
        inet4_bind_address: Option<String>,
    ) -> Result<Self> {
        let user = Uuid::parse_str(ob.uuid.as_deref().unwrap_or("").trim())
            .context("parse TUIC v5 UUID")?;
        Ok(Self {
            ob,
            uuid_bytes: *user.as_bytes(),
            bind_interface,
            inet4_bind_address,
            conn_slot: tokio::sync::Mutex::new(None),
        })
    }

    async fn get_or_connect(&self) -> Result<Arc<TuicActiveConn>> {
        let mut guard = self.conn_slot.lock().await;
        if let Some(prev) = guard.take() {
            if prev.quic_conn.close_reason().is_none() {
                *guard = Some(Arc::clone(&prev));
                return Ok(prev);
            }
        }
        let fresh = self.dial_new_quic().await?;
        *guard = Some(Arc::clone(&fresh));
        Ok(fresh)
    }

    async fn dial_new_quic(&self) -> Result<Arc<TuicActiveConn>> {
        let server_host = self.ob.server.as_deref().unwrap_or("");
        let server_port = self.ob.server_port.unwrap_or(443);
        let addrs = resolve_target_addrs(&TargetAddr::new(server_host, server_port)).await?;
        let peer_addr = addrs[0];

        let mut tls_settings = if let Some(t) = &self.ob.tls {
            build_tls_settings(t, server_host, None)?
        } else {
            TlsClientSettings {
                server_name: server_host.to_string(),
                ..Default::default()
            }
        };
        if tls_settings.alpn.is_empty() {
            tls_settings.alpn = vec!["h3".to_string()];
        }
        let sni_host = if tls_settings.server_name.is_empty() {
            server_host.to_string()
        } else {
            tls_settings.server_name.clone()
        };

        let rustls_cfg = build_rustls_client_config(&tls_settings);
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| anyhow!("build TUIC QUIC TLS config: {e}"))?;
        let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));

        let mut transport = QuinnTransportConfig::default();
        transport.max_idle_timeout(Some(Duration::from_secs(35).try_into().unwrap()));
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.stream_receive_window(quinn::VarInt::from_u32(2 * 1024 * 1024));
        transport.receive_window(quinn::VarInt::from_u32(8 * 1024 * 1024));
        transport.send_window(8 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(512 * 1024));
        transport.datagram_send_buffer_size(512 * 1024);
        client_cfg.transport_config(Arc::new(transport));

        let eff_iface = if peer_addr.ip().is_loopback() {
            None
        } else {
            self.bind_interface.as_deref()
        };
        let eff_bind = if peer_addr.ip().is_loopback() {
            None
        } else {
            self.inet4_bind_address.as_deref()
        };
        let udp = bind_udp_socket(peer_addr.is_ipv4(), eff_iface, eff_bind)?;
        let custom_sock = Arc::new(HoppingSalamanderSocket::new(
            udp,
            None,
            peer_addr,
            Vec::new(),
            Duration::from_secs(30),
        ));

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            custom_sock,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);

        let connecting = endpoint.connect(peer_addr, &sni_host)?;
        let quic_conn = tokio::time::timeout(Duration::from_secs(10), connecting)
            .await
            .context("TUIC v5 QUIC handshake timeout")?
            .context("TUIC v5 QUIC handshake failed")?;

        // Export 32-byte TUIC v5 authentication token using TLS 1.3 Keying Material Exporter!
        // `label = uuid_16B`, `context = password.as_bytes()`
        let password_bytes = self.ob.password.as_deref().unwrap_or("").as_bytes();
        let mut auth_token = [0u8; 32];
        quic_conn
            .export_keying_material(&mut auth_token, &self.uuid_bytes, password_bytes)
            .map_err(|_| anyhow!("TUIC v5 export_keying_material failed"))?;

        let mut auth_uni = quic_conn
            .open_uni()
            .await
            .context("open TUIC v5 Authenticate uni-stream")?;
        let mut auth_msg = Vec::with_capacity(50);
        auth_msg.push(TUIC_VERSION);
        auth_msg.push(TUIC_CMD_AUTHENTICATE);
        auth_msg.extend_from_slice(&self.uuid_bytes);
        auth_msg.extend_from_slice(&auth_token);
        auth_uni.write_all(&auth_msg).await?;
        auth_uni.finish()?;

        let udp_quic_stream_mode = self
            .ob
            .udp_relay_mode
            .as_deref()
            .unwrap_or("native")
            .eq_ignore_ascii_case("quic");

        let active = Arc::new(TuicActiveConn {
            _endpoint: endpoint,
            quic_conn: quic_conn.clone(),
            udp_quic_stream_mode,
            udp_sessions: SyncMutex::new(HashMap::new()),
            active_streams: AtomicUsize::new(0),
            next_assoc_id: AtomicU16::new(1),
            next_pkt_id: AtomicU16::new(1),
        });

        // Active-stream-aware TUIC Heartbeat sender & idle reaper
        let weak_hb = Arc::downgrade(&active);
        let hb_conn = quic_conn.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.tick().await;
            let mut idle_ticks = 0u32;
            loop {
                interval.tick().await;
                if hb_conn.close_reason().is_some() {
                    break;
                }
                let Some(act) = weak_hb.upgrade() else {
                    hb_conn.close(0u32.into(), b"dropped");
                    break;
                };
                if act.active_streams.load(Ordering::Relaxed) > 0 {
                    idle_ticks = 0;
                    if hb_conn
                        .send_datagram(Bytes::from_static(&[TUIC_VERSION, TUIC_CMD_HEARTBEAT]))
                        .is_err()
                    {
                        break;
                    }
                } else {
                    idle_ticks += 1;
                    if idle_ticks >= 2 {
                        hb_conn.close(0u32.into(), b"idle");
                        break;
                    }
                }
            }
        });

        // Background QUIC Datagram UDP reader (Weak to prevent reference cycles)
        let weak_dgram = Arc::downgrade(&active);
        let dgram_conn = quic_conn.clone();
        tokio::spawn(async move {
            while let Ok(dgram) = dgram_conn.read_datagram().await {
                let Some(active_dgram) = weak_dgram.upgrade() else {
                    break;
                };
                dispatch_tuic_udp_packet(&active_dgram, &dgram);
            }
        });

        // Background QUIC Uni-Stream UDP reader (when server sends `quic` UDP mode)
        let weak_uni = Arc::downgrade(&active);
        let uni_conn = quic_conn;
        tokio::spawn(async move {
            while let Ok(mut uni) = uni_conn.accept_uni().await {
                let weak_inner = weak_uni.clone();
                tokio::spawn(async move {
                    if let Ok(buf) = uni.read_to_end(65536).await {
                        if let Some(act) = weak_inner.upgrade() {
                            dispatch_tuic_udp_packet(&act, &buf);
                        }
                    }
                });
            }
        });

        Ok(active)
    }

    pub async fn dial_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let active = self.get_or_connect().await?;
        let (send, recv) = active
            .quic_conn
            .open_bi()
            .await
            .context("open TUIC v5 Connect stream")?;

        let mut hdr = Vec::with_capacity(32);
        hdr.push(TUIC_VERSION);
        hdr.push(TUIC_CMD_CONNECT);
        target.encode_tuic(&mut hdr)?;

        active.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(TuicTcpStream {
            send,
            recv,
            _active: active,
            pending_hdr: Some(hdr),
            write_buf: BytesMut::new(),
        }))
    }

    pub async fn open_udp(&self) -> Result<BoxUdpSession> {
        let active = self.get_or_connect().await?;
        let assoc_id = active.next_assoc_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        active.udp_sessions.lock().insert(assoc_id, tx);
        active.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(TuicUdpSession {
            assoc_id,
            active,
            rx: tokio::sync::Mutex::new(rx),
        }))
    }
}

fn dispatch_tuic_udp_packet(active: &TuicActiveConn, buf: &[u8]) {
    if buf.len() < 11 || buf[0] != TUIC_VERSION || buf[1] != TUIC_CMD_PACKET {
        return;
    }
    let assoc_id = u16::from_be_bytes([buf[2], buf[3]]);
    let _pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
    let _frag_tot = buf[6];
    let _frag_id = buf[7];
    let size = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let Ok((Some(src), addr_len)) = TargetAddr::decode_tuic_from_slice(&buf[10..]) else {
        return;
    };
    if 10 + addr_len + size > buf.len() {
        return;
    }
    let payload = buf[10 + addr_len..10 + addr_len + size].to_vec();
    let tx_opt = active.udp_sessions.lock().get(&assoc_id).cloned();
    if let Some(tx) = tx_opt {
        let _ = tx.send((payload, src));
    }
}

struct TuicTcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _active: Arc<TuicActiveConn>,
    pending_hdr: Option<Vec<u8>>,
    write_buf: BytesMut,
}

impl Drop for TuicTcpStream {
    fn drop(&mut self) {
        self._active.active_streams.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AsyncRead for TuicTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.send)
                .poll_write(cx, &this.write_buf)
                .map_err(io::Error::from)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TUIC write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if let Some(hdr) = this.pending_hdr.take() {
            this.write_buf.extend_from_slice(&hdr);
            this.write_buf.extend_from_slice(buf);
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.send)
                    .poll_write(cx, &this.write_buf)
                    .map_err(io::Error::from)
                {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "TUIC write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                }
            }
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut this.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(hdr) = this.pending_hdr.take() {
            this.write_buf.extend_from_slice(&hdr);
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.send)
                .poll_write(cx, &this.write_buf)
                .map_err(io::Error::from)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TUIC flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Pin::new(&mut this.send).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut pinned = self;
        match pinned.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut pinned.get_mut().send).poll_shutdown(cx)
    }
}

struct TuicUdpSession {
    assoc_id: u16,
    active: Arc<TuicActiveConn>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Vec<u8>, TargetAddr)>>,
}

impl Drop for TuicUdpSession {
    fn drop(&mut self) {
        self.active.udp_sessions.lock().remove(&self.assoc_id);
        self.active.active_streams.fetch_sub(1, Ordering::Relaxed);
        let conn = self.active.quic_conn.clone();
        let aid = self.assoc_id;
        tokio::spawn(async move {
            if let Ok(mut uni) = conn.open_uni().await {
                let mut msg = [0u8; 4];
                msg[0] = TUIC_VERSION;
                msg[1] = TUIC_CMD_DISSOCIATE;
                msg[2..4].copy_from_slice(&aid.to_be_bytes());
                let _ = uni.write_all(&msg).await;
                let _ = uni.finish();
            }
        });
    }
}

#[async_trait]
impl UdpRelaySession for TuicUdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let pkt_id = self.active.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let mut pkt = Vec::with_capacity(24 + payload.len());
        pkt.push(TUIC_VERSION);
        pkt.push(TUIC_CMD_PACKET);
        pkt.extend_from_slice(&self.assoc_id.to_be_bytes());
        pkt.extend_from_slice(&pkt_id.to_be_bytes());
        pkt.push(1); // frag_total = 1
        pkt.push(0); // frag_id = 0
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        target.encode_tuic(&mut pkt)?;
        pkt.extend_from_slice(payload);

        if self.active.udp_quic_stream_mode {
            let mut uni = self.active.quic_conn.open_uni().await?;
            uni.write_all(&pkt).await?;
            uni.finish()?;
        } else {
            self.active
                .quic_conn
                .send_datagram(Bytes::from(pkt))
                .context("send TUIC v5 QUIC datagram")?;
        }
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("TUIC v5 UDP session closed"))
    }
}
