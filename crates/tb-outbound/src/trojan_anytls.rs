use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use md5::Md5;
use parking_lot::Mutex as SyncMutex;
use rand::Rng;
use sha2::{Digest, Sha224, Sha256};
use tb_config::OutboundConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::transport::{
    wrap_outbound_stream, BoxStream, BoxUdpSession, TargetAddr, UdpRelaySession,
};

// ============================================================================
// Trojan (TCP + UDP over TLS/uTLS + optional WS/gRPC)
// ============================================================================

fn trojan_password_hex(password: &str) -> String {
    let digest = Sha224::digest(password.as_bytes());
    hex::encode(digest)
}

pub async fn dial_trojan_tcp(
    mut stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    stream = wrap_outbound_stream(stream, ob, server_host).await?;

    let pw_hex = trojan_password_hex(ob.password.as_deref().unwrap_or(""));
    let mut header = Vec::with_capacity(96);
    header.extend_from_slice(pw_hex.as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(0x01); // CMD_CONNECT
    target.encode_socks5(&mut header)?;
    header.extend_from_slice(b"\r\n");

    Ok(Box::new(TrojanLazyStream {
        inner: stream,
        pending_header: Some(header),
        write_buf: BytesMut::new(),
    }))
}

struct TrojanLazyStream {
    inner: BoxStream,
    pending_header: Option<Vec<u8>>,
    write_buf: BytesMut,
}

impl AsyncRead for TrojanLazyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrojanLazyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "trojan write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if let Some(hdr) = this.pending_header.take() {
            this.write_buf.extend_from_slice(&hdr);
            this.write_buf.extend_from_slice(buf);
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "trojan write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_buf.advance(n),
                }
            }
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(hdr) = this.pending_header.take() {
            this.write_buf.extend_from_slice(&hdr);
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "trojan flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut pinned = self;
        match pinned.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut pinned.get_mut().inner).poll_shutdown(cx)
    }
}

pub struct TrojanUdpSession {
    reader: AsyncMutex<tokio::io::ReadHalf<BoxStream>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl TrojanUdpSession {
    pub async fn connect(mut stream: BoxStream, ob: &OutboundConfig) -> Result<BoxUdpSession> {
        let server_host = ob.server.as_deref().unwrap_or("");
        stream = wrap_outbound_stream(stream, ob, server_host).await?;

        let pw_hex = trojan_password_hex(ob.password.as_deref().unwrap_or(""));
        let mut header = Vec::with_capacity(96);
        header.extend_from_slice(pw_hex.as_bytes());
        header.extend_from_slice(b"\r\n");
        header.push(0x03); // CMD_UDP_ASSOCIATE
        TargetAddr::new("0.0.0.0", 0).encode_socks5(&mut header)?;
        header.extend_from_slice(b"\r\n");

        stream.write_all(&header).await?;
        stream.flush().await?;

        let (r, w) = tokio::io::split(stream);
        Ok(Box::new(Self {
            reader: AsyncMutex::new(r),
            writer: AsyncMutex::new(w),
        }))
    }
}

#[async_trait]
impl UdpRelaySession for TrojanUdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let mut pkt = Vec::with_capacity(24 + payload.len());
        target.encode_socks5(&mut pkt)?;
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.extend_from_slice(b"\r\n");
        pkt.extend_from_slice(payload);

        let mut w = self.writer.lock().await;
        w.write_all(&pkt).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut r = self.reader.lock().await;
        let mut atyp = [0u8; 1];
        r.read_exact(&mut atyp).await?;
        let mut addr_buf = vec![atyp[0]];
        match atyp[0] {
            0x01 => {
                let mut rest = [0u8; 6];
                r.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            0x03 => {
                let mut l = [0u8; 1];
                r.read_exact(&mut l).await?;
                addr_buf.push(l[0]);
                let mut rest = vec![0u8; l[0] as usize + 2];
                r.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            0x04 => {
                let mut rest = [0u8; 18];
                r.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            other => bail!("invalid Trojan UDP ATYP 0x{other:02x}"),
        }
        let (src, _) = TargetAddr::decode_socks5_from_slice(&addr_buf)?;
        let mut len_crlf = [0u8; 4];
        r.read_exact(&mut len_crlf).await?;
        let plen = u16::from_be_bytes([len_crlf[0], len_crlf[1]]) as usize;
        let mut payload = vec![0u8; plen];
        r.read_exact(&mut payload).await?;
        Ok((payload, src))
    }
}

// ============================================================================
// AnyTLS (Multiplexed Framed Session + Configurable Anti-Fingerprint Padding)
// ============================================================================

const ANYTLS_CMD_WASTE: u8 = 0;
const ANYTLS_CMD_SYN: u8 = 1;
const ANYTLS_CMD_PSH: u8 = 2;
const ANYTLS_CMD_FIN: u8 = 3;
const ANYTLS_CMD_SETTINGS: u8 = 4;
const ANYTLS_CMD_ALERT: u8 = 5;
const ANYTLS_CMD_UPDATE_PADDING: u8 = 6;
const ANYTLS_CMD_SYNACK: u8 = 7;
const ANYTLS_CMD_HEART_REQ: u8 = 8;
const ANYTLS_CMD_HEART_RESP: u8 = 9;
const ANYTLS_CMD_SERVER_SETTINGS: u8 = 10;
const ANYTLS_HDR_SIZE: usize = 7;

const DEFAULT_ANYTLS_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

#[derive(Clone)]
struct AnyTlsPaddingScheme {
    stop: u32,
    md5_hex: String,
    rules: HashMap<u32, Vec<PaddingRuleItem>>,
}

#[derive(Clone, Copy)]
enum PaddingRuleItem {
    CheckMark,
    Range(usize, usize),
}

impl AnyTlsPaddingScheme {
    fn parse(raw: &str) -> Option<Self> {
        let md5_hex = hex::encode(Md5::digest(raw.as_bytes()));
        let mut stop = 8u32;
        let mut rules = HashMap::new();
        for line in raw.lines() {
            let Some((k, v)) = line.trim().split_once('=') else {
                continue;
            };
            if k == "stop" {
                stop = v.parse().ok()?;
            } else if let Ok(pkt_idx) = k.parse::<u32>() {
                let mut items = Vec::new();
                for tok in v.split(',') {
                    if tok == "c" {
                        items.push(PaddingRuleItem::CheckMark);
                    } else if let Some((a, b)) = tok.split_once('-') {
                        if let (Ok(min_v), Ok(max_v)) = (a.parse::<usize>(), b.parse::<usize>()) {
                            if min_v > 0 && max_v > 0 {
                                items.push(PaddingRuleItem::Range(
                                    min_v.min(max_v),
                                    min_v.max(max_v),
                                ));
                            }
                        }
                    }
                }
                rules.insert(pkt_idx, items);
            }
        }
        Some(Self {
            stop,
            md5_hex,
            rules,
        })
    }

    fn handshake_padding_len(&self) -> usize {
        self.generate_sizes(0)
            .into_iter()
            .find(|&x| x > 0)
            .unwrap_or(30) as usize
    }

    fn generate_sizes(&self, pkt: u32) -> Vec<isize> {
        let Some(items) = self.rules.get(&pkt) else {
            return Vec::new();
        };
        let mut rng = rand::thread_rng();
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match *item {
                PaddingRuleItem::CheckMark => out.push(-1),
                PaddingRuleItem::Range(lo, hi) => {
                    if lo == hi {
                        out.push(lo as isize);
                    } else {
                        out.push(rng.gen_range(lo..hi) as isize);
                    }
                }
            }
        }
        out
    }
}

enum StreamInboundEvent {
    Data(Vec<u8>),
    Fin,
    Error(String),
}

pub struct AnyTlsSession {
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
    streams: SyncMutex<HashMap<u32, mpsc::UnboundedSender<StreamInboundEvent>>>,
    next_sid: AtomicU32,
    pkt_counter: AtomicU32,
    padding: SyncMutex<AnyTlsPaddingScheme>,
    closed: AtomicBool,
    initial_settings_buf: SyncMutex<Option<Vec<u8>>>,
}

impl AnyTlsSession {
    pub async fn connect(mut stream: BoxStream, ob: &OutboundConfig) -> Result<Arc<Self>> {
        let server_host = ob.server.as_deref().unwrap_or("");
        // AnyTLS always runs over TLS unless already wrapped; default TLS enabled if ob.tls is None
        if ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false) {
            stream = wrap_outbound_stream(stream, ob, server_host).await?;
        } else {
            let mut ob_tls = ob.clone();
            ob_tls.tls = Some(tb_config::TlsConfig {
                enabled: true,
                server_name: Some(server_host.to_string()),
                ..Default::default()
            });
            stream = wrap_outbound_stream(stream, &ob_tls, server_host).await?;
        }

        let scheme = AnyTlsPaddingScheme::parse(DEFAULT_ANYTLS_PADDING_SCHEME).unwrap();
        let pad0 = scheme.handshake_padding_len();
        let pw_hash = Sha256::digest(ob.password.as_deref().unwrap_or("").as_bytes());

        let mut preamble = Vec::with_capacity(32 + 2 + pad0);
        preamble.extend_from_slice(&pw_hash);
        preamble.extend_from_slice(&(pad0 as u16).to_be_bytes());
        preamble.resize(34 + pad0, 0);
        stream
            .write_all(&preamble)
            .await
            .context("write AnyTLS auth preamble")?;
        stream.flush().await?;

        let settings_str = format!(
            "v=2\nclient=traffic-box/0.1.0\npadding-md5={}",
            scheme.md5_hex
        );
        let settings_frame = encode_anytls_frame(ANYTLS_CMD_SETTINGS, 0, settings_str.as_bytes());

        let (reader, writer) = tokio::io::split(stream);
        let sess = Arc::new(Self {
            writer: AsyncMutex::new(writer),
            streams: SyncMutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            pkt_counter: AtomicU32::new(0),
            padding: SyncMutex::new(scheme),
            closed: AtomicBool::new(false),
            initial_settings_buf: SyncMutex::new(Some(settings_frame)),
        });

        let sess_reader = Arc::clone(&sess);
        tokio::spawn(async move {
            let _ = sess_reader.read_loop(reader).await;
            sess_reader.closed.store(true, Ordering::Release);
            let mut map = sess_reader.streams.lock();
            for (_, tx) in map.drain() {
                let _ = tx.send(StreamInboundEvent::Fin);
            }
        });

        Ok(sess)
    }

    pub fn is_active(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
    }

    async fn read_loop(&self, mut reader: tokio::io::ReadHalf<BoxStream>) -> Result<()> {
        let mut hdr = [0u8; ANYTLS_HDR_SIZE];
        loop {
            reader.read_exact(&mut hdr).await?;
            let cmd = hdr[0];
            let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
            let dlen = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
            let mut body = vec![0u8; dlen];
            if dlen > 0 {
                reader.read_exact(&mut body).await?;
            }

            match cmd {
                ANYTLS_CMD_PSH => {
                    if !body.is_empty() {
                        let tx_opt = self.streams.lock().get(&sid).cloned();
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(StreamInboundEvent::Data(body));
                        }
                    }
                }
                ANYTLS_CMD_FIN => {
                    let tx_opt = self.streams.lock().remove(&sid);
                    if let Some(tx) = tx_opt {
                        let _ = tx.send(StreamInboundEvent::Fin);
                    }
                }
                ANYTLS_CMD_SYNACK => {
                    if !body.is_empty() {
                        let msg = String::from_utf8_lossy(&body).to_string();
                        let tx_opt = self.streams.lock().remove(&sid);
                        if let Some(tx) = tx_opt {
                            let _ = tx.send(StreamInboundEvent::Error(msg));
                        }
                    }
                }
                ANYTLS_CMD_WASTE | ANYTLS_CMD_SERVER_SETTINGS | ANYTLS_CMD_HEART_RESP => {}
                ANYTLS_CMD_HEART_REQ => {
                    let frame = encode_anytls_frame(ANYTLS_CMD_HEART_RESP, sid, &[]);
                    let _ = self.write_padded_frames(&frame).await;
                }
                ANYTLS_CMD_UPDATE_PADDING => {
                    if let Ok(s) = std::str::from_utf8(&body) {
                        if let Some(new_scheme) = AnyTlsPaddingScheme::parse(s) {
                            *self.padding.lock() = new_scheme;
                        }
                    }
                }
                ANYTLS_CMD_ALERT => {
                    let msg = String::from_utf8_lossy(&body).to_string();
                    bail!("AnyTLS server alert: {msg}");
                }
                _ => {}
            }
        }
    }

    async fn write_padded_frames(&self, raw_frames: &[u8]) -> io::Result<()> {
        let mut combined = Vec::new();
        if let Some(init) = self.initial_settings_buf.lock().take() {
            combined.extend_from_slice(&init);
        }
        combined.extend_from_slice(raw_frames);

        let mut writer = self.writer.lock().await;
        let pkt = self.pkt_counter.fetch_add(1, Ordering::Relaxed) + 1;
        let (stop, sizes) = {
            let p = self.padding.lock();
            (p.stop, p.generate_sizes(pkt))
        };

        if pkt < stop && !sizes.is_empty() {
            let mut rem: &[u8] = &combined;
            for l in sizes {
                if l == -1 {
                    if rem.is_empty() {
                        break;
                    }
                    continue;
                }
                let target_size = l as usize;
                if rem.len() > target_size {
                    writer.write_all(&rem[..target_size]).await?;
                    rem = &rem[target_size..];
                } else if !rem.is_empty() {
                    let mut chunk = rem.to_vec();
                    rem = &[];
                    if target_size > chunk.len() + ANYTLS_HDR_SIZE {
                        let pad_len = target_size - chunk.len() - ANYTLS_HDR_SIZE;
                        chunk.push(ANYTLS_CMD_WASTE);
                        chunk.extend_from_slice(&0u32.to_be_bytes());
                        chunk.extend_from_slice(&(pad_len as u16).to_be_bytes());
                        chunk.resize(chunk.len() + pad_len, 0);
                    }
                    writer.write_all(&chunk).await?;
                } else {
                    let mut waste = Vec::with_capacity(ANYTLS_HDR_SIZE + target_size);
                    waste.push(ANYTLS_CMD_WASTE);
                    waste.extend_from_slice(&0u32.to_be_bytes());
                    waste.extend_from_slice(&(target_size as u16).to_be_bytes());
                    waste.resize(ANYTLS_HDR_SIZE + target_size, 0);
                    writer.write_all(&waste).await?;
                }
            }
            if !rem.is_empty() {
                writer.write_all(rem).await?;
            }
        } else {
            writer.write_all(&combined).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    pub async fn open_tcp_stream(self: &Arc<Self>, target: &TargetAddr) -> Result<BoxStream> {
        if !self.is_active() {
            bail!("AnyTLS session already closed");
        }
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();
        self.streams.lock().insert(sid, tx);

        let mut addr_bytes = Vec::with_capacity(32);
        target.encode_socks5(&mut addr_bytes)?;

        // Buffer cmdSYN + initial cmdPSH(socks_addr) into a single write just like sing-anytls!
        let mut open_frames = encode_anytls_frame(ANYTLS_CMD_SYN, sid, &[]);
        open_frames.extend_from_slice(&encode_anytls_frame(ANYTLS_CMD_PSH, sid, &addr_bytes));
        if let Err(e) = self.write_padded_frames(&open_frames).await {
            self.streams.lock().remove(&sid);
            return Err(anyhow!("AnyTLS openStream write failed: {e}"));
        }

        let (write_tx, mut write_rx) = mpsc::channel::<Option<Vec<u8>>>(64);
        let sess_writer = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(item) = write_rx.recv().await {
                match item {
                    Some(data) => {
                        let frame = encode_anytls_frame(ANYTLS_CMD_PSH, sid, &data);
                        if sess_writer.write_padded_frames(&frame).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        sess_writer.streams.lock().remove(&sid);
                        let fin = encode_anytls_frame(ANYTLS_CMD_FIN, sid, &[]);
                        let _ = sess_writer.write_padded_frames(&fin).await;
                        break;
                    }
                }
            }
        });

        Ok(Box::new(AnyTlsStreamHandle {
            sid,
            sess: Arc::clone(self),
            rx,
            write_tx,
            read_buf: BytesMut::new(),
            eof: false,
            fin_sent: false,
        }))
    }
}

fn encode_anytls_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ANYTLS_HDR_SIZE + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

struct AnyTlsStreamHandle {
    sid: u32,
    sess: Arc<AnyTlsSession>,
    rx: mpsc::UnboundedReceiver<StreamInboundEvent>,
    write_tx: mpsc::Sender<Option<Vec<u8>>>,
    read_buf: BytesMut,
    eof: bool,
    fin_sent: bool,
}

impl Drop for AnyTlsStreamHandle {
    fn drop(&mut self) {
        self.sess.streams.lock().remove(&self.sid);
        if !self.fin_sent {
            let _ = self.write_tx.try_send(None);
        }
    }
}

impl AsyncRead for AnyTlsStreamHandle {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.read_buf.is_empty() {
                let n = buf.remaining().min(this.read_buf.len());
                buf.put_slice(&this.read_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match this.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamInboundEvent::Fin)) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(StreamInboundEvent::Error(msg))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        format!("AnyTLS remote error: {msg}"),
                    )));
                }
                Poll::Ready(Some(StreamInboundEvent::Data(d))) => {
                    this.read_buf.extend_from_slice(&d);
                }
            }
        }
    }
}

impl AsyncWrite for AnyTlsStreamHandle {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        let chunk_len = buf.len().min(32768);
        match this.write_tx.try_send(Some(buf[..chunk_len].to_vec())) {
            Ok(()) => Poll::Ready(Ok(chunk_len)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "AnyTLS session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.fin_sent {
            this.fin_sent = true;
            let _ = this.write_tx.try_send(None);
        }
        Poll::Ready(Ok(()))
    }
}
