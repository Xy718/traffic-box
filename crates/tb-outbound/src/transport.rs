use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{Sink, Stream};
use http::{HeaderName, HeaderValue, Request};
use tb_config::{OutboundConfig, TlsConfig, TransportConfig};
use tb_utls::{connect_tls, BrowserFingerprint, RealityOpts, TlsClientSettings, TlsConn};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_tungstenite::WebSocketStream;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub type BoxStream = Box<dyn AsyncStream>;

#[async_trait]
pub trait UdpRelaySession: Send + Sync {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()>;
    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)>;
}

pub type BoxUdpSession = Box<dyn UdpRelaySession>;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TargetAddr {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl TargetAddr {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let mut h = host.into();
        if h.starts_with('[') && h.ends_with(']') {
            h = h[1..h.len() - 1].to_string();
        }
        Self { host: h, port }
    }

    pub fn from_socket_addr(sa: SocketAddr) -> Self {
        Self {
            host: sa.ip().to_string(),
            port: sa.port(),
        }
    }

    pub fn parse_host_port(s: &str) -> Result<Self> {
        if let Ok(sa) = s.parse::<SocketAddr>() {
            return Ok(Self::from_socket_addr(sa));
        }
        let (h, p_str) = s
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("invalid host:port '{s}'"))?;
        let port: u16 = p_str.parse().context("parse target port")?;
        Ok(Self::new(h, port))
    }

    /// Standard SOCKS5 address encoding: `[ATYP (0x01/0x03/0x04), ADDR, PORT_BE_U16]`.
    pub fn encode_socks5(&self, dst: &mut Vec<u8>) -> Result<()> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    dst.push(0x01);
                    dst.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    dst.push(0x04);
                    dst.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let b = self.host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("domain length invalid for SOCKS5: {}", b.len());
            }
            dst.push(0x03);
            dst.push(b.len() as u8);
            dst.extend_from_slice(b);
        }
        dst.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }

    pub fn decode_socks5_from_slice(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            bail!("empty SOCKS5 address");
        }
        match buf[0] {
            0x01 => {
                if buf.len() < 7 {
                    bail!("truncated SOCKS5 IPv4 address");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::new(ip.to_string(), port), 7))
            }
            0x03 => {
                if buf.len() < 2 {
                    bail!("truncated SOCKS5 domain length");
                }
                let dlen = buf[1] as usize;
                if buf.len() < 2 + dlen + 2 {
                    bail!("truncated SOCKS5 domain address");
                }
                let host = String::from_utf8_lossy(&buf[2..2 + dlen]).to_string();
                let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
                Ok((Self::new(host, port), 4 + dlen))
            }
            0x04 => {
                if buf.len() < 19 {
                    bail!("truncated SOCKS5 IPv6 address");
                }
                let arr: [u8; 16] = buf[1..17].try_into().unwrap();
                let ip = Ipv6Addr::from(arr);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::new(ip.to_string(), port), 19))
            }
            other => bail!("invalid SOCKS5 ATYP 0x{other:02x}"),
        }
    }

    /// VMess / VLESS address encoding: `[PORT_BE_U16, ATYP (0x01=v4, 0x02=fqdn, 0x03=v6), ADDR]`.
    pub fn encode_vmess_vless(&self, dst: &mut Vec<u8>) -> Result<()> {
        dst.extend_from_slice(&self.port.to_be_bytes());
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    dst.push(0x01);
                    dst.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    dst.push(0x03);
                    dst.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let b = self.host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("domain length invalid for VMess/VLESS: {}", b.len());
            }
            dst.push(0x02);
            dst.push(b.len() as u8);
            dst.extend_from_slice(b);
        }
        Ok(())
    }

    /// TUIC v5 address encoding: `[ATYP (0x00=fqdn, 0x01=v4, 0x02=v6), ADDR, PORT_BE_U16]`.
    pub fn encode_tuic(&self, dst: &mut Vec<u8>) -> Result<()> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    dst.push(0x01);
                    dst.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    dst.push(0x02);
                    dst.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let b = self.host.as_bytes();
            if b.is_empty() || b.len() > 255 {
                bail!("domain length invalid for TUIC: {}", b.len());
            }
            dst.push(0x00);
            dst.push(b.len() as u8);
            dst.extend_from_slice(b);
        }
        dst.extend_from_slice(&self.port.to_be_bytes());
        Ok(())
    }

    pub fn decode_tuic_from_slice(buf: &[u8]) -> Result<(Option<Self>, usize)> {
        if buf.is_empty() {
            bail!("empty TUIC address");
        }
        match buf[0] {
            0xff => Ok((None, 1)),
            0x00 => {
                if buf.len() < 2 {
                    bail!("truncated TUIC domain");
                }
                let len = buf[1] as usize;
                if buf.len() < 4 + len {
                    bail!("truncated TUIC domain body");
                }
                let host = String::from_utf8_lossy(&buf[2..2 + len]).to_string();
                let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
                Ok((Some(Self::new(host, port)), 4 + len))
            }
            0x01 => {
                if buf.len() < 7 {
                    bail!("truncated TUIC IPv4");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Some(Self::new(ip.to_string(), port)), 7))
            }
            0x02 => {
                if buf.len() < 19 {
                    bail!("truncated TUIC IPv6");
                }
                let arr: [u8; 16] = buf[1..17].try_into().unwrap();
                let ip = Ipv6Addr::from(arr);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Some(Self::new(ip.to_string(), port)), 19))
            }
            other => bail!("invalid TUIC ATYP 0x{other:02x}"),
        }
    }
}

/// Prepends unread buffered bytes ahead of an `AsyncStream`.
pub struct PrefixedStream<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: BytesMut::from(&prefix[..]),
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let n = buf.remaining().min(this.prefix.len());
            buf.put_slice(&this.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Wraps a stream with atomic upload/download byte counters for live Clash API `/connections`.
pub struct MeteredStream<S> {
    inner: S,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    global_up: Arc<AtomicU64>,
    global_down: Arc<AtomicU64>,
}

impl<S> MeteredStream<S> {
    pub fn new(
        inner: S,
        upload: Arc<AtomicU64>,
        download: Arc<AtomicU64>,
        global_up: Arc<AtomicU64>,
        global_down: Arc<AtomicU64>,
    ) -> Self {
        Self {
            inner,
            upload,
            download,
            global_up,
            global_down,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MeteredStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = (buf.filled().len() - before) as u64;
            if delta > 0 {
                this.download.fetch_add(delta, Ordering::Relaxed);
                this.global_down.fetch_add(delta, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                this.upload.fetch_add(*n as u64, Ordering::Relaxed);
                this.global_up.fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub fn build_tls_settings(
    tls_cfg: &TlsConfig,
    default_sni: &str,
    transport: Option<&TransportConfig>,
) -> Result<TlsClientSettings> {
    let server_name = tls_cfg
        .server_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default_sni)
        .to_string();

    let mut alpn = tls_cfg.alpn.0.clone();
    if alpn.is_empty() {
        if let Some(tr) = transport {
            if tr.r#type == "ws" {
                alpn.push("http/1.1".to_string());
            } else if tr.r#type == "grpc" || tr.r#type == "http" {
                alpn.push("h2".to_string());
            }
        }
    }

    let utls_fingerprint = tls_cfg
        .utls
        .as_ref()
        .filter(|u| u.enabled)
        .map(|u| BrowserFingerprint::parse(u.fingerprint.as_deref()));

    let reality = if let Some(r) = &tls_cfg.reality {
        if r.enabled {
            Some(RealityOpts::parse(&r.public_key, r.short_id.as_deref())?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(TlsClientSettings {
        server_name,
        disable_sni: tls_cfg.disable_sni,
        insecure: tls_cfg.insecure,
        alpn,
        utls_fingerprint,
        reality,
    })
}

/// Applies TLS/uTLS/Reality and optional WebSocket or gRPC transport layers over `base`.
pub async fn wrap_outbound_stream(
    base: BoxStream,
    ob: &OutboundConfig,
    default_sni: &str,
) -> Result<BoxStream> {
    let tls_enabled = ob.tls.as_ref().map(|t| t.enabled).unwrap_or(false);
    let stream: BoxStream = if tls_enabled {
        let settings = build_tls_settings(
            ob.tls.as_ref().unwrap(),
            default_sni,
            ob.transport.as_ref(),
        )?;
        let tls_conn = connect_tls(base, &settings, false).await?;
        Box::new(tls_conn)
    } else {
        base
    };

    if let Some(tr) = &ob.transport {
        match tr.r#type.as_str() {
            "ws" => wrap_websocket(stream, tr, default_sni, tls_enabled).await,
            "grpc" => wrap_grpc_h2(stream, tr, default_sni).await,
            "" => Ok(stream),
            other => bail!("unsupported transport type '{other}'"),
        }
    } else {
        Ok(stream)
    }
}

/// Connects a `TlsConn<BoxStream>` specifically for `VLESS + xtls-rprx-vision` (preserving direct splice).
pub async fn connect_vision_tls(
    base: BoxStream,
    ob: &OutboundConfig,
    default_sni: &str,
) -> Result<TlsConn<BoxStream>> {
    let tls_cfg = ob
        .tls
        .as_ref()
        .filter(|t| t.enabled)
        .ok_or_else(|| anyhow!("xtls-rprx-vision requires TLS or Reality enabled"))?;
    let settings = build_tls_settings(tls_cfg, default_sni, None)?;
    connect_tls(base, &settings, true).await
}

async fn wrap_websocket(
    stream: BoxStream,
    tr: &TransportConfig,
    default_host: &str,
    is_tls: bool,
) -> Result<BoxStream> {
    let mut raw_path = tr.path.clone().unwrap_or_else(|| "/".to_string());
    if let Some(idx) = raw_path.find("?ed=") {
        raw_path.truncate(idx);
    }
    if !raw_path.starts_with('/') {
        raw_path.insert(0, '/');
    }

    let mut host_hdr = tr
        .host
        .as_slice()
        .first()
        .cloned()
        .unwrap_or_else(|| default_host.to_string());
    for (k, v) in &tr.headers {
        if k.eq_ignore_ascii_case("host") {
            if let Some(first) = v.as_slice().first() {
                host_hdr = first.clone();
            }
        }
    }

    let scheme = if is_tls { "wss" } else { "ws" };
    let uri = format!("{scheme}://{host_hdr}{raw_path}");
    let mut req = uri.into_client_request().context("build WS client request")?;
    for (k, vals) in &tr.headers {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        if let Ok(hname) = HeaderName::from_bytes(k.as_bytes()) {
            for val in vals.as_slice() {
                if let Ok(hval) = HeaderValue::from_str(val) {
                    req.headers_mut().append(hname.clone(), hval);
                }
            }
        }
    }

    let (ws, _) = tokio_tungstenite::client_async(req, stream)
        .await
        .context("WebSocket handshake failed")?;
    Ok(Box::new(WsByteStream::new(ws)))
}

struct WsByteStream<S> {
    ws: WebSocketStream<S>,
    read_buf: BytesMut,
    pending_msg: Option<WsMessage>,
    eof: bool,
}

impl<S> WsByteStream<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: BytesMut::new(),
            pending_msg: None,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsByteStream<S> {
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
            match Pin::new(&mut this.ws).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    WsMessage::Binary(b) => {
                        this.read_buf.extend_from_slice(&b);
                    }
                    WsMessage::Text(t) => {
                        this.read_buf.extend_from_slice(t.as_bytes());
                    }
                    WsMessage::Close(_) => {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    _ => {}
                },
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsByteStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending_msg.is_some() {
            match Pin::new(&mut this.ws).poll_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Ok(())) => {
                    let msg = this.pending_msg.take().unwrap();
                    Pin::new(&mut this.ws)
                        .start_send(msg)
                        .map_err(|e| io::Error::other(e.to_string()))?;
                }
            }
        }
        match Pin::new(&mut this.ws).poll_ready(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                Poll::Ready(Err(io::Error::other(e.to_string())))
            }
            Poll::Ready(Ok(())) => {
                Pin::new(&mut this.ws)
                    .start_send(WsMessage::Binary(buf.to_vec()))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                let _ = Pin::new(&mut this.ws).poll_flush(cx);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().ws)
            .poll_close(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }
}

async fn wrap_grpc_h2(
    stream: BoxStream,
    tr: &TransportConfig,
    default_host: &str,
) -> Result<BoxStream> {
    let (mut client, conn) = h2::client::handshake(stream)
        .await
        .context("HTTP/2 gRPC handshake failed")?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let svc = tr
        .service_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("GunService");
    let path = if svc.starts_with('/') {
        format!("{svc}/Tun")
    } else {
        format!("/{svc}/Tun")
    };

    let host = tr
        .host
        .as_slice()
        .first()
        .map(|s| s.as_str())
        .unwrap_or(default_host);
    let uri = format!("https://{host}{path}");

    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .context("build gRPC Tun request")?;

    let (response_fut, send_stream) = client
        .send_request(req, false)
        .context("send gRPC Tun request")?;

    Ok(Box::new(GrpcGunStream::new(send_stream, response_fut)))
}

struct GrpcGunStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    raw_in: BytesMut,
    app_in: BytesMut,
}

impl GrpcGunStream {
    fn new(send: h2::SendStream<Bytes>, resp_fut: h2::client::ResponseFuture) -> Self {
        Self {
            send,
            resp_fut: Some(resp_fut),
            recv: None,
            raw_in: BytesMut::new(),
            app_in: BytesMut::new(),
        }
    }

    fn decode_grpc_frames(&mut self) -> io::Result<()> {
        while self.raw_in.len() >= 5 {
            let msg_len = u32::from_be_bytes([
                self.raw_in[1],
                self.raw_in[2],
                self.raw_in[3],
                self.raw_in[4],
            ]) as usize;
            if self.raw_in.len() < 5 + msg_len {
                break;
            }
            let frame = self.raw_in.split_to(5 + msg_len);
            let mut body = &frame[5..];
            // Protobuf field 1 (wire type 2 = bytes => tag 0x0a) + uvarint length
            if !body.is_empty() && body[0] == 0x0a {
                body = &body[1..];
                let mut len = 0usize;
                let mut shift = 0u32;
                let mut i = 0usize;
                while i < body.len() {
                    let b = body[i];
                    i += 1;
                    len |= ((b & 0x7f) as usize) << shift;
                    if b < 0x80 {
                        break;
                    }
                    shift += 7;
                }
                if i + len <= body.len() {
                    self.app_in.extend_from_slice(&body[i..i + len]);
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for GrpcGunStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.decode_grpc_frames()?;
            if !this.app_in.is_empty() {
                let n = buf.remaining().min(this.app_in.len());
                buf.put_slice(&this.app_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if let Some(mut fut) = this.resp_fut.take() {
                match std::future::Future::poll(Pin::new(&mut fut), cx) {
                    Poll::Pending => {
                        this.resp_fut = Some(fut);
                        return Poll::Pending;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(io::Error::other(
                            e.to_string(),
                        )));
                    }
                    Poll::Ready(Ok(resp)) => {
                        this.recv = Some(resp.into_body());
                    }
                }
            }
            let Some(recv) = this.recv.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                    this.raw_in.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for GrpcGunStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut pb = Vec::with_capacity(10 + buf.len());
        pb.push(0x0a);
        let mut l = buf.len();
        while l >= 0x80 {
            pb.push(((l as u8) & 0x7f) | 0x80);
            l >>= 7;
        }
        pb.push(l as u8);
        pb.extend_from_slice(buf);

        let mut frame = BytesMut::with_capacity(5 + pb.len());
        frame.put_u8(0x00);
        frame.put_u32(pb.len() as u32);
        frame.extend_from_slice(&pb);

        this.send
            .send_data(frame.freeze(), false)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

pub fn parse_headers_map(
    headers: &HashMap<String, tb_config::OneOrMany<String>>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in headers {
        if let Some(first) = v.as_slice().first() {
            out.push((k.clone(), first.clone()));
        }
    }
    out
}
