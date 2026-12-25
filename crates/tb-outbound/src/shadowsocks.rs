use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes::Aes256;
use aes_gcm::aead::Aead;
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest as Md5Digest, Md5};
use rand::{Rng, RngCore};
use sha1::Sha1;
use tb_config::OutboundConfig;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use crate::direct_proxy::{bind_udp_socket, resolve_target_addrs};
use crate::transport::{
    wrap_outbound_stream, BoxStream, BoxUdpSession, TargetAddr, UdpRelaySession,
};

const MAX_SS_PAYLOAD: usize = 0x3FFF;
const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Ss2022Blake3Aes128Gcm,
    Ss2022Blake3Aes256Gcm,
    Ss2022Blake3ChaCha20Poly1305,
}

impl SsCipherKind {
    fn parse(method: &str) -> Result<Self> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022Blake3ChaCha20Poly1305),
            other => bail!("unsupported Shadowsocks cipher method '{other}'"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Blake3Aes128Gcm => 16,
            _ => 32,
        }
    }

    fn salt_len(self) -> usize {
        self.key_len()
    }

    fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Ss2022Blake3Aes128Gcm
                | Self::Ss2022Blake3Aes256Gcm
                | Self::Ss2022Blake3ChaCha20Poly1305
        )
    }

    fn derive_master_key(self, password: &str) -> Result<Vec<u8>> {
        let klen = self.key_len();
        if self.is_2022() {
            let last_key = password.rsplit(':').next().unwrap_or(password).trim();
            let decoded = STANDARD
                .decode(last_key)
                .context("decode Shadowsocks 2022 base64 key")?;
            if decoded.len() != klen {
                bail!(
                    "Shadowsocks 2022 key length mismatch: expected {klen}, got {}",
                    decoded.len()
                );
            }
            Ok(decoded)
        } else {
            Ok(evp_bytes_to_key(password.as_bytes(), klen))
        }
    }

    fn derive_session_key(self, master_key: &[u8], salt: &[u8]) -> Vec<u8> {
        let klen = self.key_len();
        if self.is_2022() {
            let mut material = Vec::with_capacity(master_key.len() + salt.len());
            material.extend_from_slice(master_key);
            material.extend_from_slice(salt);
            let derived = blake3::derive_key("shadowsocks 2022 session subkey", &material);
            derived[..klen].to_vec()
        } else {
            let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
            let mut subkey = vec![0u8; klen];
            hk.expand(b"ss-subkey", &mut subkey).unwrap();
            subkey
        }
    }
}

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut md5 = Md5::new();
        if !prev.is_empty() {
            md5.update(&prev);
        }
        md5.update(password);
        prev = md5.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

struct SsAead(ring::aead::LessSafeKey);

impl SsAead {
    fn new(kind: SsCipherKind, subkey: &[u8]) -> Self {
        let alg = match kind {
            SsCipherKind::Aes128Gcm | SsCipherKind::Ss2022Blake3Aes128Gcm => {
                &ring::aead::AES_128_GCM
            }
            SsCipherKind::Aes256Gcm | SsCipherKind::Ss2022Blake3Aes256Gcm => {
                &ring::aead::AES_256_GCM
            }
            SsCipherKind::ChaCha20Poly1305 | SsCipherKind::Ss2022Blake3ChaCha20Poly1305 => {
                &ring::aead::CHACHA20_POLY1305
            }
        };
        let unbound = ring::aead::UnboundKey::new(alg, subkey).expect("valid SS AEAD subkey");
        Self(ring::aead::LessSafeKey::new(unbound))
    }

    #[inline]
    fn seal_into(&self, nonce: &mut [u8; 12], plaintext: &[u8], dst: &mut BytesMut) -> Result<()> {
        let start = dst.len();
        dst.reserve(plaintext.len() + TAG_LEN);
        dst.extend_from_slice(plaintext);
        let tag = self
            .0
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::empty(),
                &mut dst[start..],
            )
            .map_err(|_| anyhow!("SS AEAD encrypt error"))?;
        dst.extend_from_slice(tag.as_ref());
        increment_le_nonce(nonce);
        Ok(())
    }

    #[inline]
    fn open_in_place_buf(&self, nonce: &mut [u8; 12], buf: &mut [u8]) -> Result<usize> {
        let pt_len = self
            .0
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::empty(),
                buf,
            )
            .map_err(|_| anyhow!("SS AEAD decrypt failed"))?
            .len();
        increment_le_nonce(nonce);
        Ok(pt_len)
    }

    fn seal(&self, nonce: &mut [u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::empty(),
                &mut out,
            )
            .map_err(|_| anyhow!("SS AEAD encrypt error"))?;
        increment_le_nonce(nonce);
        Ok(out)
    }

    fn open(&self, nonce: &mut [u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let pt_len = self.open_in_place_buf(nonce, &mut buf)?;
        buf.truncate(pt_len);
        Ok(buf)
    }
}

fn increment_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

pub async fn dial_shadowsocks_tcp(
    mut stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    stream = wrap_outbound_stream(stream, ob, server_host).await?;

    let kind = SsCipherKind::parse(ob.method.as_deref().unwrap_or(""))?;
    let password = ob.password.as_deref().unwrap_or("");
    let master_key = kind.derive_master_key(password)?;

    let mut addr_bytes = Vec::with_capacity(32);
    target.encode_socks5(&mut addr_bytes)?;

    Ok(Box::new(SsTcpStream::new(
        stream, kind, master_key, addr_bytes,
    )))
}

enum SsReadPhase {
    NeedSalt,
    NeedSs2022FixedHdr,
    NeedSs2022FirstPayload(usize),
    NeedChunkLen,
    NeedChunkBody(usize),
}

struct SsTcpStream {
    inner: BoxStream,
    kind: SsCipherKind,
    master_key: Vec<u8>,

    // Write side
    request_salt: Vec<u8>,
    write_cipher: SsAead,
    write_nonce: [u8; 12],
    first_write_addr: Option<Vec<u8>>,
    write_buf: BytesMut,

    // Read side
    read_phase: SsReadPhase,
    read_cipher: Option<SsAead>,
    read_nonce: [u8; 12],
    raw_in: BytesMut,
    app_in: BytesMut,
}

impl SsTcpStream {
    fn new(
        inner: BoxStream,
        kind: SsCipherKind,
        master_key: Vec<u8>,
        target_socks_addr: Vec<u8>,
    ) -> Self {
        let mut request_salt = vec![0u8; kind.salt_len()];
        rand::thread_rng().fill_bytes(&mut request_salt);
        let subkey = kind.derive_session_key(&master_key, &request_salt);
        let write_cipher = SsAead::new(kind, &subkey);

        Self {
            inner,
            kind,
            master_key,
            request_salt,
            write_cipher,
            write_nonce: [0u8; 12],
            first_write_addr: Some(target_socks_addr),
            write_buf: BytesMut::new(),
            read_phase: SsReadPhase::NeedSalt,
            read_cipher: None,
            read_nonce: [0u8; 12],
            raw_in: BytesMut::with_capacity(65536),
            app_in: BytesMut::with_capacity(65536),
        }
    }

    fn encode_chunk(&mut self, data: &[u8]) -> io::Result<()> {
        let len_be = (data.len() as u16).to_be_bytes();
        self.write_cipher
            .seal_into(&mut self.write_nonce, &len_be, &mut self.write_buf)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.write_cipher
            .seal_into(&mut self.write_nonce, data, &mut self.write_buf)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(())
    }

    fn encode_write(&mut self, payload: &[u8]) -> io::Result<usize> {
        let max_chunk = if self.kind.is_2022() {
            65535 - 256
        } else {
            MAX_SS_PAYLOAD - 256
        };
        let take = payload.len().min(max_chunk);
        let slice = &payload[..take];

        if let Some(addr) = self.first_write_addr.take() {
            self.write_buf.extend_from_slice(&self.request_salt);
            if self.kind.is_2022() {
                let pad_len: usize = if slice.is_empty() {
                    rand::thread_rng().gen_range(32..=128)
                } else {
                    0
                };
                let var_hdr_len = addr.len() + 2 + pad_len + slice.len();
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let mut fixed = [0u8; 11];
                fixed[0] = 0; // HeaderTypeClient
                fixed[1..9].copy_from_slice(&now_secs.to_be_bytes());
                fixed[9..11].copy_from_slice(&(var_hdr_len as u16).to_be_bytes());

                let enc_fixed = self
                    .write_cipher
                    .seal(&mut self.write_nonce, &fixed)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                self.write_buf.extend_from_slice(&enc_fixed);

                let mut var_hdr = Vec::with_capacity(var_hdr_len);
                var_hdr.extend_from_slice(&addr);
                var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
                var_hdr.resize(var_hdr.len() + pad_len, 0);
                var_hdr.extend_from_slice(slice);

                let enc_var = self
                    .write_cipher
                    .seal(&mut self.write_nonce, &var_hdr)
                    .map_err(|e| io::Error::other(e.to_string()))?;
                self.write_buf.extend_from_slice(&enc_var);
            } else {
                // Classic SS AEAD: combine target address + first payload in the initial chunk!
                let mut first_plain = Vec::with_capacity(addr.len() + slice.len());
                first_plain.extend_from_slice(&addr);
                first_plain.extend_from_slice(slice);
                self.encode_chunk(&first_plain)?;
            }
            Ok(take)
        } else {
            self.encode_chunk(slice)?;
            Ok(take)
        }
    }

    fn process_read_frames(&mut self) -> io::Result<()> {
        loop {
            match self.read_phase {
                SsReadPhase::NeedSalt => {
                    let slen = self.kind.salt_len();
                    if self.raw_in.len() < slen {
                        break;
                    }
                    let srv_salt = self.raw_in.split_to(slen);
                    let subkey = self.kind.derive_session_key(&self.master_key, &srv_salt);
                    self.read_cipher = Some(SsAead::new(self.kind, &subkey));
                    self.read_phase = if self.kind.is_2022() {
                        SsReadPhase::NeedSs2022FixedHdr
                    } else {
                        SsReadPhase::NeedChunkLen
                    };
                }
                SsReadPhase::NeedSs2022FixedHdr => {
                    // [type(1) + ts(8) + req_salt(16|32) + len(2)] + TAG_LEN(16)
                    let fixed_plain_len = 1 + 8 + self.kind.salt_len() + 2;
                    let needed = fixed_plain_len + TAG_LEN;
                    if self.raw_in.len() < needed {
                        break;
                    }
                    let ct = self.raw_in.split_to(needed);
                    let pt = self
                        .read_cipher
                        .as_ref()
                        .unwrap()
                        .open(&mut self.read_nonce, &ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if pt[0] != 1 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS-2022 bad server header type",
                        ));
                    }
                    let slen = self.kind.salt_len();
                    if pt[9..9 + slen] != self.request_salt[..] {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS-2022 server echoed mismatched request salt",
                        ));
                    }
                    let first_len = u16::from_be_bytes([pt[9 + slen], pt[10 + slen]]) as usize;
                    self.read_phase = if first_len == 0 {
                        SsReadPhase::NeedChunkLen
                    } else {
                        SsReadPhase::NeedSs2022FirstPayload(first_len)
                    };
                }
                SsReadPhase::NeedSs2022FirstPayload(plen) => {
                    if self.raw_in.len() < plen + TAG_LEN {
                        break;
                    }
                    let mut ct = self.raw_in.split_to(plen + TAG_LEN);
                    let pt_len = self
                        .read_cipher
                        .as_ref()
                        .unwrap()
                        .open_in_place_buf(&mut self.read_nonce, &mut ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    self.app_in.extend_from_slice(&ct[..pt_len]);
                    self.read_phase = SsReadPhase::NeedChunkLen;
                }
                SsReadPhase::NeedChunkLen => {
                    if self.raw_in.len() < 2 + TAG_LEN {
                        break;
                    }
                    let mut ct = self.raw_in.split_to(2 + TAG_LEN);
                    let _ = self
                        .read_cipher
                        .as_ref()
                        .unwrap()
                        .open_in_place_buf(&mut self.read_nonce, &mut ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    let raw_len = u16::from_be_bytes([ct[0], ct[1]]);
                    let clen = if self.kind.is_2022() {
                        raw_len as usize
                    } else {
                        (raw_len & 0x3FFF) as usize
                    };
                    self.read_phase = SsReadPhase::NeedChunkBody(clen);
                }
                SsReadPhase::NeedChunkBody(clen) => {
                    if self.raw_in.len() < clen + TAG_LEN {
                        break;
                    }
                    let mut ct = self.raw_in.split_to(clen + TAG_LEN);
                    let pt_len = self
                        .read_cipher
                        .as_ref()
                        .unwrap()
                        .open_in_place_buf(&mut self.read_nonce, &mut ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    self.app_in.extend_from_slice(&ct[..pt_len]);
                    self.read_phase = SsReadPhase::NeedChunkLen;
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for SsTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.process_read_frames()?;
            if !this.app_in.is_empty() {
                let n = buf.remaining().min(this.app_in.len());
                buf.put_slice(&this.app_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for SsTcpStream {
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
                        "SS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let consumed = this.encode_write(buf)?;
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(consumed))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // If caller flushes before any payload was written (e.g. server-speaks-first protocols),
        // send the SS header immediately!
        if this.first_write_addr.is_some() {
            let _ = this.encode_write(&[])?;
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "SS flush zero",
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

/// Shadowsocks AEAD & SS-2022 UDP relay session.
pub struct SsUdpSession {
    sock: UdpSocket,
    server_addr: std::net::SocketAddr,
    kind: SsCipherKind,
    master_key: Vec<u8>,
    client_session_id: u64,
    packet_id: std::sync::atomic::AtomicU64,
}

impl SsUdpSession {
    pub async fn connect(
        ob: &OutboundConfig,
        bind_interface: Option<&str>,
        inet4_bind_address: Option<&str>,
    ) -> Result<BoxUdpSession> {
        let kind = SsCipherKind::parse(ob.method.as_deref().unwrap_or(""))?;
        let master_key = kind.derive_master_key(ob.password.as_deref().unwrap_or(""))?;
        let server_target = TargetAddr::new(
            ob.server.as_deref().unwrap_or(""),
            ob.server_port.unwrap_or(0),
        );
        let addrs = resolve_target_addrs(&server_target).await?;
        let server_addr = addrs[0];
        let eff_iface = if server_addr.ip().is_loopback() {
            None
        } else {
            bind_interface
        };
        let eff_bind = if server_addr.ip().is_loopback() {
            None
        } else {
            inet4_bind_address
        };
        let sock = bind_udp_socket(server_addr.is_ipv4(), eff_iface, eff_bind)?;
        let client_session_id = rand::thread_rng().next_u64();
        Ok(Box::new(Self {
            sock,
            server_addr,
            kind,
            master_key,
            client_session_id,
            packet_id: std::sync::atomic::AtomicU64::new(0),
        }))
    }
}

#[async_trait]
impl UdpRelaySession for SsUdpSession {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<()> {
        let mut addr_bytes = Vec::with_capacity(32);
        target.encode_socks5(&mut addr_bytes)?;

        if !self.kind.is_2022() {
            let mut salt = vec![0u8; self.kind.salt_len()];
            rand::thread_rng().fill_bytes(&mut salt);
            let subkey = self.kind.derive_session_key(&self.master_key, &salt);
            let aead = SsAead::new(self.kind, &subkey);
            let mut plain = Vec::with_capacity(addr_bytes.len() + payload.len());
            plain.extend_from_slice(&addr_bytes);
            plain.extend_from_slice(payload);
            let mut zero_nonce = [0u8; 12];
            let ct = aead.seal(&mut zero_nonce, &plain)?;
            let mut pkt = Vec::with_capacity(salt.len() + ct.len());
            pkt.extend_from_slice(&salt);
            pkt.extend_from_slice(&ct);
            self.sock.send_to(&pkt, self.server_addr).await?;
            return Ok(());
        }

        let pkt_id = self
            .packet_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        if matches!(self.kind, SsCipherKind::Ss2022Blake3ChaCha20Poly1305) {
            let mut nonce = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut nonce);
            let mut plain = Vec::with_capacity(27 + addr_bytes.len() + payload.len());
            plain.extend_from_slice(&self.client_session_id.to_be_bytes());
            plain.extend_from_slice(&pkt_id.to_be_bytes());
            plain.push(0); // HeaderTypeClient
            plain.extend_from_slice(&now_secs.to_be_bytes());
            plain.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0
            plain.extend_from_slice(&addr_bytes);
            plain.extend_from_slice(payload);

            let xc = XChaCha20Poly1305::new_from_slice(&self.master_key).unwrap();
            let ct = xc
                .encrypt(XNonce::from_slice(&nonce), plain.as_slice())
                .map_err(|_| anyhow!("SS-2022 XChaCha UDP encrypt failed"))?;
            let mut pkt = Vec::with_capacity(24 + ct.len());
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&ct);
            self.sock.send_to(&pkt, self.server_addr).await?;
        } else {
            let mut hdr16 = [0u8; 16];
            hdr16[..8].copy_from_slice(&self.client_session_id.to_be_bytes());
            hdr16[8..16].copy_from_slice(&pkt_id.to_be_bytes());

            let subkey = self.kind.derive_session_key(&self.master_key, &hdr16[..8]);
            let aead = SsAead::new(self.kind, &subkey);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&hdr16[4..16]);

            let mut body = Vec::with_capacity(11 + addr_bytes.len() + payload.len());
            body.push(0); // HeaderTypeClient
            body.extend_from_slice(&now_secs.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // pad_len = 0
            body.extend_from_slice(&addr_bytes);
            body.extend_from_slice(payload);
            let ct = aead.seal(&mut nonce, &body)?;

            let mut enc_hdr = aes::Block::from(hdr16);
            if matches!(self.kind, SsCipherKind::Ss2022Blake3Aes128Gcm) {
                Aes128::new_from_slice(&self.master_key)
                    .unwrap()
                    .encrypt_block(&mut enc_hdr);
            } else {
                Aes256::new_from_slice(&self.master_key)
                    .unwrap()
                    .encrypt_block(&mut enc_hdr);
            }

            let mut pkt = Vec::with_capacity(16 + ct.len());
            pkt.extend_from_slice(&enc_hdr);
            pkt.extend_from_slice(&ct);
            self.sock.send_to(&pkt, self.server_addr).await?;
        }
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut buf = vec![0u8; 65535];
        let (n, _) = self.sock.recv_from(&mut buf).await?;
        let pkt = &buf[..n];

        if !self.kind.is_2022() {
            let slen = self.kind.salt_len();
            if pkt.len() <= slen + TAG_LEN {
                bail!("SS UDP packet too short");
            }
            let subkey = self.kind.derive_session_key(&self.master_key, &pkt[..slen]);
            let aead = SsAead::new(self.kind, &subkey);
            let mut zero_nonce = [0u8; 12];
            let plain = aead.open(&mut zero_nonce, &pkt[slen..])?;
            let (addr, hdr_len) = TargetAddr::decode_socks5_from_slice(&plain)?;
            return Ok((plain[hdr_len..].to_vec(), addr));
        }

        if matches!(self.kind, SsCipherKind::Ss2022Blake3ChaCha20Poly1305) {
            if pkt.len() < 24 + TAG_LEN + 35 {
                bail!("SS-2022 XChaCha UDP packet too short");
            }
            let xc = XChaCha20Poly1305::new_from_slice(&self.master_key).unwrap();
            let plain = xc
                .decrypt(XNonce::from_slice(&pkt[..24]), &pkt[24..])
                .map_err(|_| anyhow!("SS-2022 XChaCha UDP decrypt failed"))?;
            // [srv_sid(8), pkt_id(8), type=1(1), ts(8), client_sid(8), pad_len(2), pad, socks_addr, payload]
            let pad_len = u16::from_be_bytes([plain[33], plain[34]]) as usize;
            let rest = &plain[35 + pad_len..];
            let (addr, hdr_len) = TargetAddr::decode_socks5_from_slice(rest)?;
            Ok((rest[hdr_len..].to_vec(), addr))
        } else {
            if pkt.len() < 16 + TAG_LEN + 19 {
                bail!("SS-2022 AES UDP packet too short");
            }
            let mut hdr_block = aes::Block::clone_from_slice(&pkt[..16]);
            if matches!(self.kind, SsCipherKind::Ss2022Blake3Aes128Gcm) {
                Aes128::new_from_slice(&self.master_key)
                    .unwrap()
                    .decrypt_block(&mut hdr_block);
            } else {
                Aes256::new_from_slice(&self.master_key)
                    .unwrap()
                    .decrypt_block(&mut hdr_block);
            }
            let subkey = self
                .kind
                .derive_session_key(&self.master_key, &hdr_block[..8]);
            let aead = SsAead::new(self.kind, &subkey);
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&hdr_block[4..16]);
            let plain = aead.open(&mut nonce, &pkt[16..])?;
            // [type=1(1), ts(8), client_sid(8), pad_len(2), pad, socks_addr, payload]
            let pad_len = u16::from_be_bytes([plain[17], plain[18]]) as usize;
            let rest = &plain[19 + pad_len..];
            let (addr, hdr_len) = TargetAddr::decode_socks5_from_slice(rest)?;
            Ok((rest[hdr_len..].to_vec(), addr))
        }
    }
}
