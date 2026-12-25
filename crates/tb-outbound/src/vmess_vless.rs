use std::io::{self, Read};
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use md5::{Digest as Md5Digest, Md5};
use rand::{Rng, RngCore};
use sha2::Sha256;
use sha3::digest::{ExtendableOutput, Update};
use sha3::Shake128;
use tb_config::OutboundConfig;
use tb_utls::VisionStream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

use crate::transport::{
    connect_vision_tls, wrap_outbound_stream, BoxStream, BoxUdpSession, TargetAddr,
    UdpRelaySession,
};

// ============================================================================
// VLESS (TCP + Reality + xtls-rprx-vision + WS/gRPC + UDP)
// ============================================================================

const VLESS_CMD_TCP: u8 = 0x01;
const VLESS_CMD_UDP: u8 = 0x02;

fn encode_vless_request_header(
    uuid_bytes: &[u8; 16],
    flow: &str,
    cmd: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>> {
    let mut addons = Vec::new();
    if !flow.is_empty() {
        let fb = flow.as_bytes();
        addons.push(0x0a); // protobuf field 1 (string Flow)
        let mut l = fb.len();
        while l >= 0x80 {
            addons.push(((l as u8) & 0x7f) | 0x80);
            l >>= 7;
        }
        addons.push(l as u8);
        addons.extend_from_slice(fb);
    }

    let mut hdr = Vec::with_capacity(32 + addons.len());
    hdr.push(0x00); // VLESS v0
    hdr.extend_from_slice(uuid_bytes);
    hdr.push(addons.len() as u8);
    hdr.extend_from_slice(&addons);
    hdr.push(cmd);
    target.encode_vmess_vless(&mut hdr)?;
    Ok(hdr)
}

pub async fn dial_vless_tcp(
    base: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    let user = Uuid::parse_str(ob.uuid.as_deref().unwrap_or("").trim())
        .context("parse VLESS UUID")?;
    let uuid_bytes = *user.as_bytes();
    let flow = ob.flow.as_deref().unwrap_or("").trim();

    if flow == "xtls-rprx-vision" {
        let mut tls_conn = connect_vision_tls(base, ob, server_host).await?;
        let req_hdr = encode_vless_request_header(&uuid_bytes, flow, VLESS_CMD_TCP, target)?;
        tls_conn
            .write_all(&req_hdr)
            .await
            .context("write VLESS Vision request header")?;
        tls_conn.flush().await?;
        return Ok(Box::new(VisionStream::new(tls_conn, uuid_bytes)));
    }

    let stream = wrap_outbound_stream(base, ob, server_host).await?;
    let req_hdr = encode_vless_request_header(&uuid_bytes, "", VLESS_CMD_TCP, target)?;
    Ok(Box::new(VlessPlainStream {
        inner: stream,
        pending_req: Some(req_hdr),
        write_buf: BytesMut::new(),
        resp_parsed: false,
        resp_hdr_buf: Vec::with_capacity(4),
        app_in: BytesMut::new(),
    }))
}

struct VlessPlainStream {
    inner: BoxStream,
    pending_req: Option<Vec<u8>>,
    write_buf: BytesMut,
    resp_parsed: bool,
    resp_hdr_buf: Vec<u8>,
    app_in: BytesMut,
}

impl AsyncRead for VlessPlainStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.app_in.is_empty() {
                let n = buf.remaining().min(this.app_in.len());
                buf.put_slice(&this.app_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.resp_parsed {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let mut idx = 0usize;
                    while idx < filled.len() && !this.resp_parsed {
                        this.resp_hdr_buf.push(filled[idx]);
                        idx += 1;
                        if this.resp_hdr_buf.len() >= 2 {
                            let addons_len = this.resp_hdr_buf[1] as usize;
                            if this.resp_hdr_buf.len() >= 2 + addons_len {
                                this.resp_parsed = true;
                            }
                        }
                    }
                    if this.resp_parsed && idx < filled.len() {
                        this.app_in.extend_from_slice(&filled[idx..]);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessPlainStream {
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
                        "VLESS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if let Some(hdr) = this.pending_req.take() {
            this.write_buf.extend_from_slice(&hdr);
            this.write_buf.extend_from_slice(buf);
            while !this.write_buf.is_empty() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                    Poll::Pending => break,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "VLESS write zero",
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
        if let Some(hdr) = this.pending_req.take() {
            this.write_buf.extend_from_slice(&hdr);
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VLESS flush zero",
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

pub struct VlessUdpSession {
    default_target: TargetAddr,
    reader: AsyncMutex<(bool, tokio::io::ReadHalf<BoxStream>)>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl VlessUdpSession {
    pub async fn connect(
        base: BoxStream,
        ob: &OutboundConfig,
        initial_target: &TargetAddr,
    ) -> Result<BoxUdpSession> {
        let server_host = ob.server.as_deref().unwrap_or("");
        let user = Uuid::parse_str(ob.uuid.as_deref().unwrap_or("").trim())?;
        let mut stream = wrap_outbound_stream(base, ob, server_host).await?;
        let req = encode_vless_request_header(user.as_bytes(), "", VLESS_CMD_UDP, initial_target)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
        let (r, w) = tokio::io::split(stream);
        Ok(Box::new(Self {
            default_target: initial_target.clone(),
            reader: AsyncMutex::new((false, r)),
            writer: AsyncMutex::new(w),
        }))
    }
}

#[async_trait]
impl UdpRelaySession for VlessUdpSession {
    async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> Result<()> {
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let mut w = self.writer.lock().await;
        w.write_all(&frame).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut guard = self.reader.lock().await;
        let (parsed, r) = &mut *guard;
        if !*parsed {
            let mut hdr = [0u8; 2];
            r.read_exact(&mut hdr).await?;
            let addons_len = hdr[1] as usize;
            if addons_len > 0 {
                let mut skip = vec![0u8; addons_len];
                r.read_exact(&mut skip).await?;
            }
            *parsed = true;
        }
        let mut lbuf = [0u8; 2];
        r.read_exact(&mut lbuf).await?;
        let plen = u16::from_be_bytes(lbuf) as usize;
        let mut data = vec![0u8; plen];
        r.read_exact(&mut data).await?;
        Ok((data, self.default_target.clone()))
    }
}

// ============================================================================
// VMess AEAD (RFC/Xray VMess AEAD Header + AES-128-GCM / ChaCha20-Poly1305)
// ============================================================================

const VMESS_SEC_AES_128_GCM: u8 = 3;
const VMESS_SEC_CHACHA20_POLY1305: u8 = 4;
const VMESS_SEC_NONE: u8 = 5;

const VMESS_OPT_CHUNK_STREAM: u8 = 0x01;
const VMESS_OPT_CHUNK_MASKING: u8 = 0x04;

const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID_KEY: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_PAYLOAD_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_PAYLOAD_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_HEADER_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_HEADER_IV: &[u8] = b"AEAD Resp Header IV";

fn vmess_cmd_key(user: &Uuid) -> [u8; 16] {
    let mut md5 = Md5::new();
    Md5Digest::update(&mut md5, user.as_bytes());
    Md5Digest::update(&mut md5, b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    let res = md5.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&res);
    out
}

/// Exact recursive nested-HMAC implementation matching Go's `vmess.KDF(key, salt, path...)`.
fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(1 + path.len());
    keys.push(KDF_SALT_VMESS_AEAD_KDF);
    keys.extend_from_slice(path);
    eval_nested_hmac(&keys, key)
}

fn eval_nested_hmac(keys: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if keys.is_empty() {
        let d = Sha256::digest(msg);
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        return out;
    }
    let parent = &keys[..keys.len() - 1];
    let cur_key = keys[keys.len() - 1];
    let mut k_pad = [0u8; 64];
    if cur_key.len() > 64 {
        let hashed = eval_nested_hmac(parent, cur_key);
        k_pad[..32].copy_from_slice(&hashed);
    } else {
        k_pad[..cur_key.len()].copy_from_slice(cur_key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner_in = Vec::with_capacity(64 + msg.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(msg);
    let inner_hash = eval_nested_hmac(parent, &inner_in);

    let mut outer_in = [0u8; 96];
    outer_in[..64].copy_from_slice(&opad);
    outer_in[64..96].copy_from_slice(&inner_hash);
    eval_nested_hmac(parent, &outer_in)
}

fn vmess_auth_id(cmd_key: &[u8; 16]) -> [u8; 16] {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut plain[8..12]);
    let crc = crc32fast::hash(&plain[..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let derived = vmess_kdf(cmd_key, &[KDF_SALT_AUTH_ID_KEY]);
    let mut block = aes::Block::from(plain);
    Aes128::new_from_slice(&derived[..16])
        .unwrap()
        .encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

fn vmess_chacha_key(key16: &[u8; 16]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let h1 = Md5::digest(key16);
    out[..16].copy_from_slice(&h1);
    let h2 = Md5::digest(&out[..16]);
    out[16..32].copy_from_slice(&h2);
    out
}

struct ShakeMask {
    reader: sha3::Shake128Reader,
}

impl ShakeMask {
    fn new(nonce16: &[u8; 16]) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(nonce16);
        Self {
            reader: hasher.finalize_xof(),
        }
    }

    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        let _ = self.reader.read_exact(&mut b);
        u16::from_be_bytes(b)
    }
}

#[allow(clippy::large_enum_variant)]
enum VmessChunkCipher {
    Aes128(Aes128Gcm),
    ChaCha(ChaCha20Poly1305),
    None,
}

impl VmessChunkCipher {
    fn new(security: u8, key16: &[u8; 16]) -> Self {
        match security {
            VMESS_SEC_AES_128_GCM => Self::Aes128(Aes128Gcm::new_from_slice(key16).unwrap()),
            VMESS_SEC_CHACHA20_POLY1305 => {
                let k32 = vmess_chacha_key(key16);
                Self::ChaCha(ChaCha20Poly1305::new_from_slice(&k32).unwrap())
            }
            _ => Self::None,
        }
    }

    fn seal(&self, count: &mut u16, base_nonce: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
        if matches!(self, Self::None) {
            return Ok(plain.to_vec());
        }
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&base_nonce[2..12]);
        *count = count.wrapping_add(1);
        match self {
            Self::Aes128(c) => c
                .encrypt(AesNonce::from_slice(&nonce), plain)
                .map_err(|_| anyhow!("VMess AES-128-GCM chunk encrypt failed")),
            Self::ChaCha(c) => c
                .encrypt(ChaChaNonce::from_slice(&nonce), plain)
                .map_err(|_| anyhow!("VMess ChaCha20 chunk encrypt failed")),
            Self::None => unreachable!(),
        }
    }

    fn open(&self, count: &mut u16, base_nonce: &[u8; 16], ct: &[u8]) -> Result<Vec<u8>> {
        if matches!(self, Self::None) {
            return Ok(ct.to_vec());
        }
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&count.to_be_bytes());
        nonce[2..12].copy_from_slice(&base_nonce[2..12]);
        *count = count.wrapping_add(1);
        match self {
            Self::Aes128(c) => c
                .decrypt(AesNonce::from_slice(&nonce), ct)
                .map_err(|_| anyhow!("VMess AES-128-GCM chunk decrypt failed")),
            Self::ChaCha(c) => c
                .decrypt(ChaChaNonce::from_slice(&nonce), ct)
                .map_err(|_| anyhow!("VMess ChaCha20 chunk decrypt failed")),
            Self::None => unreachable!(),
        }
    }
}

pub async fn dial_vmess_tcp(
    mut stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
) -> Result<BoxStream> {
    let server_host = ob.server.as_deref().unwrap_or("");
    stream = wrap_outbound_stream(stream, ob, server_host).await?;
    build_vmess_stream(stream, ob, target, 0x01)
}

fn build_vmess_stream(
    stream: BoxStream,
    ob: &OutboundConfig,
    target: &TargetAddr,
    command: u8,
) -> Result<BoxStream> {
    let user = Uuid::parse_str(ob.uuid.as_deref().unwrap_or("").trim())
        .context("parse VMess UUID")?;
    let cmd_key = vmess_cmd_key(&user);

    let security = match ob
        .security
        .as_deref()
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "chacha20-poly1305" | "chacha20-ietf-poly1305" => VMESS_SEC_CHACHA20_POLY1305,
        "none" | "zero" => VMESS_SEC_NONE,
        _ => VMESS_SEC_AES_128_GCM,
    };

    let option = if security == VMESS_SEC_NONE {
        VMESS_OPT_CHUNK_STREAM
    } else {
        VMESS_OPT_CHUNK_STREAM | VMESS_OPT_CHUNK_MASKING
    };

    let mut rng = rand::thread_rng();
    let mut req_key = [0u8; 16];
    let mut req_nonce = [0u8; 16];
    rng.fill_bytes(&mut req_key);
    rng.fill_bytes(&mut req_nonce);
    let resp_hdr_tag: u8 = rng.gen();
    let pad_len: usize = rng.gen_range(0..16);

    // Build plaintext command header
    let mut hdr_plain = Vec::with_capacity(64 + pad_len);
    hdr_plain.push(1); // Version = 1
    hdr_plain.extend_from_slice(&req_nonce);
    hdr_plain.extend_from_slice(&req_key);
    hdr_plain.push(resp_hdr_tag);
    hdr_plain.push(option);
    hdr_plain.push(((pad_len as u8) << 4) | security);
    hdr_plain.push(0); // reserved
    hdr_plain.push(command);
    target.encode_vmess_vless(&mut hdr_plain)?;
    if pad_len > 0 {
        hdr_plain.resize(hdr_plain.len() + pad_len, 0);
    }
    let csum = fnv1a_32(&hdr_plain);
    hdr_plain.extend_from_slice(&csum.to_be_bytes());

    // Build AEAD handshake wire bytes: [auth_id(16)][enc_len(18)][conn_nonce(8)][enc_hdr(N+16)]
    let auth_id = vmess_auth_id(&cmd_key);
    let mut conn_nonce = [0u8; 8];
    rng.fill_bytes(&mut conn_nonce);

    let len_key = vmess_kdf(&cmd_key, &[KDF_SALT_HEADER_LEN_KEY, &auth_id, &conn_nonce]);
    let len_iv = vmess_kdf(&cmd_key, &[KDF_SALT_HEADER_LEN_IV, &auth_id, &conn_nonce]);
    let len_bytes = (hdr_plain.len() as u16).to_be_bytes();
    let enc_len = Aes128Gcm::new_from_slice(&len_key[..16])
        .unwrap()
        .encrypt(
            AesNonce::from_slice(&len_iv[..12]),
            Payload {
                msg: &len_bytes,
                aad: &auth_id,
            },
        )
        .map_err(|_| anyhow!("VMess AEAD header length seal failed"))?;

    let hdr_key = vmess_kdf(
        &cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_KEY, &auth_id, &conn_nonce],
    );
    let hdr_iv = vmess_kdf(
        &cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_IV, &auth_id, &conn_nonce],
    );
    let enc_hdr = Aes128Gcm::new_from_slice(&hdr_key[..16])
        .unwrap()
        .encrypt(
            AesNonce::from_slice(&hdr_iv[..12]),
            Payload {
                msg: &hdr_plain,
                aad: &auth_id,
            },
        )
        .map_err(|_| anyhow!("VMess AEAD header seal failed"))?;

    let mut handshake_bytes = Vec::with_capacity(16 + 18 + 8 + enc_hdr.len());
    handshake_bytes.extend_from_slice(&auth_id);
    handshake_bytes.extend_from_slice(&enc_len);
    handshake_bytes.extend_from_slice(&conn_nonce);
    handshake_bytes.extend_from_slice(&enc_hdr);

    let resp_key_full = Sha256::digest(req_key);
    let resp_nonce_full = Sha256::digest(req_nonce);
    let mut resp_key = [0u8; 16];
    let mut resp_nonce = [0u8; 16];
    resp_key.copy_from_slice(&resp_key_full[..16]);
    resp_nonce.copy_from_slice(&resp_nonce_full[..16]);

    let use_mask = (option & VMESS_OPT_CHUNK_MASKING) != 0;

    Ok(Box::new(VmessAeadStream {
        inner: stream,
        pending_handshake: Some(handshake_bytes),
        write_buf: BytesMut::new(),
        write_cipher: VmessChunkCipher::new(security, &req_key),
        write_nonce: req_nonce,
        write_count: 0,
        write_mask: if use_mask {
            Some(ShakeMask::new(&req_nonce))
        } else {
            None
        },
        read_phase: VmessReadPhase::NeedRespLen,
        resp_hdr_tag,
        resp_key,
        resp_nonce,
        read_cipher: VmessChunkCipher::new(security, &resp_key),
        read_count: 0,
        read_mask: if use_mask {
            Some(ShakeMask::new(&resp_nonce))
        } else {
            None
        },
        raw_in: BytesMut::with_capacity(16384),
        app_in: BytesMut::with_capacity(16384),
        eof: false,
    }))
}

#[allow(clippy::enum_variant_names)]
enum VmessReadPhase {
    NeedRespLen,
    NeedRespHdr(usize),
    NeedChunkLen,
    NeedChunkBody(usize),
}

struct VmessAeadStream {
    inner: BoxStream,
    pending_handshake: Option<Vec<u8>>,
    write_buf: BytesMut,
    write_cipher: VmessChunkCipher,
    write_nonce: [u8; 16],
    write_count: u16,
    write_mask: Option<ShakeMask>,

    read_phase: VmessReadPhase,
    resp_hdr_tag: u8,
    resp_key: [u8; 16],
    resp_nonce: [u8; 16],
    read_cipher: VmessChunkCipher,
    read_count: u16,
    read_mask: Option<ShakeMask>,
    raw_in: BytesMut,
    app_in: BytesMut,
    eof: bool,
}

impl VmessAeadStream {
    fn encode_data_chunk(&mut self, plain: &[u8]) -> io::Result<()> {
        let ct = self
            .write_cipher
            .seal(&mut self.write_count, &self.write_nonce, plain)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut wire_len = ct.len() as u16;
        if let Some(mask) = &mut self.write_mask {
            wire_len ^= mask.next_u16();
        }
        self.write_buf.extend_from_slice(&wire_len.to_be_bytes());
        self.write_buf.extend_from_slice(&ct);
        Ok(())
    }

    fn process_incoming(&mut self) -> io::Result<()> {
        loop {
            match self.read_phase {
                VmessReadPhase::NeedRespLen => {
                    if self.raw_in.len() < 18 {
                        break;
                    }
                    let ct = self.raw_in.split_to(18);
                    let rlen_key = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_HEADER_LEN_KEY]);
                    let rlen_iv = vmess_kdf(&self.resp_nonce, &[KDF_SALT_RESP_HEADER_LEN_IV]);
                    let pt = Aes128Gcm::new_from_slice(&rlen_key[..16])
                        .unwrap()
                        .decrypt(AesNonce::from_slice(&rlen_iv[..12]), ct.as_ref())
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess response header length AEAD decrypt failed",
                            )
                        })?;
                    let hlen = u16::from_be_bytes([pt[0], pt[1]]) as usize;
                    self.read_phase = VmessReadPhase::NeedRespHdr(hlen);
                }
                VmessReadPhase::NeedRespHdr(hlen) => {
                    if self.raw_in.len() < hlen + 16 {
                        break;
                    }
                    let ct = self.raw_in.split_to(hlen + 16);
                    let rh_key = vmess_kdf(&self.resp_key, &[KDF_SALT_RESP_HEADER_KEY]);
                    let rh_iv = vmess_kdf(&self.resp_nonce, &[KDF_SALT_RESP_HEADER_IV]);
                    let pt = Aes128Gcm::new_from_slice(&rh_key[..16])
                        .unwrap()
                        .decrypt(AesNonce::from_slice(&rh_iv[..12]), ct.as_ref())
                        .map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess response header AEAD decrypt failed",
                            )
                        })?;
                    if pt.is_empty() || pt[0] != self.resp_hdr_tag {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess response header tag mismatch",
                        ));
                    }
                    self.read_phase = VmessReadPhase::NeedChunkLen;
                }
                VmessReadPhase::NeedChunkLen => {
                    if self.raw_in.len() < 2 {
                        break;
                    }
                    let b = self.raw_in.split_to(2);
                    let mut clen = u16::from_be_bytes([b[0], b[1]]);
                    if let Some(mask) = &mut self.read_mask {
                        clen ^= mask.next_u16();
                    }
                    if clen == 0 {
                        self.eof = true;
                        break;
                    }
                    self.read_phase = VmessReadPhase::NeedChunkBody(clen as usize);
                }
                VmessReadPhase::NeedChunkBody(clen) => {
                    if self.raw_in.len() < clen {
                        break;
                    }
                    let ct = self.raw_in.split_to(clen);
                    let pt = self
                        .read_cipher
                        .open(&mut self.read_count, &self.resp_nonce, &ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    if pt.is_empty() {
                        self.eof = true;
                        break;
                    }
                    self.app_in.extend_from_slice(&pt);
                    self.read_phase = VmessReadPhase::NeedChunkLen;
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for VmessAeadStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            this.process_incoming()?;
            if !this.app_in.is_empty() {
                let n = buf.remaining().min(this.app_in.len());
                buf.put_slice(&this.app_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl AsyncWrite for VmessAeadStream {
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
                        "VMess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(hs) = this.pending_handshake.take() {
            this.write_buf.extend_from_slice(&hs);
        }
        let take = buf.len().min(15000);
        this.encode_data_chunk(&buf[..take])?;

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_buf.advance(n),
            }
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(hs) = this.pending_handshake.take() {
            this.write_buf.extend_from_slice(&hs);
        }
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess flush zero",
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

pub struct VmessUdpSession {
    target: TargetAddr,
    reader: AsyncMutex<tokio::io::ReadHalf<BoxStream>>,
    writer: AsyncMutex<tokio::io::WriteHalf<BoxStream>>,
}

impl VmessUdpSession {
    pub async fn connect(
        mut base: BoxStream,
        ob: &OutboundConfig,
        initial_target: &TargetAddr,
    ) -> Result<BoxUdpSession> {
        let server_host = ob.server.as_deref().unwrap_or("");
        base = wrap_outbound_stream(base, ob, server_host).await?;
        let vmess_stream = build_vmess_stream(base, ob, initial_target, 0x02)?;
        let (r, w) = tokio::io::split(vmess_stream);
        Ok(Box::new(Self {
            target: initial_target.clone(),
            reader: AsyncMutex::new(r),
            writer: AsyncMutex::new(w),
        }))
    }
}

#[async_trait]
impl UdpRelaySession for VmessUdpSession {
    async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> Result<()> {
        let mut w = self.writer.lock().await;
        w.write_all(payload).await?;
        w.flush().await?;
        Ok(())
    }

    async fn recv_from(&self) -> Result<(Vec<u8>, TargetAddr)> {
        let mut r = self.reader.lock().await;
        let mut buf = vec![0u8; 65535];
        let n = r.read(&mut buf).await?;
        if n == 0 {
            bail!("VMess UDP stream EOF");
        }
        buf.truncate(n);
        Ok((buf, self.target.clone()))
    }
}
