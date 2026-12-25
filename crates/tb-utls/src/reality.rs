use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret as P256Secret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p384::ecdh::EphemeralSecret as P384Secret;
use rand::rngs::OsRng;
use rand::RngCore;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

const GREASE_VALUES: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFingerprint {
    Chrome,
    Edge,
    Safari,
    Firefox,
    Ios,
    Android,
    Random,
}

impl BrowserFingerprint {
    pub fn parse(s: Option<&str>) -> Self {
        match s.unwrap_or("chrome").trim().to_ascii_lowercase().as_str() {
            "edge" => Self::Edge,
            "safari" => Self::Safari,
            "firefox" => Self::Firefox,
            "ios" => Self::Ios,
            "android" | "okhttp" => Self::Android,
            "random" | "randomized" => Self::Random,
            _ => Self::Chrome,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RealityOpts {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
}

impl RealityOpts {
    pub fn parse(public_key_b64: &str, short_id_hex: Option<&str>) -> Result<Self> {
        let pk_trim = public_key_b64.trim();
        let pk_bytes = URL_SAFE_NO_PAD
            .decode(pk_trim)
            .or_else(|_| URL_SAFE.decode(pk_trim))
            .or_else(|_| STANDARD_NO_PAD.decode(pk_trim))
            .or_else(|_| STANDARD.decode(pk_trim))
            .context("decode reality public_key base64")?;
        if pk_bytes.len() != 32 {
            bail!("reality public_key must be 32 bytes, got {}", pk_bytes.len());
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&pk_bytes);

        let mut short_id = [0u8; 8];
        if let Some(sid_str) = short_id_hex {
            let clean = sid_str.trim();
            if !clean.is_empty() {
                let padded = if clean.len() % 2 == 1 {
                    format!("{clean}0")
                } else {
                    clean.to_string()
                };
                let decoded = hex::decode(&padded).context("decode reality short_id hex")?;
                if decoded.len() > 8 {
                    bail!("reality short_id exceeds 8 bytes");
                }
                short_id[..decoded.len()].copy_from_slice(&decoded);
            }
        }
        Ok(Self {
            public_key,
            short_id,
        })
    }
}

#[derive(Debug, Clone)]
pub struct UtlsConnectOptions {
    pub server_name: String,
    pub disable_sni: bool,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub fingerprint: BrowserFingerprint,
    pub reality: Option<RealityOpts>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CipherKind {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherKind {
    fn from_tls13_suite(suite: u16) -> Result<Self> {
        match suite {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite 0x{other:04x}"),
        }
    }

    fn from_tls12_suite(suite: u16) -> Result<Self> {
        match suite {
            0xc02b | 0xc02f => Ok(Self::Aes128GcmSha256),
            0xc02c | 0xc030 => Ok(Self::Aes256GcmSha384),
            0xcca8 | 0xcca9 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.2 cipher suite 0x{other:04x}"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn uses_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }
}

struct RecordCipher(ring::aead::LessSafeKey);

impl RecordCipher {
    fn new(kind: CipherKind, key: &[u8]) -> Self {
        let alg = match kind {
            CipherKind::Aes128GcmSha256 => &ring::aead::AES_128_GCM,
            CipherKind::Aes256GcmSha384 => &ring::aead::AES_256_GCM,
            CipherKind::ChaCha20Poly1305Sha256 => &ring::aead::CHACHA20_POLY1305,
        };
        let unbound = ring::aead::UnboundKey::new(alg, key).expect("valid TLS AEAD key");
        Self(ring::aead::LessSafeKey::new(unbound))
    }

    #[inline]
    fn encrypt_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        self.0
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| anyhow!("TLS AEAD encrypt error"))
    }

    #[inline]
    fn encrypt_slice_append_tag(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        body: &mut [u8],
    ) -> Result<ring::aead::Tag> {
        self.0
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::from(aad),
                body,
            )
            .map_err(|_| anyhow!("TLS AEAD encrypt error"))
    }

    #[inline]
    fn decrypt_in_place(&self, nonce: &[u8; 12], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        if buf.len() < 16 {
            bail!("TLS AEAD ciphertext shorter than 16-byte tag");
        }
        let pt_len = self
            .0
            .open_in_place(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| anyhow!("TLS AEAD bad record MAC"))?
            .len();
        buf.truncate(pt_len);
        Ok(())
    }
}

struct TrafficState {
    kind: CipherKind,
    secret: Vec<u8>,
    cipher: RecordCipher,
    iv: [u8; 12],
    seq: u64,
    is_tls12: bool,
    tls12_fixed_iv: [u8; 4],
}

impl TrafficState {
    fn from_tls13_secret(kind: CipherKind, secret: Vec<u8>) -> Self {
        let key = hkdf_expand_label(kind.uses_sha384(), &secret, b"key", b"", kind.key_len());
        let iv_vec = hkdf_expand_label(kind.uses_sha384(), &secret, b"iv", b"", 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let cipher = RecordCipher::new(kind, &key);
        Self {
            kind,
            secret,
            cipher,
            iv,
            seq: 0,
            is_tls12: false,
            tls12_fixed_iv: [0u8; 4],
        }
    }

    fn from_tls12_keys(kind: CipherKind, key: &[u8], iv_bytes: &[u8]) -> Self {
        let cipher = RecordCipher::new(kind, key);
        let mut iv = [0u8; 12];
        let mut fixed = [0u8; 4];
        if matches!(kind, CipherKind::ChaCha20Poly1305Sha256) {
            iv.copy_from_slice(&iv_bytes[..12]);
        } else {
            fixed.copy_from_slice(&iv_bytes[..4]);
        }
        Self {
            kind,
            secret: Vec::new(),
            cipher,
            iv,
            seq: 0,
            is_tls12: true,
            tls12_fixed_iv: fixed,
        }
    }

    fn key_update(&mut self) {
        let hlen = if self.kind.uses_sha384() { 48 } else { 32 };
        let next = hkdf_expand_label(
            self.kind.uses_sha384(),
            &self.secret,
            b"traffic upd",
            b"",
            hlen,
        );
        *self = Self::from_tls13_secret(self.kind, next);
    }

    fn make_tls13_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    fn seal_record_into(
        &mut self,
        inner_content_type: u8,
        plaintext: &[u8],
        dst: &mut BytesMut,
    ) -> Result<()> {
        if !self.is_tls12 {
            let enc_len = (plaintext.len() + 1 + 16) as u16;
            let hdr = [
                0x17u8,
                0x03,
                0x03,
                (enc_len >> 8) as u8,
                (enc_len & 0xff) as u8,
            ];
            dst.reserve(5 + plaintext.len() + 1 + 16);
            dst.extend_from_slice(&hdr);
            let body_start = dst.len();
            dst.extend_from_slice(plaintext);
            dst.extend_from_slice(&[inner_content_type]);
            let nonce = self.make_tls13_nonce();
            let tag = self
                .cipher
                .encrypt_slice_append_tag(&nonce, &hdr, &mut dst[body_start..])?;
            dst.extend_from_slice(tag.as_ref());
            Ok(())
        } else {
            let rec = self.seal_record(inner_content_type, plaintext)?;
            dst.extend_from_slice(&rec);
            Ok(())
        }
    }

    fn seal_record(&mut self, inner_content_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        if !self.is_tls12 {
            let mut body = Vec::with_capacity(plaintext.len() + 1 + 16);
            body.extend_from_slice(plaintext);
            body.push(inner_content_type);
            let enc_len = (body.len() + 16) as u16;
            let hdr = [
                0x17u8,
                0x03,
                0x03,
                (enc_len >> 8) as u8,
                (enc_len & 0xff) as u8,
            ];
            let nonce = self.make_tls13_nonce();
            self.cipher.encrypt_in_place(&nonce, &hdr, &mut body)?;
            let mut out = Vec::with_capacity(5 + body.len());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&body);
            Ok(out)
        } else {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let seq_be = seq.to_be_bytes();
            let aad = [
                seq_be[0],
                seq_be[1],
                seq_be[2],
                seq_be[3],
                seq_be[4],
                seq_be[5],
                seq_be[6],
                seq_be[7],
                inner_content_type,
                0x03,
                0x03,
                (plaintext.len() >> 8) as u8,
                (plaintext.len() & 0xff) as u8,
            ];
            let mut body = plaintext.to_vec();
            if matches!(self.kind, CipherKind::ChaCha20Poly1305Sha256) {
                let mut nonce = self.iv;
                for i in 0..8 {
                    nonce[4 + i] ^= seq_be[i];
                }
                self.cipher.encrypt_in_place(&nonce, &aad, &mut body)?;
                let rec_len = body.len() as u16;
                let mut out = Vec::with_capacity(5 + body.len());
                out.extend_from_slice(&[
                    inner_content_type,
                    0x03,
                    0x03,
                    (rec_len >> 8) as u8,
                    rec_len as u8,
                ]);
                out.extend_from_slice(&body);
                Ok(out)
            } else {
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.tls12_fixed_iv);
                nonce[4..12].copy_from_slice(&seq_be);
                self.cipher.encrypt_in_place(&nonce, &aad, &mut body)?;
                let rec_len = (8 + body.len()) as u16;
                let mut out = Vec::with_capacity(5 + 8 + body.len());
                out.extend_from_slice(&[
                    inner_content_type,
                    0x03,
                    0x03,
                    (rec_len >> 8) as u8,
                    rec_len as u8,
                ]);
                out.extend_from_slice(&seq_be);
                out.extend_from_slice(&body);
                Ok(out)
            }
        }
    }

    fn open_record(&mut self, hdr: &[u8; 5], payload: &[u8]) -> Result<(u8, Vec<u8>)> {
        if !self.is_tls12 {
            if hdr[0] != 0x17 {
                bail!("expected TLS 1.3 encrypted record 0x17, got 0x{:02x}", hdr[0]);
            }
            let mut body = payload.to_vec();
            let nonce = self.make_tls13_nonce();
            self.cipher.decrypt_in_place(&nonce, hdr, &mut body)?;
            while body.last() == Some(&0) {
                body.pop();
            }
            let ctype = body
                .pop()
                .ok_or_else(|| anyhow!("TLS 1.3 inner record missing content type"))?;
            Ok((ctype, body))
        } else {
            let seq = self.seq;
            self.seq = self.seq.wrapping_add(1);
            let seq_be = seq.to_be_bytes();
            if matches!(self.kind, CipherKind::ChaCha20Poly1305Sha256) {
                if payload.len() < 16 {
                    bail!("TLS 1.2 ChaCha record too short");
                }
                let pt_len = payload.len() - 16;
                let aad = [
                    seq_be[0],
                    seq_be[1],
                    seq_be[2],
                    seq_be[3],
                    seq_be[4],
                    seq_be[5],
                    seq_be[6],
                    seq_be[7],
                    hdr[0],
                    hdr[1],
                    hdr[2],
                    (pt_len >> 8) as u8,
                    pt_len as u8,
                ];
                let mut nonce = self.iv;
                for i in 0..8 {
                    nonce[4 + i] ^= seq_be[i];
                }
                let mut body = payload.to_vec();
                self.cipher.decrypt_in_place(&nonce, &aad, &mut body)?;
                Ok((hdr[0], body))
            } else {
                if payload.len() < 8 + 16 {
                    bail!("TLS 1.2 AES-GCM record too short");
                }
                let explicit_iv = &payload[..8];
                let mut body = payload[8..].to_vec();
                let pt_len = body.len() - 16;
                let aad = [
                    seq_be[0],
                    seq_be[1],
                    seq_be[2],
                    seq_be[3],
                    seq_be[4],
                    seq_be[5],
                    seq_be[6],
                    seq_be[7],
                    hdr[0],
                    hdr[1],
                    hdr[2],
                    (pt_len >> 8) as u8,
                    pt_len as u8,
                ];
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&self.tls12_fixed_iv);
                nonce[4..12].copy_from_slice(explicit_iv);
                self.cipher.decrypt_in_place(&nonce, &aad, &mut body)?;
                Ok((hdr[0], body))
            }
        }
    }
}

pub struct FingerprintedTlsStream<S> {
    inner: S,
    raw_in: BytesMut,
    app_in: BytesMut,
    write_buf: BytesMut,
    reader_state: TrafficState,
    writer_state: TrafficState,
    negotiated_alpn: Option<Vec<u8>>,
    exporter_secret: Option<Vec<u8>>,
    direct_read: bool,
    direct_write: bool,
    eof: bool,
}

impl<S> FingerprintedTlsStream<S> {
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        self.negotiated_alpn.as_deref()
    }

    pub fn export_keying_material(
        &self,
        label: &[u8],
        context: &[u8],
        out_len: usize,
    ) -> Result<Vec<u8>> {
        let exp = self
            .exporter_secret
            .as_ref()
            .ok_or_else(|| anyhow!("TLS exporter unavailable on TLS 1.2 session"))?;
        let sha384 = self.reader_state.kind.uses_sha384();
        let hlen = if sha384 { 48 } else { 32 };
        let empty_hash = hash_bytes(sha384, b"");
        let ctx_hash = hash_bytes(sha384, context);
        let derived = hkdf_expand_label(sha384, exp, label, &empty_hash, hlen);
        Ok(hkdf_expand_label(
            sha384, &derived, b"exporter", &ctx_hash, out_len,
        ))
    }

    /// Used by `xtls-rprx-vision` when `commandPaddingDirect` (`cmd = 2`) is received:
    /// drains buffered decrypted & raw bytes and switches future reads straight to `inner`.
    pub fn switch_read_to_direct(&mut self, drained: &mut Vec<u8>) {
        if !self.app_in.is_empty() {
            drained.extend_from_slice(&self.app_in);
            self.app_in.clear();
        }
        if !self.raw_in.is_empty() {
            drained.extend_from_slice(&self.raw_in);
            self.raw_in.clear();
        }
        self.direct_read = true;
    }

    /// Used by `xtls-rprx-vision` after flushing the `commandPaddingDirect` record.
    pub fn switch_write_to_direct(&mut self) {
        self.direct_write = true;
    }

    pub fn is_direct_write(&self) -> bool {
        self.direct_write
    }
}

pub async fn connect_fingerprinted_tls<S>(
    mut stream: S,
    opts: &UtlsConnectOptions,
) -> Result<FingerprintedTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client_random = [0u8; 32];
    OsRng.fill_bytes(&mut client_random);

    let mut x25519_seed = [0u8; 32];
    OsRng.fill_bytes(&mut x25519_seed);
    let eph_x25519_sk = X25519Secret::from(x25519_seed);
    let eph_x25519_pk = X25519Public::from(&eph_x25519_sk);

    let eph_p256_sk = P256Secret::random(&mut OsRng);
    let eph_p256_pk = eph_p256_sk.public_key().to_encoded_point(false);

    let eph_p384_sk = P384Secret::random(&mut OsRng);
    let eph_p384_pk = eph_p384_sk.public_key().to_encoded_point(false);

    let mut session_id = [0u8; 32];
    if opts.reality.is_none() {
        OsRng.fill_bytes(&mut session_id);
    }

    let greases = pick_grease_set();
    let mut hello_msg = build_browser_client_hello(
        opts,
        &greases,
        &client_random,
        &session_id,
        eph_x25519_pk.as_bytes(),
        eph_p256_pk.as_bytes(),
        eph_p384_pk.as_bytes(),
        None,
        None,
    );

    let mut reality_auth_key: Option<[u8; 32]> = None;
    if let Some(reality) = &opts.reality {
        // hello_msg[39..71] is currently [0u8; 32]
        let srv_pub = X25519Public::from(reality.public_key);
        let shared = eph_x25519_sk.diffie_hellman(&srv_pub);
        if shared.as_bytes().iter().all(|&b| b == 0) {
            bail!("REALITY: invalid low-order public key");
        }
        let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), shared.as_bytes());
        let mut auth_key = [0u8; 32];
        hk.expand(b"REALITY", &mut auth_key)
            .map_err(|_| anyhow!("REALITY: HKDF expand failed"))?;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let mut pt = Vec::with_capacity(32);
        pt.extend_from_slice(&[1u8, 8, 4, 0]);
        pt.extend_from_slice(&now_secs.to_be_bytes());
        pt.extend_from_slice(&reality.short_id);

        let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
        let tag = aead
            .encrypt_in_place_detached(
                AesNonce::from_slice(&client_random[20..32]),
                &hello_msg,
                &mut pt,
            )
            .map_err(|_| anyhow!("REALITY: AES-GCM seal failed"))?;
        pt.extend_from_slice(&tag);
        hello_msg[39..71].copy_from_slice(&pt);
        reality_auth_key = Some(auth_key);
    }

    // Send ClientHello record
    write_plaintext_record(&mut stream, 0x16, 0x0301, &hello_msg).await?;

    let mut raw_in = BytesMut::with_capacity(16384);
    let mut transcript = hello_msg.clone();

    // Read ServerHello
    let (rtype, rbody) = read_raw_record(&mut stream, &mut raw_in).await?;
    if rtype == 0x15 {
        bail!("TLS peer rejected ClientHello with alert: {:02x?}", rbody);
    }
    if rtype != 0x16 || rbody.len() < 4 || rbody[0] != 0x02 {
        bail!("expected TLS ServerHello, got record=0x{rtype:02x}");
    }
    let sh_len = ((rbody[1] as usize) << 16) | ((rbody[2] as usize) << 8) | (rbody[3] as usize);
    if rbody.len() < 4 + sh_len {
        bail!("truncated ServerHello handshake message");
    }
    let mut server_hello_msg = rbody[..4 + sh_len].to_vec();
    let mut leftover_plain_hs = rbody[4 + sh_len..].to_vec();
    let mut parsed_sh = parse_server_hello(&server_hello_msg[4..])?;

    // Handle TLS 1.3 HelloRetryRequest (e.g. if server requests P-256 / P-384 key share or cookie)
    if parsed_sh.random == HRR_RANDOM {
        let kind = CipherKind::from_tls13_suite(parsed_sh.cipher_suite)?;
        let h1 = hash_bytes(kind.uses_sha384(), &transcript);
        transcript.clear();
        transcript.push(0xFE); // message_hash
        transcript.push(0x00);
        transcript.push(0x00);
        transcript.push(h1.len() as u8);
        transcript.extend_from_slice(&h1);
        transcript.extend_from_slice(&server_hello_msg);

        let sid_slice: [u8; 32] = hello_msg[39..71].try_into().unwrap();
        let hrr_group = parsed_sh.hrr_selected_group;
        let hello2 = build_browser_client_hello(
            opts,
            &greases,
            &client_random,
            &sid_slice,
            eph_x25519_pk.as_bytes(),
            eph_p256_pk.as_bytes(),
            eph_p384_pk.as_bytes(),
            parsed_sh.cookie.as_deref(),
            hrr_group,
        );
        transcript.extend_from_slice(&hello2);
        write_plaintext_record(&mut stream, 0x14, 0x0303, &[0x01]).await?;
        write_plaintext_record(&mut stream, 0x16, 0x0303, &hello2).await?;

        loop {
            let (rt, rb) = read_raw_record(&mut stream, &mut raw_in).await?;
            if rt == 0x14 {
                continue;
            }
            if rt == 0x15 {
                bail!("TLS peer alert after HRR: {:02x?}", rb);
            }
            if rt != 0x16 || rb.len() < 4 || rb[0] != 0x02 {
                bail!("expected second ServerHello after HRR");
            }
            let len2 = ((rb[1] as usize) << 16) | ((rb[2] as usize) << 8) | (rb[3] as usize);
            server_hello_msg = rb[..4 + len2].to_vec();
            leftover_plain_hs = rb[4 + len2..].to_vec();
            parsed_sh = parse_server_hello(&server_hello_msg[4..])?;
            break;
        }
    }

    transcript.extend_from_slice(&server_hello_msg);

    if parsed_sh.selected_version != Some(0x0304) {
        if opts.reality.is_some() {
            bail!("REALITY server downgraded to TLS 1.2 (possible fallback/MITM)");
        }
        return finish_tls12_handshake(
            stream,
            raw_in,
            transcript,
            leftover_plain_hs,
            &client_random,
            &parsed_sh,
            opts,
        )
        .await;
    }

    // TLS 1.3 Key Schedule
    let kind = CipherKind::from_tls13_suite(parsed_sh.cipher_suite)?;
    let sha384 = kind.uses_sha384();
    let hlen = if sha384 { 48 } else { 32 };

    let (group, peer_ks) = parsed_sh
        .key_share
        .ok_or_else(|| anyhow!("TLS 1.3 ServerHello missing key_share"))?;
    let shared_secret: Vec<u8> = match group {
        0x001d => {
            if peer_ks.len() != 32 {
                bail!("invalid X25519 server key_share length {}", peer_ks.len());
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&peer_ks);
            eph_x25519_sk
                .diffie_hellman(&X25519Public::from(pk))
                .as_bytes()
                .to_vec()
        }
        0x0017 => {
            let pub_key = p256::PublicKey::from_sec1_bytes(&peer_ks)
                .map_err(|_| anyhow!("invalid P-256 server key_share"))?;
            eph_p256_sk
                .diffie_hellman(&pub_key)
                .raw_secret_bytes()
                .to_vec()
        }
        0x0018 => {
            let pub_key = p384::PublicKey::from_sec1_bytes(&peer_ks)
                .map_err(|_| anyhow!("invalid P-384 server key_share"))?;
            eph_p384_sk
                .diffie_hellman(&pub_key)
                .raw_secret_bytes()
                .to_vec()
        }
        other => bail!("unsupported server key_share group 0x{other:04x}"),
    };

    let zeroes = vec![0u8; hlen];
    let empty_hash = hash_bytes(sha384, b"");
    let early_secret = hkdf_extract(sha384, &zeroes, &zeroes);
    let derived_1 = hkdf_expand_label(sha384, &early_secret, b"derived", &empty_hash, hlen);
    let handshake_secret = hkdf_extract(sha384, &derived_1, &shared_secret);

    let th_sh = hash_bytes(sha384, &transcript);
    let c_hs_secret = hkdf_expand_label(sha384, &handshake_secret, b"c hs traffic", &th_sh, hlen);
    let s_hs_secret = hkdf_expand_label(sha384, &handshake_secret, b"s hs traffic", &th_sh, hlen);

    let mut s_hs = TrafficState::from_tls13_secret(kind, s_hs_secret.clone());
    let mut c_hs = TrafficState::from_tls13_secret(kind, c_hs_secret.clone());

    let mut hs_buf = BytesMut::new();
    let mut negotiated_alpn: Option<Vec<u8>> = None;
    let mut peer_certs: Vec<Vec<u8>> = Vec::new();
    let mut reality_verified = false;
    let mut got_server_finished = false;

    while !got_server_finished {
        while hs_buf.len() >= 4 {
            let mtype = hs_buf[0];
            let mlen =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg = hs_buf.split_to(4 + mlen);
            let body = &msg[4..];

            match mtype {
                0x08 => {
                    // EncryptedExtensions
                    negotiated_alpn = parse_encrypted_extensions_alpn(body)?;
                    transcript.extend_from_slice(&msg);
                }
                0x0d => {
                    // CertificateRequest (uncommon, we reply empty cert if requested)
                    transcript.extend_from_slice(&msg);
                }
                0x0b => {
                    // Certificate
                    peer_certs = parse_tls13_certificate_list(body)?;
                    if peer_certs.is_empty() {
                        bail!("TLS 1.3 server sent empty Certificate list");
                    }
                    if let Some(auth_key) = &reality_auth_key {
                        if verify_reality_ed25519_hmac(&peer_certs[0], auth_key)? {
                            reality_verified = true;
                        } else {
                            bail!("REALITY: received fallback/real certificate instead of authenticated temporary certificate");
                        }
                    } else if !opts.insecure {
                        verify_webpki_server_cert(&peer_certs, &opts.server_name)?;
                    }
                    transcript.extend_from_slice(&msg);
                }
                0x0f => {
                    // CertificateVerify
                    if peer_certs.is_empty() {
                        bail!("CertificateVerify received before Certificate");
                    }
                    let th_before_cv = hash_bytes(sha384, &transcript);
                    // Verify TLS 1.3 CertificateVerify signature unless insecure
                    if reality_verified || !opts.insecure {
                        verify_tls13_cert_verify(&peer_certs[0], body, &th_before_cv)?;
                    }
                    transcript.extend_from_slice(&msg);
                }
                0x14 => {
                    // Server Finished
                    let finished_key =
                        hkdf_expand_label(sha384, &s_hs_secret, b"finished", b"", hlen);
                    let th_before_fin = hash_bytes(sha384, &transcript);
                    let expected = hmac_sign(sha384, &finished_key, &th_before_fin);
                    if !constant_time_eq(&expected, body) {
                        bail!("TLS 1.3 Server Finished verify_data mismatch");
                    }
                    transcript.extend_from_slice(&msg);
                    got_server_finished = true;
                    break;
                }
                other => {
                    transcript.extend_from_slice(&msg);
                    let _ = other;
                }
            }
        }

        if got_server_finished {
            break;
        }

        let (hdr, rec_payload) = read_raw_record_with_hdr(&mut stream, &mut raw_in).await?;
        if hdr[0] == 0x14 {
            // middlebox compatibility ChangeCipherSpec
            continue;
        }
        if hdr[0] == 0x15 {
            bail!(
                "TLS 1.3 handshake alert from server: {:02x?}",
                rec_payload
            );
        }
        let (inner_type, plain) = s_hs.open_record(&hdr, &rec_payload)?;
        match inner_type {
            0x16 => hs_buf.extend_from_slice(&plain),
            0x15 => bail!("TLS 1.3 encrypted alert during handshake: {:02x?}", plain),
            other => bail!("unexpected TLS 1.3 inner record type 0x{other:02x} during handshake"),
        }
    }

    if opts.reality.is_some() && !reality_verified {
        bail!("REALITY: handshake completed without Reality certificate verification");
    }

    // Derive Master Secret & Application Traffic Secrets using transcript up to Server Finished
    let th_sf = hash_bytes(sha384, &transcript);
    let derived_2 = hkdf_expand_label(sha384, &handshake_secret, b"derived", &empty_hash, hlen);
    let master_secret = hkdf_extract(sha384, &derived_2, &zeroes);
    let c_ap_secret = hkdf_expand_label(sha384, &master_secret, b"c ap traffic", &th_sf, hlen);
    let s_ap_secret = hkdf_expand_label(sha384, &master_secret, b"s ap traffic", &th_sf, hlen);

    // Build and send Client CCS + Client Finished
    let c_fin_key = hkdf_expand_label(sha384, &c_hs_secret, b"finished", b"", hlen);
    let c_verify = hmac_sign(sha384, &c_fin_key, &th_sf);
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify.len());
    c_fin_msg.push(0x14);
    c_fin_msg.push(0x00);
    c_fin_msg.push(0x00);
    c_fin_msg.push(c_verify.len() as u8);
    c_fin_msg.extend_from_slice(&c_verify);

    transcript.extend_from_slice(&c_fin_msg);
    let th_cf = hash_bytes(sha384, &transcript);
    let exporter_secret = hkdf_expand_label(sha384, &master_secret, b"exp master", &th_cf, hlen);

    let enc_c_fin = c_hs.seal_record(0x16, &c_fin_msg)?;
    let mut flight = Vec::with_capacity(6 + enc_c_fin.len());
    flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&enc_c_fin);
    stream.write_all(&flight).await?;
    stream.flush().await?;

    Ok(FingerprintedTlsStream {
        inner: stream,
        raw_in,
        app_in: BytesMut::with_capacity(16384),
        write_buf: BytesMut::new(),
        reader_state: TrafficState::from_tls13_secret(kind, s_ap_secret),
        writer_state: TrafficState::from_tls13_secret(kind, c_ap_secret),
        negotiated_alpn,
        exporter_secret: Some(exporter_secret),
        direct_read: false,
        direct_write: false,
        eof: false,
    })
}

async fn finish_tls12_handshake<S>(
    mut stream: S,
    mut raw_in: BytesMut,
    mut transcript: Vec<u8>,
    leftover_hs: Vec<u8>,
    client_random: &[u8; 32],
    parsed_sh: &ParsedServerHello,
    opts: &UtlsConnectOptions,
) -> Result<FingerprintedTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let kind = CipherKind::from_tls12_suite(parsed_sh.cipher_suite)?;
    let sha384 = kind.uses_sha384();

    let mut hs_buf = BytesMut::from(&leftover_hs[..]);
    let mut peer_certs: Vec<Vec<u8>> = Vec::new();
    let mut server_ecdh_group = 0u16;
    let mut server_ecdh_pub: Vec<u8> = Vec::new();
    let mut got_shd = false;

    while !got_shd {
        while hs_buf.len() >= 4 {
            let mtype = hs_buf[0];
            let mlen =
                ((hs_buf[1] as usize) << 16) | ((hs_buf[2] as usize) << 8) | (hs_buf[3] as usize);
            if hs_buf.len() < 4 + mlen {
                break;
            }
            let msg = hs_buf.split_to(4 + mlen);
            let body = &msg[4..];
            transcript.extend_from_slice(&msg);

            match mtype {
                0x0b => {
                    peer_certs = parse_tls12_certificate_list(body)?;
                    if peer_certs.is_empty() {
                        bail!("TLS 1.2 server sent empty Certificate");
                    }
                    if !opts.insecure {
                        verify_webpki_server_cert(&peer_certs, &opts.server_name)?;
                    }
                }
                0x0c => {
                    // ServerKeyExchange (named_curve = 0x03)
                    if body.len() < 4 || body[0] != 0x03 {
                        bail!("unsupported TLS 1.2 ServerKeyExchange curve format");
                    }
                    server_ecdh_group = u16::from_be_bytes([body[1], body[2]]);
                    let pk_len = body[3] as usize;
                    if body.len() < 4 + pk_len {
                        bail!("truncated TLS 1.2 ServerKeyExchange pubkey");
                    }
                    server_ecdh_pub = body[4..4 + pk_len].to_vec();
                    if !opts.insecure && body.len() >= 4 + pk_len + 4 {
                        let params = &body[..4 + pk_len];
                        let sig_scheme =
                            u16::from_be_bytes([body[4 + pk_len], body[4 + pk_len + 1]]);
                        let sig_len =
                            u16::from_be_bytes([body[4 + pk_len + 2], body[4 + pk_len + 3]])
                                as usize;
                        if body.len() >= 4 + pk_len + 4 + sig_len {
                            let sig = &body[4 + pk_len + 4..4 + pk_len + 4 + sig_len];
                            let mut signed_data = Vec::with_capacity(64 + params.len());
                            signed_data.extend_from_slice(client_random);
                            signed_data.extend_from_slice(&parsed_sh.random);
                            signed_data.extend_from_slice(params);
                            verify_x509_signature(&peer_certs[0], sig_scheme, &signed_data, sig)?;
                        }
                    }
                }
                0x0e => {
                    got_shd = true;
                    break;
                }
                _ => {}
            }
        }
        if !got_shd {
            let (rt, rb) = read_raw_record(&mut stream, &mut raw_in).await?;
            if rt == 0x15 {
                bail!("TLS 1.2 alert during handshake: {:02x?}", rb);
            }
            if rt != 0x16 {
                bail!("expected TLS 1.2 handshake record, got 0x{rt:02x}");
            }
            hs_buf.extend_from_slice(&rb);
        }
    }

    let (client_pub, premaster): (Vec<u8>, Vec<u8>) = match server_ecdh_group {
        0x001d => {
            if server_ecdh_pub.len() != 32 {
                bail!("invalid TLS 1.2 X25519 pubkey");
            }
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let sk = X25519Secret::from(seed);
            let pk = X25519Public::from(&sk);
            let mut spk = [0u8; 32];
            spk.copy_from_slice(&server_ecdh_pub);
            let shared = sk.diffie_hellman(&X25519Public::from(spk));
            (pk.as_bytes().to_vec(), shared.as_bytes().to_vec())
        }
        0x0017 => {
            let sk = P256Secret::random(&mut OsRng);
            let pk = sk.public_key().to_encoded_point(false);
            let spk = p256::PublicKey::from_sec1_bytes(&server_ecdh_pub)
                .map_err(|_| anyhow!("invalid TLS 1.2 P-256 pubkey"))?;
            let shared = sk.diffie_hellman(&spk);
            (pk.as_bytes().to_vec(), shared.raw_secret_bytes().to_vec())
        }
        other => bail!("unsupported TLS 1.2 ECDHE group 0x{other:04x}"),
    };

    // ClientKeyExchange (0x10)
    let mut cke = Vec::with_capacity(5 + client_pub.len());
    let cke_body_len = 1 + client_pub.len();
    cke.push(0x10);
    cke.push(0x00);
    cke.push((cke_body_len >> 8) as u8);
    cke.push(cke_body_len as u8);
    cke.push(client_pub.len() as u8);
    cke.extend_from_slice(&client_pub);
    transcript.extend_from_slice(&cke);

    let master_secret = if parsed_sh.extended_master_secret {
        let session_hash = hash_bytes(sha384, &transcript);
        tls12_prf(sha384, &premaster, b"extended master secret", &session_hash, 48)
    } else {
        let mut seed = Vec::with_capacity(64);
        seed.extend_from_slice(client_random);
        seed.extend_from_slice(&parsed_sh.random);
        tls12_prf(sha384, &premaster, b"master secret", &seed, 48)
    };

    let mut kb_seed = Vec::with_capacity(64);
    kb_seed.extend_from_slice(&parsed_sh.random);
    kb_seed.extend_from_slice(client_random);
    let key_len = kind.key_len();
    let iv_len = if matches!(kind, CipherKind::ChaCha20Poly1305Sha256) {
        12
    } else {
        4
    };
    let kb = tls12_prf(
        sha384,
        &master_secret,
        b"key expansion",
        &kb_seed,
        2 * key_len + 2 * iv_len,
    );
    let c_key = &kb[..key_len];
    let s_key = &kb[key_len..2 * key_len];
    let c_iv = &kb[2 * key_len..2 * key_len + iv_len];
    let s_iv = &kb[2 * key_len + iv_len..2 * key_len + 2 * iv_len];

    let mut c_state = TrafficState::from_tls12_keys(kind, c_key, c_iv);
    let mut s_state = TrafficState::from_tls12_keys(kind, s_key, s_iv);

    let th_cfin = hash_bytes(sha384, &transcript);
    let c_verify = tls12_prf(sha384, &master_secret, b"client finished", &th_cfin, 12);
    let mut c_fin_msg = Vec::with_capacity(16);
    c_fin_msg.extend_from_slice(&[0x14, 0x00, 0x00, 12]);
    c_fin_msg.extend_from_slice(&c_verify);
    transcript.extend_from_slice(&c_fin_msg);

    write_plaintext_record(&mut stream, 0x16, 0x0303, &cke).await?;
    write_plaintext_record(&mut stream, 0x14, 0x0303, &[0x01]).await?;
    let enc_cfin = c_state.seal_record(0x16, &c_fin_msg)?;
    stream.write_all(&enc_cfin).await?;
    stream.flush().await?;

    // Expect Server ChangeCipherSpec + Encrypted Finished
    let mut saw_ccs = false;
    loop {
        let (hdr, payload) = read_raw_record_with_hdr(&mut stream, &mut raw_in).await?;
        if hdr[0] == 0x14 {
            saw_ccs = true;
            continue;
        }
        if hdr[0] == 0x15 {
            bail!("TLS 1.2 alert waiting for server Finished: {:02x?}", payload);
        }
        if !saw_ccs && hdr[0] == 0x16 {
            // NewSessionTicket before CCS
            transcript.extend_from_slice(&payload);
            continue;
        }
        let (ctype, plain) = s_state.open_record(&hdr, &payload)?;
        if ctype != 0x16 || plain.len() < 16 || plain[0] != 0x14 {
            bail!("invalid TLS 1.2 Server Finished");
        }
        let th_sfin = hash_bytes(sha384, &transcript);
        let expected_sfin = tls12_prf(sha384, &master_secret, b"server finished", &th_sfin, 12);
        if !constant_time_eq(&expected_sfin, &plain[4..16]) {
            bail!("TLS 1.2 Server Finished verify_data mismatch");
        }
        break;
    }

    Ok(FingerprintedTlsStream {
        inner: stream,
        raw_in,
        app_in: BytesMut::with_capacity(16384),
        write_buf: BytesMut::new(),
        reader_state: s_state,
        writer_state: c_state,
        negotiated_alpn: parsed_sh.alpn.clone(),
        exporter_secret: None,
        direct_read: false,
        direct_write: false,
        eof: false,
    })
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for FingerprintedTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.app_in.is_empty() {
            let to_copy = buf.remaining().min(this.app_in.len());
            buf.put_slice(&this.app_in.split_to(to_copy));
            return Poll::Ready(Ok(()));
        }
        if this.direct_read {
            if !this.raw_in.is_empty() {
                let to_copy = buf.remaining().min(this.raw_in.len());
                buf.put_slice(&this.raw_in.split_to(to_copy));
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if this.eof {
            return Poll::Ready(Ok(()));
        }

        loop {
            while this.raw_in.len() >= 5 {
                let rlen = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                if rlen > 18432 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("TLS record oversize: {rlen}"),
                    )));
                }
                if this.raw_in.len() < 5 + rlen {
                    break;
                }
                let rec = this.raw_in.split_to(5 + rlen);
                let hdr: [u8; 5] = rec[..5].try_into().unwrap();
                let payload = &rec[5..];

                if hdr[0] == 0x14 {
                    continue;
                }
                if hdr[0] == 0x15 && !this.reader_state.is_tls12 {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }

                let (ctype, plain) = this
                    .reader_state
                    .open_record(&hdr, payload)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

                match ctype {
                    0x17 => {
                        if !plain.is_empty() {
                            let to_copy = buf.remaining().min(plain.len());
                            buf.put_slice(&plain[..to_copy]);
                            if to_copy < plain.len() {
                                this.app_in.extend_from_slice(&plain[to_copy..]);
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                    0x16 => {
                        // Post-handshake messages: NewSessionTicket (0x04) or KeyUpdate (0x18)
                        let mut idx = 0usize;
                        while idx + 4 <= plain.len() {
                            let mt = plain[idx];
                            let ml = ((plain[idx + 1] as usize) << 16)
                                | ((plain[idx + 2] as usize) << 8)
                                | (plain[idx + 3] as usize);
                            if idx + 4 + ml > plain.len() {
                                break;
                            }
                            if mt == 0x18 {
                                this.reader_state.key_update();
                            }
                            idx += 4 + ml;
                        }
                    }
                    0x15 => {
                        // close_notify (level=1/2, desc=0) or fatal alert
                        if plain.len() >= 2 && plain[1] == 0 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            format!("TLS peer alert: {:02x?}", plain),
                        )));
                    }
                    _ => {}
                }
            }

            let mut tmp = [0u8; 32768];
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

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for FingerprintedTlsStream<S> {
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
                        "TLS underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }

        if this.direct_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let total_len = buf.len().min(65536);
        for chunk in buf[..total_len].chunks(16384) {
            this.writer_state
                .seal_record_into(0x17, chunk, &mut this.write_buf)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }

        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS underlying write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_buf.advance(n);
                }
            }
        }
        Poll::Ready(Ok(total_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS underlying flush zero",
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
        let this = pinned.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

struct GreaseSet {
    cipher: u16,
    ext1: u16,
    ext2: u16,
    group: u16,
    ver: u16,
}

fn pick_grease_set() -> GreaseSet {
    let mut rng = rand::thread_rng();
    let cipher = pick_grease(&mut rng);
    let ext1 = pick_grease(&mut rng);
    let mut ext2 = pick_grease(&mut rng);
    if ext2 == ext1 {
        ext2 = GREASE_VALUES[(GREASE_VALUES.iter().position(|&x| x == ext1).unwrap_or(0) + 1)
            % GREASE_VALUES.len()];
    }
    let group = pick_grease(&mut rng);
    let ver = pick_grease(&mut rng);
    GreaseSet {
        cipher,
        ext1,
        ext2,
        group,
        ver,
    }
}

fn pick_grease(rng: &mut impl RngCore) -> u16 {
    GREASE_VALUES[(rng.next_u32() as usize) % GREASE_VALUES.len()]
}

#[allow(clippy::too_many_arguments)]
fn build_browser_client_hello(
    opts: &UtlsConnectOptions,
    greases: &GreaseSet,
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    x25519_pub: &[u8; 32],
    p256_pub: &[u8],
    p384_pub: &[u8],
    cookie: Option<&[u8]>,
    hrr_selected_group: Option<u16>,
) -> Vec<u8> {
    let use_grease = !matches!(opts.fingerprint, BrowserFingerprint::Firefox);
    let g_cipher = greases.cipher;
    let g_ext1 = greases.ext1;
    let g_ext2 = greases.ext2;
    let g_group = greases.group;
    let g_ver = greases.ver;

    let mut suites: Vec<u16> = Vec::with_capacity(20);
    if use_grease {
        suites.push(g_cipher);
    }
    match opts.fingerprint {
        BrowserFingerprint::Firefox => {
            suites.extend_from_slice(&[
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030,
            ]);
        }
        BrowserFingerprint::Safari | BrowserFingerprint::Ios => {
            suites.extend_from_slice(&[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
            ]);
        }
        _ => {
            // Chrome / Edge / Android / Random
            suites.extend_from_slice(&[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
            ]);
        }
    }

    let mut exts = Vec::with_capacity(384);
    if use_grease {
        push_ext(&mut exts, g_ext1, &[]);
    }

    // 0x0000 server_name (only for domain names, not literal IPs)
    if !opts.disable_sni
        && !opts.server_name.is_empty()
        && opts.server_name.parse::<std::net::IpAddr>().is_err()
    {
        let host = opts.server_name.as_bytes();
        let mut sni = Vec::with_capacity(5 + host.len());
        let list_len = (3 + host.len()) as u16;
        sni.extend_from_slice(&list_len.to_be_bytes());
        sni.push(0x00);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        push_ext(&mut exts, 0x0000, &sni);
    }

    // 0x0017 extended_master_secret
    push_ext(&mut exts, 0x0017, &[]);
    // 0xff01 renegotiation_info
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 0x000a supported_groups
    // Note: in Reality mode, `sagernet/reality` mandates that the handshake target negotiate X25519 (0x001d)
    // in 1-RTT without HelloRetryRequest; advertising `[GREASE, X25519]` guarantees even SECP384R1-preferring
    // rustls servers pick X25519 immediately!
    let mut groups = Vec::with_capacity(12);
    let group_vec: Vec<u16> = match (opts.reality.is_some(), use_grease) {
        (true, true) => vec![g_group, 0x001d],
        (true, false) => vec![0x001d],
        (false, true) => vec![g_group, 0x001d, 0x0017, 0x0018],
        (false, false) => vec![0x001d, 0x0017, 0x0018],
    };
    groups.extend_from_slice(&((group_vec.len() * 2) as u16).to_be_bytes());
    for &g in &group_vec {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    push_ext(&mut exts, 0x000a, &groups);

    // 0x000b ec_point_formats
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 0x0023 session_ticket
    push_ext(&mut exts, 0x0023, &[]);

    // 0x0010 ALPN
    let alpns: Vec<&str> = if !opts.alpn.is_empty() {
        opts.alpn.iter().map(|s| s.as_str()).collect()
    } else if opts.reality.is_some() {
        vec!["h2", "http/1.1"]
    } else {
        Vec::new()
    };
    if !alpns.is_empty() {
        let mut list = Vec::new();
        for proto in alpns {
            let b = proto.as_bytes();
            if !b.is_empty() && b.len() < 256 {
                list.push(b.len() as u8);
                list.extend_from_slice(b);
            }
        }
        if !list.is_empty() {
            let mut alpn_ext = Vec::with_capacity(2 + list.len());
            alpn_ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
            alpn_ext.extend_from_slice(&list);
            push_ext(&mut exts, 0x0010, &alpn_ext);
        }
    }

    // 0x0005 status_request (OCSP)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 0x000d signature_algorithms
    let sig_algs: &[u16] = &[
        0x0403, // ecdsa_secp256r1_sha256
        0x0804, // rsa_pss_rsae_sha256
        0x0401, // rsa_pkcs1_sha256
        0x0503, // ecdsa_secp384r1_sha384
        0x0805, // rsa_pss_rsae_sha384
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0807, // ed25519
    ];
    let mut sa = Vec::with_capacity(2 + sig_algs.len() * 2);
    sa.extend_from_slice(&((sig_algs.len() * 2) as u16).to_be_bytes());
    for &alg in sig_algs {
        sa.extend_from_slice(&alg.to_be_bytes());
    }
    push_ext(&mut exts, 0x000d, &sa);

    // 0x0012 signed_certificate_timestamp
    push_ext(&mut exts, 0x0012, &[]);

    // 0x002c cookie (if HRR)
    if let Some(ck) = cookie {
        let mut cbuf = Vec::with_capacity(2 + ck.len());
        cbuf.extend_from_slice(&(ck.len() as u16).to_be_bytes());
        cbuf.extend_from_slice(ck);
        push_ext(&mut exts, 0x002c, &cbuf);
    }

    // 0x0033 key_share (real browsers send only X25519 on initial ClientHello; on HRR send only selected group)
    let mut ks_entries = Vec::new();
    match hrr_selected_group {
        Some(0x0018) => {
            ks_entries.extend_from_slice(&0x0018u16.to_be_bytes());
            ks_entries.extend_from_slice(&(p384_pub.len() as u16).to_be_bytes());
            ks_entries.extend_from_slice(p384_pub);
        }
        Some(0x0017) => {
            ks_entries.extend_from_slice(&0x0017u16.to_be_bytes());
            ks_entries.extend_from_slice(&(p256_pub.len() as u16).to_be_bytes());
            ks_entries.extend_from_slice(p256_pub);
        }
        Some(0x001d) => {
            ks_entries.extend_from_slice(&0x001du16.to_be_bytes());
            ks_entries.extend_from_slice(&32u16.to_be_bytes());
            ks_entries.extend_from_slice(x25519_pub);
        }
        _ => {
            if use_grease {
                ks_entries.extend_from_slice(&g_group.to_be_bytes());
                ks_entries.extend_from_slice(&1u16.to_be_bytes());
                ks_entries.push(0x00);
            }
            ks_entries.extend_from_slice(&0x001du16.to_be_bytes());
            ks_entries.extend_from_slice(&32u16.to_be_bytes());
            ks_entries.extend_from_slice(x25519_pub);
        }
    }

    let mut ks_ext = Vec::with_capacity(2 + ks_entries.len());
    ks_ext.extend_from_slice(&(ks_entries.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&ks_entries);
    push_ext(&mut exts, 0x0033, &ks_ext);

    // 0x002d psk_key_exchange_modes
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 0x002b supported_versions
    let mut sv = Vec::new();
    if use_grease {
        sv.push(6);
        sv.extend_from_slice(&g_ver.to_be_bytes());
    } else {
        sv.push(4);
    }
    sv.extend_from_slice(&0x0304u16.to_be_bytes());
    sv.extend_from_slice(&0x0303u16.to_be_bytes());
    push_ext(&mut exts, 0x002b, &sv);

    if use_grease {
        push_ext(&mut exts, g_ext2, &[0x00]);
    }

    // BoringSSL/Chrome ClientHello padding extension (0x0015) to >= 512 bytes.
    // On HRR ClientHello2, preserve the presence of 0x0015 (even 0-length) so strict servers (e.g. rustls)
    // see an identical extension type list between ClientHello1 and ClientHello2!
    let base_body_len = 2 + 32 + 1 + 32 + 2 + suites.len() * 2 + 2 + 2 + exts.len();
    let total_hs_len = 4 + base_body_len;
    if total_hs_len < 512 {
        let needed = 512 - total_hs_len;
        let pad_data_len = needed.saturating_sub(4);
        push_ext(&mut exts, 0x0015, &vec![0u8; pad_data_len]);
    } else if hrr_selected_group.is_some() {
        push_ext(&mut exts, 0x0015, &[]);
    }

    let mut body = Vec::with_capacity(516);
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version
    body.extend_from_slice(client_random); // [6..38]
    body.push(32); // [38] session_id len
    body.extend_from_slice(session_id); // [39..71]
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &cs in &suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    body.push(1);
    body.push(0); // null compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);
    debug_assert_eq!(&hs[39..71], session_id);
    hs
}

fn push_ext(dst: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    dst.extend_from_slice(&ext_type.to_be_bytes());
    dst.extend_from_slice(&(data.len() as u16).to_be_bytes());
    dst.extend_from_slice(data);
}

#[derive(Default)]
struct ParsedServerHello {
    random: [u8; 32],
    cipher_suite: u16,
    selected_version: Option<u16>,
    key_share: Option<(u16, Vec<u8>)>,
    hrr_selected_group: Option<u16>,
    cookie: Option<Vec<u8>>,
    alpn: Option<Vec<u8>>,
    extended_master_secret: bool,
}

fn parse_server_hello(body: &[u8]) -> Result<ParsedServerHello> {
    if body.len() < 38 {
        bail!("ServerHello body too short");
    }
    let mut out = ParsedServerHello::default();
    out.random.copy_from_slice(&body[2..34]);
    let sid_len = body[34] as usize;
    let mut cur = 35 + sid_len;
    if cur + 3 > body.len() {
        bail!("ServerHello truncated at cipher_suite");
    }
    out.cipher_suite = u16::from_be_bytes([body[cur], body[cur + 1]]);
    cur += 3; // cipher_suite (2) + compression (1)
    if cur + 2 > body.len() {
        return Ok(out);
    }
    let ext_total = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
    cur += 2;
    let end = (cur + ext_total).min(body.len());
    while cur + 4 <= end {
        let etype = u16::from_be_bytes([body[cur], body[cur + 1]]);
        let elen = u16::from_be_bytes([body[cur + 2], body[cur + 3]]) as usize;
        cur += 4;
        if cur + elen > end {
            break;
        }
        let edata = &body[cur..cur + elen];
        cur += elen;
        match etype {
            0x002b if edata.len() >= 2 => {
                out.selected_version = Some(u16::from_be_bytes([edata[0], edata[1]]));
            }
            0x0033 if edata.len() == 2 => {
                out.hrr_selected_group = Some(u16::from_be_bytes([edata[0], edata[1]]));
            }
            0x0033 if edata.len() >= 4 => {
                let grp = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if edata.len() >= 4 + klen {
                    out.key_share = Some((grp, edata[4..4 + klen].to_vec()));
                }
            }
            0x002c if edata.len() >= 2 => {
                let clen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                if edata.len() >= 2 + clen {
                    out.cookie = Some(edata[2..2 + clen].to_vec());
                }
            }
            0x0010 if edata.len() >= 4 => {
                let plen = edata[2] as usize;
                if edata.len() >= 3 + plen {
                    out.alpn = Some(edata[3..3 + plen].to_vec());
                }
            }
            0x0017 => {
                out.extended_master_secret = true;
            }
            _ => {}
        }
    }
    Ok(out)
}

fn parse_encrypted_extensions_alpn(body: &[u8]) -> Result<Option<Vec<u8>>> {
    if body.len() < 2 {
        return Ok(None);
    }
    let total = u16::from_be_bytes([body[0], body[1]]) as usize;
    let mut cur = 2usize;
    let end = (2 + total).min(body.len());
    while cur + 4 <= end {
        let etype = u16::from_be_bytes([body[cur], body[cur + 1]]);
        let elen = u16::from_be_bytes([body[cur + 2], body[cur + 3]]) as usize;
        cur += 4;
        if cur + elen > end {
            break;
        }
        let edata = &body[cur..cur + elen];
        cur += elen;
        if etype == 0x0010 && edata.len() >= 4 {
            let plen = edata[2] as usize;
            if edata.len() >= 3 + plen {
                return Ok(Some(edata[3..3 + plen].to_vec()));
            }
        }
    }
    Ok(None)
}

fn parse_tls13_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    if body.len() < 4 {
        bail!("TLS 1.3 Certificate message too short");
    }
    let ctx_len = body[0] as usize;
    if body.len() < 1 + ctx_len + 3 {
        bail!("TLS 1.3 Certificate truncated");
    }
    let mut cur = 1 + ctx_len;
    let list_len =
        ((body[cur] as usize) << 16) | ((body[cur + 1] as usize) << 8) | (body[cur + 2] as usize);
    cur += 3;
    let end = (cur + list_len).min(body.len());
    let mut certs = Vec::new();
    while cur + 3 <= end {
        let clen = ((body[cur] as usize) << 16)
            | ((body[cur + 1] as usize) << 8)
            | (body[cur + 2] as usize);
        cur += 3;
        if cur + clen + 2 > end {
            bail!("TLS 1.3 Certificate entry truncated");
        }
        certs.push(body[cur..cur + clen].to_vec());
        cur += clen;
        let ext_len = u16::from_be_bytes([body[cur], body[cur + 1]]) as usize;
        cur += 2 + ext_len;
    }
    Ok(certs)
}

fn parse_tls12_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    if body.len() < 3 {
        bail!("TLS 1.2 Certificate message too short");
    }
    let list_len = ((body[0] as usize) << 16) | ((body[1] as usize) << 8) | (body[2] as usize);
    let mut cur = 3usize;
    let end = (3 + list_len).min(body.len());
    let mut certs = Vec::new();
    while cur + 3 <= end {
        let clen = ((body[cur] as usize) << 16)
            | ((body[cur + 1] as usize) << 8)
            | (body[cur + 2] as usize);
        cur += 3;
        if cur + clen > end {
            break;
        }
        certs.push(body[cur..cur + clen].to_vec());
        cur += clen;
    }
    Ok(certs)
}

/// Parses an X.509 DER certificate to extract `(spki_alg_oid, subject_public_key_bytes, cert_signature_bytes)`.
fn extract_x509_spki_and_sig(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (_, cert_seq) = read_der_tlv(cert_der, 0x30)?;
    // 1. tbsCertificate (SEQUENCE)
    let (after_tbs, tbs_body) = read_der_tlv_slice(cert_seq, 0x30)?;
    // 2. signatureAlgorithm (SEQUENCE)
    let (after_sig_alg, _) = read_der_tlv_slice(after_tbs, 0x30)?;
    // 3. signatureValue (BIT STRING 0x03)
    let (_, sig_bitstr) = read_der_tlv_slice(after_sig_alg, 0x03)?;
    if sig_bitstr.is_empty() || sig_bitstr[0] != 0 {
        bail!("invalid X.509 signatureValue BIT STRING");
    }
    let cert_sig = sig_bitstr[1..].to_vec();

    // Walk tbsCertificate fields:
    // [0] EXPLICIT version (optional tag 0xa0), serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    let mut rest = tbs_body;
    if !rest.is_empty() && rest[0] == 0xa0 {
        let (r, _) = read_der_any(rest)?;
        rest = r;
    }
    for _ in 0..5 {
        // serialNumber, signature, issuer, validity, subject
        let (r, _) = read_der_any(rest)?;
        rest = r;
    }
    let (_, spki_seq) = read_der_tlv_slice(rest, 0x30)?;
    let (after_alg, alg_seq) = read_der_tlv_slice(spki_seq, 0x30)?;
    let (_, oid_bytes) = read_der_tlv_slice(alg_seq, 0x06)?;
    let (_, pk_bitstr) = read_der_tlv_slice(after_alg, 0x03)?;
    if pk_bitstr.is_empty() || pk_bitstr[0] != 0 {
        bail!("invalid SPKI BIT STRING");
    }
    Ok((oid_bytes.to_vec(), pk_bitstr[1..].to_vec(), cert_sig))
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    read_der_tlv_slice(input, expected_tag)
}

fn read_der_tlv_slice(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    let (rest, tag, val) = read_der_raw(input)?;
    if tag != expected_tag {
        bail!("DER expected tag 0x{expected_tag:02x}, got 0x{tag:02x}");
    }
    Ok((rest, val))
}

fn read_der_any(input: &[u8]) -> Result<(&[u8], &[u8])> {
    let (rest, _, val) = read_der_raw(input)?;
    Ok((rest, val))
}

fn read_der_raw(input: &[u8]) -> Result<(&[u8], u8, &[u8])> {
    if input.len() < 2 {
        bail!("DER unexpected EOF");
    }
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, len) = if (b1 & 0x80) == 0 {
        (2usize, b1 as usize)
    } else {
        let nbytes = (b1 & 0x7f) as usize;
        if nbytes == 0 || nbytes > 4 || input.len() < 2 + nbytes {
            bail!("DER invalid length encoding");
        }
        let mut l = 0usize;
        for i in 0..nbytes {
            l = (l << 8) | (input[2 + i] as usize);
        }
        (2 + nbytes, l)
    };
    if input.len() < hdr_len + len {
        bail!("DER value exceeds buffer");
    }
    Ok((
        &input[hdr_len + len..],
        tag,
        &input[hdr_len..hdr_len + len],
    ))
}

/// Verifies Xray/sing-box Reality temporary Ed25519 X.509 certificate:
/// `cert.Signature == HMAC-SHA512(auth_key, ed25519_pubkey)`.
fn verify_reality_ed25519_hmac(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<bool> {
    let Ok((oid, pubkey, cert_sig)) = extract_x509_spki_and_sig(cert_der) else {
        return Ok(false);
    };
    // Ed25519 OID 1.3.101.112 => [0x2b, 0x65, 0x70]
    if oid != [0x2b, 0x65, 0x70] || pubkey.len() != 32 {
        return Ok(false);
    }
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).unwrap();
    mac.update(&pubkey);
    let expected = mac.finalize().into_bytes();
    Ok(constant_time_eq(&expected, &cert_sig))
}

fn verify_webpki_server_cert(raw_certs: &[Vec<u8>], server_name: &str) -> Result<()> {
    let end_der = CertificateDer::from(raw_certs[0].as_slice());
    let ee = webpki::EndEntityCert::try_from(&end_der)
        .map_err(|e| anyhow!("parse end-entity X.509 certificate: {e:?}"))?;
    let intermediates: Vec<CertificateDer<'_>> = raw_certs[1..]
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let now = UnixTime::now();
    let algs = webpki::ALL_VERIFICATION_ALGS;
    ee.verify_for_usage(
        algs,
        webpki_roots::TLS_SERVER_ROOTS,
        &intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|e| anyhow!("TLS certificate chain verification failed: {e:?}"))?;

    if !server_name.is_empty() {
        let sname = ServerName::try_from(server_name.to_string())
            .map_err(|_| anyhow!("invalid server_name '{server_name}'"))?;
        ee.verify_is_valid_for_subject_name(&sname)
            .map_err(|e| anyhow!("TLS certificate hostname mismatch for '{server_name}': {e:?}"))?;
    }
    Ok(())
}

fn verify_tls13_cert_verify(cert_der: &[u8], cv_body: &[u8], transcript_hash: &[u8]) -> Result<()> {
    if cv_body.len() < 4 {
        bail!("CertificateVerify body too short");
    }
    let scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
    if cv_body.len() < 4 + sig_len {
        bail!("CertificateVerify signature truncated");
    }
    let sig = &cv_body[4..4 + sig_len];

    let mut signed = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed.extend_from_slice(&[0x20u8; 64]);
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(transcript_hash);

    verify_x509_signature(cert_der, scheme, &signed, sig)
}

fn verify_x509_signature(
    cert_der: &[u8],
    scheme: u16,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let (_, pubkey, _) = extract_x509_spki_and_sig(cert_der)?;
    let alg: &'static dyn ring::signature::VerificationAlgorithm = match scheme {
        0x0807 => &ring::signature::ED25519,
        0x0403 => &ring::signature::ECDSA_P256_SHA256_ASN1,
        0x0503 => &ring::signature::ECDSA_P384_SHA384_ASN1,
        0x0804 => &ring::signature::RSA_PSS_2048_8192_SHA256,
        0x0805 => &ring::signature::RSA_PSS_2048_8192_SHA384,
        0x0806 => &ring::signature::RSA_PSS_2048_8192_SHA512,
        0x0401 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        0x0501 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
        0x0601 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
        other => bail!("unsupported TLS signature scheme 0x{other:04x}"),
    };
    ring::signature::UnparsedPublicKey::new(alg, &pubkey)
        .verify(message, signature)
        .map_err(|_| anyhow!("TLS CertificateVerify signature verification failed"))?;
    Ok(())
}

async fn write_plaintext_record<S: AsyncWrite + Unpin>(
    stream: &mut S,
    rtype: u8,
    legacy_ver: u16,
    payload: &[u8],
) -> Result<()> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(rtype);
    out.extend_from_slice(&legacy_ver.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_raw_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    raw_in: &mut BytesMut,
) -> Result<(u8, Vec<u8>)> {
    let (hdr, body) = read_raw_record_with_hdr(stream, raw_in).await?;
    Ok((hdr[0], body))
}

async fn read_raw_record_with_hdr<S: AsyncRead + Unpin>(
    stream: &mut S,
    raw_in: &mut BytesMut,
) -> Result<([u8; 5], Vec<u8>)> {
    while raw_in.len() < 5 {
        let n = stream.read_buf(raw_in).await?;
        if n == 0 {
            bail!("unexpected EOF reading TLS record header");
        }
    }
    let rlen = u16::from_be_bytes([raw_in[3], raw_in[4]]) as usize;
    if rlen > 18432 {
        bail!("TLS record length {rlen} exceeds maximum");
    }
    while raw_in.len() < 5 + rlen {
        let n = stream.read_buf(raw_in).await?;
        if n == 0 {
            bail!("unexpected EOF reading TLS record body");
        }
    }
    let rec = raw_in.split_to(5 + rlen);
    let hdr: [u8; 5] = rec[..5].try_into().unwrap();
    Ok((hdr, rec[5..].to_vec()))
}

fn hash_bytes(sha384: bool, data: &[u8]) -> Vec<u8> {
    if sha384 {
        Sha384::digest(data).to_vec()
    } else {
        Sha256::digest(data).to_vec()
    }
}

fn hkdf_extract(sha384: bool, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    hmac_sign(sha384, salt, ikm)
}

fn hkdf_expand_label(
    sha384: bool,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    length: usize,
) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len() + context.len());
    info.extend_from_slice(&(length as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    if sha384 {
        let hk = Hkdf::<Sha384>::from_prk(secret).unwrap();
        let mut out = vec![0u8; length];
        hk.expand(&info, &mut out).unwrap();
        out
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret).unwrap();
        let mut out = vec![0u8; length];
        hk.expand(&info, &mut out).unwrap();
        out
    }
}

fn hmac_sign(sha384: bool, key: &[u8], data: &[u8]) -> Vec<u8> {
    if sha384 {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }
}

fn tls12_prf(sha384: bool, secret: &[u8], label: &[u8], seed: &[u8], out_len: usize) -> Vec<u8> {
    let mut lseed = Vec::with_capacity(label.len() + seed.len());
    lseed.extend_from_slice(label);
    lseed.extend_from_slice(seed);

    let mut out = Vec::with_capacity(out_len + 48);
    let mut a = hmac_sign(sha384, secret, &lseed);
    while out.len() < out_len {
        let mut step_in = Vec::with_capacity(a.len() + lseed.len());
        step_in.extend_from_slice(&a);
        step_in.extend_from_slice(&lseed);
        out.extend_from_slice(&hmac_sign(sha384, secret, &step_in));
        a = hmac_sign(sha384, secret, &a);
    }
    out.truncate(out_len);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}
