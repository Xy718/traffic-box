pub mod reality;
pub mod vision;

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};

use anyhow::{anyhow, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, IpAddr as PkiIpAddr, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::client::TlsStream as RustlsStream;
use tokio_rustls::TlsConnector;

pub use reality::{
    connect_fingerprinted_tls, BrowserFingerprint, FingerprintedTlsStream, RealityOpts,
    UtlsConnectOptions,
};
pub use vision::VisionStream;

#[derive(Debug, Clone)]
#[derive(Default)]
pub struct TlsClientSettings {
    pub server_name: String,
    pub disable_sni: bool,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub utls_fingerprint: Option<BrowserFingerprint>,
    pub reality: Option<RealityOpts>,
}


#[allow(clippy::large_enum_variant)]
pub enum TlsConn<S> {
    Rustls(RustlsStream<S>),
    Utls(FingerprintedTlsStream<S>),
}

impl<S> TlsConn<S> {
    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        match self {
            Self::Rustls(r) => r.get_ref().1.alpn_protocol(),
            Self::Utls(u) => u.negotiated_alpn(),
        }
    }

    pub fn supports_direct_splice(&self) -> bool {
        matches!(self, Self::Utls(_))
    }

    pub fn switch_read_to_direct(&mut self, drained: &mut Vec<u8>) {
        if let Self::Utls(u) = self {
            u.switch_read_to_direct(drained);
        }
    }

    pub fn switch_write_to_direct(&mut self) {
        if let Self::Utls(u) = self {
            u.switch_write_to_direct();
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsConn<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(r) => Pin::new(r).poll_read(cx, buf),
            Self::Utls(u) => Pin::new(u).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsConn<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Rustls(r) => Pin::new(r).poll_write(cx, buf),
            Self::Utls(u) => Pin::new(u).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(r) => Pin::new(r).poll_flush(cx),
            Self::Utls(u) => Pin::new(u).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Rustls(r) => Pin::new(r).poll_shutdown(cx),
            Self::Utls(u) => Pin::new(u).poll_shutdown(cx),
        }
    }
}

/// Connects a TLS / uTLS / Reality session over any `AsyncRead + AsyncWrite` stream.
/// Note: when `for_vision` is true, always uses `FingerprintedTlsStream` so `xtls-rprx-vision`
/// can execute zero-copy `commandPaddingDirect` (`cmd = 2`) raw TCP splicing!
pub async fn connect_tls<S>(
    stream: S,
    settings: &TlsClientSettings,
    for_vision: bool,
) -> Result<TlsConn<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if settings.reality.is_some() || settings.utls_fingerprint.is_some() || for_vision {
        let uopts = UtlsConnectOptions {
            server_name: settings.server_name.clone(),
            disable_sni: settings.disable_sni,
            insecure: settings.insecure,
            alpn: settings.alpn.clone(),
            fingerprint: settings
                .utls_fingerprint
                .unwrap_or(BrowserFingerprint::Chrome),
            reality: settings.reality.clone(),
        };
        let ustream = connect_fingerprinted_tls(stream, &uopts).await?;
        return Ok(TlsConn::Utls(ustream));
    }

    let cfg = build_rustls_client_config_arc(settings);
    let connector = TlsConnector::from(cfg);
    let sname = parse_server_name(&settings.server_name)?;
    let rstream = connector.connect(sname, stream).await?;
    Ok(TlsConn::Rustls(rstream))
}

#[allow(deprecated)]
fn shared_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())))
}

fn shared_webpki_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

pub fn build_rustls_client_config_arc(settings: &TlsClientSettings) -> Arc<ClientConfig> {
    // Fast-path cached Arc<ClientConfig> for the overwhelmingly common standard cases
    if !settings.insecure && !settings.disable_sni {
        if settings.alpn.is_empty() {
            static DEFAULT_NO_ALPN: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            return Arc::clone(DEFAULT_NO_ALPN.get_or_init(|| {
                Arc::new(build_rustls_client_config(settings))
            }));
        }
        if settings.alpn.len() == 1 && settings.alpn[0] == "http/1.1" {
            static DEFAULT_HTTP11: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            return Arc::clone(DEFAULT_HTTP11.get_or_init(|| {
                Arc::new(build_rustls_client_config(settings))
            }));
        }
        if settings.alpn.len() == 1 && settings.alpn[0] == "h2" {
            static DEFAULT_H2: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            return Arc::clone(DEFAULT_H2.get_or_init(|| {
                Arc::new(build_rustls_client_config(settings))
            }));
        }
    }
    Arc::new(build_rustls_client_config(settings))
}

#[allow(deprecated)]
pub fn build_rustls_client_config(settings: &TlsClientSettings) -> ClientConfig {
    let provider = shared_ring_provider();
    let mut cfg = if settings.insecure {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            .with_no_client_auth()
    } else {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(shared_webpki_roots())
            .with_no_client_auth()
    };
    cfg.enable_sni = !settings.disable_sni;
    cfg.alpn_protocols = settings.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    cfg
}

pub fn parse_server_name(s: &str) -> Result<ServerName<'static>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(ServerName::IpAddress(PkiIpAddr::from(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(PkiIpAddr::from(ip)));
    }
    ServerName::try_from(trimmed.to_string())
        .map_err(|_| anyhow!("invalid TLS server_name '{trimmed}'"))
}

#[derive(Debug)]
pub struct InsecureCertVerifier;

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}
