use std::fs;
use std::net::{SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde_json::{json, Value};
use tb_config::KernelConfig;
use tb_outbound::TargetAddr;
use tb_srs::CompiledRuleSet;
use tb_utls::{connect_tls, TlsClientSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use traffic_box::RunningKernel;

fn locate_sing_box_oracle() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("SING_BOX_ORACLE_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    let candidates = [
        "/Applications/MyHomeIP.app/Contents/MacOS/sing-box",
        "/opt/homebrew/bin/sing-box",
        "/usr/local/bin/sing-box",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(out) = Command::new("which").arg("sing-box").output() {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(PathBuf::from(s));
            }
        }
    }
    None
}

fn free_tcp_port() -> u16 {
    let ln = StdTcpListener::bind("127.0.0.1:0").unwrap();
    ln.local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
    let s = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

struct SingBoxGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for SingBoxGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

async fn spawn_sing_box_server(
    sb_bin: &Path,
    cfg_json: Value,
    wait_tcp_ports: &[u16],
) -> SingBoxGuard {
    let dir = std::env::temp_dir().join(format!("tb-oracle-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("server.json");
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();

    let check = Command::new(sb_bin)
        .args(["--disable-color", "check", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("run sing-box check");
    assert!(
        check.status.success(),
        "sing-box server config invalid: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    let child = Command::new(sb_bin)
        .args(["--disable-color", "run", "-c"])
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sing-box oracle server");

    for &port in wait_tcp_ports {
        let mut ready = false;
        for _ in 0..60 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "sing-box oracle TCP port {port} did not become ready");
    }
    if wait_tcp_ports.is_empty() {
        // UDP-only server (QUIC Hysteria2 / TUIC): give sing-box 300ms to bind UDP listener
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    SingBoxGuard { child, dir }
}

fn generate_tls_keypair_pem(sb_bin: &Path, sni: &str) -> (String, String) {
    let out = Command::new(sb_bin)
        .args(["generate", "tls-keypair", sni, "--months", "1"])
        .output()
        .expect("sing-box generate tls-keypair");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let cert_idx = text
        .find("-----BEGIN CERTIFICATE-----")
        .expect("find cert PEM");
    let key_pem = text[..cert_idx].trim().to_string();
    let cert_pem = text[cert_idx..].trim().to_string();
    (key_pem, cert_pem)
}

fn generate_reality_keypair(sb_bin: &Path) -> (String, String) {
    let out = Command::new(sb_bin)
        .args(["generate", "reality-keypair"])
        .output()
        .expect("sing-box generate reality-keypair");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let mut priv_k = String::new();
    let mut pub_k = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("PrivateKey:") {
            priv_k = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PublicKey:") {
            pub_k = v.trim().to_string();
        }
    }
    assert!(!priv_k.is_empty() && !pub_k.is_empty());
    (priv_k, pub_k)
}

/// Spawns a local HTTP echo server returning `"PONG:<tag>:<path>"` and a local UDP echo server.
async fn spawn_local_echo_targets() -> (u16, u16) {
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_ln.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let body = format!("ORACLE_OK:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp_sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let mut reply = b"UDP_ECHO:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_sock.send_to(&reply, peer).await;
        }
    });

    (tcp_port, udp_port)
}

/// Spawns a real TLS 1.3 HTTPS server in Rust (acts BOTH as Reality handshake dest AND inner TLS 1.3 target for Vision!).
async fn spawn_local_tls13_https_server(key_pem: &str, cert_pem: &str) -> u16 {
    let cert_der = parse_pem_block(cert_pem, "CERTIFICATE");
    let key_der = parse_pem_block(key_pem, "PRIVATE KEY");

    let certs = vec![rustls_pki_types::CertificateDer::from(cert_der)];
    let priv_key = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(key_der),
    );

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = ln.accept().await {
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = vec![0u8; 4096];
                    if let Ok(n) = tls.read(&mut buf).await {
                        if n > 0 {
                            let req = String::from_utf8_lossy(&buf[..n]);
                            let path = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("/");
                            let body = format!("TLS13_VISION_OK:{path}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });
        }
    });

    port
}

fn parse_pem_block(pem: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let s = pem.find(&begin).unwrap() + begin.len();
    let e = pem[s..].find(&end).unwrap() + s;
    let b64: String = pem[s..e].chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD.decode(b64).unwrap()
}

/// Sends an HTTP GET through `traffic-box`'s mixed proxy port via SOCKS5 CONNECT and verifies body!
async fn verify_http_over_socks5(mixed_port: u16, target_port: u16, tag_path: &str) {
    let mut s = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut mr = [0u8; 2];
    s.read_exact(&mut mr).await.unwrap();
    assert_eq!(mr, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00];
    TargetAddr::new("127.0.0.1", target_port)
        .encode_socks5(&mut req)
        .unwrap();
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    let http_get = format!(
        "GET {tag_path} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(http_get.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    let expected = format!("ORACLE_OK:{tag_path}");
    assert!(
        text.contains(&expected),
        "expected '{expected}' in response, got: {text}"
    );
}

/// Sends a UDP datagram through `traffic-box`'s SOCKS5 UDP ASSOCIATE and verifies round-trip!
async fn verify_udp_over_socks5(mixed_port: u16, udp_target_port: u16, msg: &[u8]) {
    let mut ctrl = TcpStream::connect(("127.0.0.1", mixed_port)).await.unwrap();
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut mr = [0u8; 2];
    ctrl.read_exact(&mut mr).await.unwrap();

    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut hdr = [0u8; 10];
    ctrl.read_exact(&mut hdr).await.unwrap();
    assert_eq!(hdr[1], 0x00);
    let relay_port = u16::from_be_bytes([hdr[8], hdr[9]]);

    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut pkt = vec![0x00, 0x00, 0x00];
    TargetAddr::new("127.0.0.1", udp_target_port)
        .encode_socks5(&mut pkt)
        .unwrap();
    pkt.extend_from_slice(msg);
    udp.send_to(&pkt, SocketAddr::from(([127, 0, 0, 1], relay_port)))
        .await
        .unwrap();

    let mut rbuf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), udp.recv_from(&mut rbuf))
        .await
        .expect("UDP echo timeout")
        .unwrap();
    let (_, hlen) = TargetAddr::decode_socks5_from_slice(&rbuf[3..n]).unwrap();
    let body = &rbuf[3 + hlen..n];
    let mut expected = b"UDP_ECHO:".to_vec();
    expected.extend_from_slice(msg);
    assert_eq!(body, expected.as_slice());
}

// ============================================================================
// TEST 1: `.srs` Binary Rule-Set Compilation, Matching & Decompile Parity
// ============================================================================
#[tokio::test]
async fn oracle_srs_binary_compile_match_and_decompile() {
    let Some(sb_bin) = locate_sing_box_oracle() else {
        return;
    };
    let dir = std::env::temp_dir().join(format!("tb-srs-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let src_json = dir.join("rules.json");
    let srs_file = dir.join("rules.srs");

    fs::write(
        &src_json,
        serde_json::to_string_pretty(&json!({
            "version": 1,
            "rules": [{
                "domain": ["exact.example.org"],
                "domain_suffix": ["cn", "douyin.com"],
                "domain_keyword": ["bytedance"],
                "ip_cidr": ["223.5.5.0/24", "10.0.0.0/8"]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let st = Command::new(&sb_bin)
        .args(["rule-set", "compile"])
        .arg(&src_json)
        .arg("-o")
        .arg(&srs_file)
        .status()
        .unwrap();
    assert!(st.success());

    let compiled = CompiledRuleSet::from_file(&srs_file).unwrap();
    assert!(compiled.matches_domain("exact.example.org"));
    assert!(compiled.matches_domain("api.douyin.com"));
    assert!(compiled.matches_domain("gov.cn"));
    assert!(compiled.matches_domain("cdn-bytedance-static.net"));
    assert!(!compiled.matches_domain("anthropic.com"));
    assert!(compiled.matches_ip("223.5.5.5".parse().unwrap()));
    assert!(compiled.matches_ip("10.20.30.40".parse().unwrap()));
    assert!(!compiled.matches_ip("1.1.1.1".parse().unwrap()));

    let decompiled = compiled.decompile();
    assert_eq!(decompiled.rules.len(), 1);
    assert!(decompiled.rules[0]
        .domain_suffix
        .iter()
        .any(|s| s.trim_start_matches('.') == "douyin.com"));
    assert!(decompiled.rules[0]
        .ip_cidr
        .contains(&"223.5.5.0/24".to_string()));

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2: Stage 3 Two-Hop `detour` Chain + Primary-Sticky Failover + Strict Kill Switch
// ============================================================================
#[tokio::test]
async fn oracle_two_hop_residential_chain_failover_and_strict_killswitch() {
    let Some(sb_bin) = locate_sing_box_oracle() else {
        return;
    };
    let (echo_tcp, _) = spawn_local_echo_targets().await;

    let transit_port = free_tcp_port();
    let res_primary_port = free_tcp_port();
    let res_backup_port = free_tcp_port();

    let mut ss_key_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ss_key_bytes);
    let ss2022_key = STANDARD.encode(ss_key_bytes);

    // Hop 1: Transit Shadowsocks-2022 server
    let _transit = spawn_sing_box_server(
        &sb_bin,
        json!({
            "inbounds": [{
                "type": "shadowsocks",
                "tag": "ss-in",
                "listen": "127.0.0.1",
                "listen_port": transit_port,
                "method": "2022-blake3-aes-256-gcm",
                "password": ss2022_key
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        &[transit_port],
    )
    .await;

    // Hop 2A: Primary Residential SOCKS5 server (with user/pass auth)
    let mut primary_srv = Some(
        spawn_sing_box_server(
            &sb_bin,
            json!({
                "inbounds": [{
                    "type": "socks",
                    "tag": "res-1",
                    "listen": "127.0.0.1",
                    "listen_port": res_primary_port,
                    "users": [{"username": "resuser1", "password": "respass1"}]
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }),
            &[res_primary_port],
        )
        .await,
    );

    // Hop 2B: Backup Residential HTTP CONNECT server (with Basic Auth)
    let mut backup_srv = Some(
        spawn_sing_box_server(
            &sb_bin,
            json!({
                "inbounds": [{
                    "type": "http",
                    "tag": "res-2",
                    "listen": "127.0.0.1",
                    "listen_port": res_backup_port,
                    "users": [{"username": "resuser2", "password": "respass2"}]
                }],
                "outbounds": [{"type": "direct", "tag": "direct"}]
            }),
            &[res_backup_port],
        )
        .await,
    );

    let tb_mixed_port = free_tcp_port();
    let tb_cfg = KernelConfig::from_json_str(
        &json!({
            "inbounds": [{
                "type": "mixed",
                "tag": "in-system",
                "listen": "127.0.0.1",
                "listen_port": tb_mixed_port
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct-nic"},
                {
                    "type": "shadowsocks",
                    "tag": "transit-ss2022",
                    "server": "127.0.0.1",
                    "server_port": transit_port,
                    "method": "2022-blake3-aes-256-gcm",
                    "password": ss2022_key
                },
                {
                    "type": "socks",
                    "tag": "res-primary",
                    "server": "127.0.0.1",
                    "server_port": res_primary_port,
                    "username": "resuser1",
                    "password": "respass1",
                    "detour": "transit-ss2022"
                },
                {
                    "type": "http",
                    "tag": "res-backup",
                    "server": "127.0.0.1",
                    "server_port": res_backup_port,
                    "username": "resuser2",
                    "password": "respass2",
                    "detour": "transit-ss2022"
                },
                {
                    "type": "selector",
                    "tag": "out-ser-claude",
                    "outbounds": ["res-primary", "res-backup"],
                    "default": "res-primary"
                }
            ],
            "route": {
                "final": "out-ser-claude"
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut kernel = RunningKernel::start(tb_cfg).await.unwrap();

    // 1. Primary 2-hop chain (`in-system -> transit-ss2022 -> res-primary -> echo_tcp`) succeeds!
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/two-hop-primary").await;

    // 2. Kill primary residential exit -> seamlessly fails over to `res-backup` (HTTP CONNECT over SS-2022)!
    drop(primary_srv.take());
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/two-hop-backup-failover").await;

    // 3. Kill backup residential exit too -> Strict Kill Switch MUST reject traffic (ZERO direct leak)!
    drop(backup_srv.take());
    let mut s = TcpStream::connect(("127.0.0.1", tb_mixed_port)).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut mr = [0u8; 2];
    s.read_exact(&mut mr).await.unwrap();
    let mut req = vec![0x05, 0x01, 0x00];
    TargetAddr::new("127.0.0.1", echo_tcp)
        .encode_socks5(&mut req)
        .unwrap();
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    s.write_all(b"GET /must-not-leak HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut leaked = Vec::new();
    let _ = s.read_to_end(&mut leaked).await;
    assert!(
        leaked.is_empty(),
        "Kill switch violated! Received unexpected response: {}",
        String::from_utf8_lossy(&leaked)
    );

    kernel.shutdown();
}

// ============================================================================
// TEST 3: All Encrypted TCP/TLS/uTLS/WS Protocols Against Live `sing-box` Server
//   - Shadowsocks Classic AEAD (`chacha20-ietf-poly1305`) TCP + UDP
//   - Shadowsocks-2022 (`2022-blake3-chacha20-poly1305`) TCP + UDP
//   - Trojan over `tb-utls` (`chrome` fingerprint) + WebSocket
//   - VMess AEAD (`aes-128-gcm` & `chacha20-poly1305`) + WebSocket
//   - VLESS + Reality + `xtls-rprx-vision` (including inner TLS 1.3 direct splice!)
//   - AnyTLS over `tb-utls` (`safari` fingerprint) with multiplexed streams
// ============================================================================
#[tokio::test]
async fn oracle_all_tcp_tls_reality_vision_anytls_protocols() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let Some(sb_bin) = locate_sing_box_oracle() else {
        return;
    };
    let (echo_tcp, echo_udp) = spawn_local_echo_targets().await;
    let (key_pem, cert_pem) = generate_tls_keypair_pem(&sb_bin, "example.com");
    let tls13_target_port = spawn_local_tls13_https_server(&key_pem, &cert_pem).await;
    let (reality_priv, reality_pub) = generate_reality_keypair(&sb_bin);

    let dir = std::env::temp_dir().join(format!("tb-certs-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("srv.key");
    let cert_file = dir.join("srv.crt");
    fs::write(&key_file, &key_pem).unwrap();
    fs::write(&cert_file, &cert_pem).unwrap();

    let ss_classic_port = free_tcp_port();
    let ss_2022_port = free_tcp_port();
    let trojan_ws_port = free_tcp_port();
    let vmess_ws_port = free_tcp_port();
    let vless_reality_port = free_tcp_port();
    let anytls_port = free_tcp_port();

    let mut ss2022_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ss2022_raw);
    let ss2022_key = STANDARD.encode(ss2022_raw);
    let vmess_uuid = uuid::Uuid::new_v4().to_string();
    let vless_uuid = uuid::Uuid::new_v4().to_string();

    let _sb = spawn_sing_box_server(
        &sb_bin,
        json!({
            "log": {"level": "debug"},
            "inbounds": [
                {
                    "type": "shadowsocks",
                    "tag": "in-ss-classic",
                    "listen": "127.0.0.1",
                    "listen_port": ss_classic_port,
                    "method": "chacha20-ietf-poly1305",
                    "password": "classic-ss-password"
                },
                {
                    "type": "shadowsocks",
                    "tag": "in-ss-2022",
                    "listen": "127.0.0.1",
                    "listen_port": ss_2022_port,
                    "method": "2022-blake3-chacha20-poly1305",
                    "password": ss2022_key
                },
                {
                    "type": "trojan",
                    "tag": "in-trojan-ws",
                    "listen": "127.0.0.1",
                    "listen_port": trojan_ws_port,
                    "users": [{"password": "trojan-secret-pw"}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "certificate_path": cert_file,
                        "key_path": key_file
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/trojan-ws"
                    }
                },
                {
                    "type": "vmess",
                    "tag": "in-vmess-ws",
                    "listen": "127.0.0.1",
                    "listen_port": vmess_ws_port,
                    "users": [{"uuid": vmess_uuid, "alterId": 0}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "certificate_path": cert_file,
                        "key_path": key_file
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/vmess-ws"
                    }
                },
                {
                    "type": "vless",
                    "tag": "in-vless-reality",
                    "listen": "127.0.0.1",
                    "listen_port": vless_reality_port,
                    "users": [{"uuid": vless_uuid, "flow": "xtls-rprx-vision"}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "reality": {
                            "enabled": true,
                            "handshake": {
                                "server": "127.0.0.1",
                                "server_port": tls13_target_port
                            },
                            "private_key": reality_priv,
                            "short_id": ["0102030405060708"]
                        }
                    }
                },
                {
                    "type": "anytls",
                    "tag": "in-anytls",
                    "listen": "127.0.0.1",
                    "listen_port": anytls_port,
                    "users": [{"password": "anytls-secret-pw"}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "certificate_path": cert_file,
                        "key_path": key_file
                    }
                }
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        &[
            ss_classic_port,
            ss_2022_port,
            trojan_ws_port,
            vmess_ws_port,
            vless_reality_port,
            anytls_port,
        ],
    )
    .await;

    let tb_mixed_port = free_tcp_port();
    let tb_api_port = free_tcp_port();
    let tb_cfg = KernelConfig::from_json_str(
        &json!({
            "inbounds": [{
                "type": "mixed",
                "tag": "in-system",
                "listen": "127.0.0.1",
                "listen_port": tb_mixed_port
            }],
            "outbounds": [
                {
                    "type": "shadowsocks",
                    "tag": "node-ss-classic",
                    "server": "127.0.0.1",
                    "server_port": ss_classic_port,
                    "method": "chacha20-ietf-poly1305",
                    "password": "classic-ss-password"
                },
                {
                    "type": "shadowsocks",
                    "tag": "node-ss-2022",
                    "server": "127.0.0.1",
                    "server_port": ss_2022_port,
                    "method": "2022-blake3-chacha20-poly1305",
                    "password": ss2022_key
                },
                {
                    "type": "trojan",
                    "tag": "node-trojan-ws",
                    "server": "127.0.0.1",
                    "server_port": trojan_ws_port,
                    "password": "trojan-secret-pw",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "insecure": true,
                        "utls": {"enabled": true, "fingerprint": "chrome"}
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/trojan-ws?ed=2048"
                    }
                },
                {
                    "type": "vmess",
                    "tag": "node-vmess-ws",
                    "server": "127.0.0.1",
                    "server_port": vmess_ws_port,
                    "uuid": vmess_uuid,
                    "security": "aes-128-gcm",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "insecure": true,
                        "utls": {"enabled": true, "fingerprint": "firefox"}
                    },
                    "transport": {
                        "type": "ws",
                        "path": "/vmess-ws"
                    }
                },
                {
                    "type": "vless",
                    "tag": "node-vless-reality",
                    "server": "127.0.0.1",
                    "server_port": vless_reality_port,
                    "uuid": vless_uuid,
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "utls": {"enabled": true, "fingerprint": "edge"},
                        "reality": {
                            "enabled": true,
                            "public_key": reality_pub,
                            "short_id": "0102030405060708"
                        }
                    }
                },
                {
                    "type": "anytls",
                    "tag": "node-anytls",
                    "server": "127.0.0.1",
                    "server_port": anytls_port,
                    "password": "anytls-secret-pw",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "insecure": true,
                        "utls": {"enabled": true, "fingerprint": "safari"}
                    }
                },
                {
                    "type": "selector",
                    "tag": "clash-select",
                    "outbounds": [
                        "node-ss-classic",
                        "node-ss-2022",
                        "node-trojan-ws",
                        "node-vmess-ws",
                        "node-vless-reality",
                        "node-anytls"
                    ],
                    "default": "node-ss-classic"
                }
            ],
            "route": {
                "final": "clash-select"
            },
            "experimental": {
                "clash_api": {
                    "external_controller": format!("127.0.0.1:{tb_api_port}"),
                    "secret": "test-secret"
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut kernel = RunningKernel::start(tb_cfg).await.unwrap();

    // 1. Shadowsocks Classic AEAD (TCP + UDP)
    kernel
        .outbounds
        .select_outbound("clash-select", "node-ss-classic")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/ss-classic").await;
    verify_udp_over_socks5(tb_mixed_port, echo_udp, b"ss-classic-udp").await;

    // 2. Shadowsocks 2022 BLAKE3 (TCP + UDP)
    kernel
        .outbounds
        .select_outbound("clash-select", "node-ss-2022")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/ss-2022").await;
    verify_udp_over_socks5(tb_mixed_port, echo_udp, b"ss-2022-udp").await;

    // 3. Trojan + uTLS (Chrome) + WebSocket
    kernel
        .outbounds
        .select_outbound("clash-select", "node-trojan-ws")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/trojan-utls-ws").await;

    // 4. VMess AEAD + uTLS (Firefox) + WebSocket
    kernel
        .outbounds
        .select_outbound("clash-select", "node-vmess-ws")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/vmess-aead-ws").await;

    // 5. VLESS + Reality + xtls-rprx-vision (both plain HTTP AND inner TLS 1.3 HTTPS triggering Vision `cmd = 2` direct splice!)
    kernel
        .outbounds
        .select_outbound("clash-select", "node-vless-reality")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/vless-reality-plain").await;

    // Inner TLS 1.3 HTTPS over VLESS+Reality+Vision -> exercises `CMD_PADDING_DIRECT` zero-copy splice!
    {
        let (tunnel, _) = kernel
            .outbounds
            .dial_tcp_with_chain(
                "node-vless-reality",
                &TargetAddr::new("127.0.0.1", tls13_target_port),
            )
            .await
            .expect("dial VLESS Reality Vision tunnel");
        let inner_tls_cfg = TlsClientSettings {
            server_name: "example.com".to_string(),
            insecure: true,
            alpn: vec!["http/1.1".to_string()],
            ..Default::default()
        };
        let mut inner_tls = connect_tls(tunnel, &inner_tls_cfg, false)
            .await
            .expect("inner TLS 1.3 handshake over VLESS Reality Vision");
        inner_tls
            .write_all(b"GET /vision-direct-splice HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        inner_tls.flush().await.unwrap();
        let mut resp = Vec::new();
        inner_tls.read_to_end(&mut resp).await.unwrap();
        let body = String::from_utf8_lossy(&resp);
        assert!(
            body.contains("TLS13_VISION_OK:/vision-direct-splice"),
            "Vision inner TLS 1.3 failed: {body}"
        );
    }

    // 6. AnyTLS + uTLS (Safari) multiplexed streams (run 3 sequential/multiplexed streams on the same AnyTLS session!)
    kernel
        .outbounds
        .select_outbound("clash-select", "node-anytls")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/anytls-stream-1").await;
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/anytls-stream-2").await;
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/anytls-stream-3").await;

    // 7. Verify Clash REST API `/version`, `/proxies`, `/connections` RSS memory > 0
    {
        let mut api_sock = TcpStream::connect(("127.0.0.1", tb_api_port)).await.unwrap();
        api_sock
            .write_all(
                format!(
                    "GET /connections HTTP/1.1\r\nHost: 127.0.0.1:{tb_api_port}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut raw = Vec::new();
        api_sock.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let json_body = text.split("\r\n\r\n").nth(1).unwrap();
        let parsed: Value = serde_json::from_str(json_body).unwrap();
        let rss = parsed["memory"].as_u64().unwrap_or(0);
        assert!(rss > 0, "expected live RSS memory > 0, got {parsed}");
    }

    kernel.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4: QUIC Protocols (`Hysteria2` + Salamander & `TUIC v5`) TCP + UDP
// ============================================================================
#[tokio::test]
async fn oracle_quic_hysteria2_salamander_and_tuic_v5_tcp_and_udp() {
    let Some(sb_bin) = locate_sing_box_oracle() else {
        return;
    };
    let (echo_tcp, echo_udp) = spawn_local_echo_targets().await;
    let (key_pem, cert_pem) = generate_tls_keypair_pem(&sb_bin, "example.com");

    let dir = std::env::temp_dir().join(format!("tb-quic-certs-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("quic.key");
    let cert_file = dir.join("quic.crt");
    fs::write(&key_file, &key_pem).unwrap();
    fs::write(&cert_file, &cert_pem).unwrap();

    let hy2_port = free_udp_port();
    let tuic_port = free_udp_port();
    let tuic_uuid = uuid::Uuid::new_v4().to_string();

    let _sb = spawn_sing_box_server(
        &sb_bin,
        json!({
            "log": {"level": "debug"},
            "inbounds": [
                {
                    "type": "hysteria2",
                    "tag": "in-hy2",
                    "listen": "127.0.0.1",
                    "listen_port": hy2_port,
                    "up_mbps": 100,
                    "down_mbps": 100,
                    "obfs": {
                        "type": "salamander",
                        "password": "salamander-obfs-key"
                    },
                    "users": [{"password": "hy2-auth-password"}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "alpn": ["h3"],
                        "certificate_path": cert_file,
                        "key_path": key_file
                    }
                },
                {
                    "type": "tuic",
                    "tag": "in-tuic",
                    "listen": "127.0.0.1",
                    "listen_port": tuic_port,
                    "congestion_control": "bbr",
                    "users": [{"uuid": tuic_uuid, "password": "tuic-v5-password"}],
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "alpn": ["h3"],
                        "certificate_path": cert_file,
                        "key_path": key_file
                    }
                }
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        &[],
    )
    .await;

    let tb_mixed_port = free_tcp_port();
    let tb_cfg = KernelConfig::from_json_str(
        &json!({
            "inbounds": [{
                "type": "mixed",
                "tag": "in-system",
                "listen": "127.0.0.1",
                "listen_port": tb_mixed_port
            }],
            "outbounds": [
                {
                    "type": "hysteria2",
                    "tag": "node-hy2",
                    "server": "127.0.0.1",
                    "server_port": hy2_port,
                    "up_mbps": 100,
                    "down_mbps": 100,
                    "password": "hy2-auth-password",
                    "obfs": {
                        "type": "salamander",
                        "password": "salamander-obfs-key"
                    },
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "insecure": true,
                        "alpn": ["h3"]
                    }
                },
                {
                    "type": "tuic",
                    "tag": "node-tuic",
                    "server": "127.0.0.1",
                    "server_port": tuic_port,
                    "uuid": tuic_uuid,
                    "password": "tuic-v5-password",
                    "congestion_control": "bbr",
                    "udp_relay_mode": "native",
                    "tls": {
                        "enabled": true,
                        "server_name": "example.com",
                        "insecure": true,
                        "alpn": ["h3"]
                    }
                },
                {
                    "type": "selector",
                    "tag": "quic-select",
                    "outbounds": ["node-hy2", "node-tuic"],
                    "default": "node-hy2"
                }
            ],
            "route": {
                "final": "quic-select"
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut kernel = RunningKernel::start(tb_cfg).await.unwrap();

    // 1. Hysteria2 + Salamander (HTTP/3 /auth 233 + TCP + QUIC Datagram UDP!)
    kernel
        .outbounds
        .select_outbound("quic-select", "node-hy2")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/hysteria2-salamander-tcp").await;
    verify_udp_over_socks5(tb_mixed_port, echo_udp, b"hysteria2-datagram-udp").await;

    // 2. TUIC v5 (TLS 1.3 Keying Material Exporter Authenticate + Connect TCP + Packet UDP!)
    kernel
        .outbounds
        .select_outbound("quic-select", "node-tuic")
        .unwrap();
    verify_http_over_socks5(tb_mixed_port, echo_tcp, "/tuic-v5-tcp").await;
    verify_udp_over_socks5(tb_mixed_port, echo_udp, b"tuic-v5-datagram-udp").await;

    kernel.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 5: Fake-IP DNS Hijack (`198.18.0.0/15`), Domain Restoration, Auth Probe & Route Simulator
// ============================================================================
#[tokio::test]
async fn oracle_fakeip_dns_restoration_auth_probe_and_simulator() {
    let Some(sb_bin) = locate_sing_box_oracle() else {
        return;
    };
    let (echo_tcp, _) = spawn_local_echo_targets().await;
    let socks_srv_port = free_tcp_port();

    let _sb = spawn_sing_box_server(
        &sb_bin,
        json!({
            "log": {"level": "debug"},
            "inbounds": [{
                "type": "socks",
                "tag": "in-socks",
                "listen": "127.0.0.1",
                "listen_port": socks_srv_port
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}]
        }),
        &[socks_srv_port],
    )
    .await;

    let tb_probe_port = free_tcp_port();
    let tb_cfg = KernelConfig::from_json_str(
        &json!({
            "dns": {
                "servers": [
                    {"type": "fakeip", "tag": "dns-fakeip", "inet4_range": "198.18.0.0/15"},
                    {"type": "local", "tag": "dns-local"}
                ],
                "rules": [
                    {"domain_suffix": ["claude.ai"], "server": "dns-fakeip"}
                ],
                "final": "dns-local"
            },
            "inbounds": [{
                "type": "socks",
                "tag": "in-delay-probe",
                "listen": "127.0.0.1",
                "listen_port": tb_probe_port,
                "users": [{"username": "probe-node-1", "password": "pw1"}]
            }],
            "outbounds": [
                {"type": "direct", "tag": "direct-nic"},
                {
                    "type": "socks",
                    "tag": "proxy-node-1",
                    "server": "127.0.0.1",
                    "server_port": socks_srv_port
                },
                {"type": "block", "tag": "block-out"}
            ],
            "route": {
                "rules": [
                    {"inbound": ["in-delay-probe"], "auth_user": ["probe-node-1"], "outbound": "proxy-node-1"},
                    {"domain_suffix": ["claude.ai"], "outbound": "proxy-node-1"},
                    {"domain_suffix": ["ads.invalid"], "action": "reject"}
                ],
                "final": "direct-nic"
            }
        })
        .to_string(),
    )
    .unwrap();

    let mut kernel = RunningKernel::start(tb_cfg).await.unwrap();

    // 1. Query DNS for `api.claude.ai` -> receives `198.18.x.y` Fake-IP -> reverse lookup restores `api.claude.ai` -> simulator routes to `proxy-node-1`!
    let wire_q = tb_dns::build_dns_query("api.claude.ai", tb_dns::QTYPE_A);
    let wire_r = kernel
        .dns
        .exchange_wire_query(&wire_q, &tb_dns::DnsQueryMeta::default())
        .await
        .unwrap();
    let ips = tb_dns::parse_dns_answer_ips(&wire_r, tb_dns::QTYPE_A).unwrap();
    assert_eq!(ips.len(), 1);
    let fake_ip = ips[0];
    assert!(kernel.dns.fakeip.is_fake_ip(fake_ip));

    let sim = kernel
        .router
        .simulate(tb_router::RouteContext {
            inbound_tag: "tun-in".into(),
            network: "tcp".into(),
            dest_host: fake_ip.to_string(),
            dest_ip: Some(fake_ip),
            dest_port: 443,
            ..Default::default()
        })
        .await;
    assert_eq!(sim.effective_host, "api.claude.ai");
    assert_eq!(sim.final_outbound, "proxy-node-1");

    // 2. Authenticated `in-delay-probe` SOCKS5 inbound routes via `auth_user` rule!
    let mut s = TcpStream::connect(("127.0.0.1", tb_probe_port)).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut mr = [0u8; 2];
    s.read_exact(&mut mr).await.unwrap();
    assert_eq!(mr, [0x05, 0x02]);
    let uname = b"probe-node-1";
    let upass = b"pw1";
    let mut auth = vec![0x01, uname.len() as u8];
    auth.extend_from_slice(uname);
    auth.push(upass.len() as u8);
    auth.extend_from_slice(upass);
    s.write_all(&auth).await.unwrap();
    let mut ar = [0u8; 2];
    s.read_exact(&mut ar).await.unwrap();
    assert_eq!(ar, [0x01, 0x00]);

    let mut creq = vec![0x05, 0x01, 0x00];
    TargetAddr::new("127.0.0.1", echo_tcp)
        .encode_socks5(&mut creq)
        .unwrap();
    s.write_all(&creq).await.unwrap();
    let mut crep = [0u8; 10];
    s.read_exact(&mut crep).await.unwrap();
    s.write_all(b"GET /auth-probe-ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).contains("ORACLE_OK:/auth-probe-ok"));

    kernel.shutdown();
}
