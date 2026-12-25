# traffic-box

High-performance, low-memory pure-Rust client proxy, process-aware routing, and userspace TUN kernel.

## Highlights

- **Pure-Rust Zero-GC Data Plane**: Built on `tokio` + `smoltcp` with `< 25 MB` steady-state RSS memory and deterministic tail latency.
- **Drop-In JSON & Control API Compatibility**: Supports `check -c <config.json>`, `run -c <config.json>`, `rule-set decompile <in.srs> -o <out.json>`, `version`, and the Clash REST control API (`/version`, `/proxies`, `PUT /proxies/{name}`, `/connections`, `DELETE /connections/{id}`).
- **Native `.srs` Binary Rule-Set Engine**: Zero-allocation LOUDS succinct trie and CIDR range decoder for `geosite` and `geoip` `.srs` v1/v2/v3 files.
- **Process-Aware Routing & Zero-Copy Detour Chaining**: Native macOS (`libproc`) and Windows (`iphlpapi`) socket-to-process attribution, multi-hop in-memory `detour` chaining (e.g. encrypted transit -> residential SOCKS5/HTTP exit), primary-sticky HA failover, and strict leak-proof kill switch.
- **Pure-Rust `uTLS` & Modern Encrypted Outbounds**:
  - `direct` (interface-bound `IP_BOUND_IF` / `IP_UNICAST_IF`), `socks` (SOCKS5 TCP + UDP), `http` (HTTP/1.1 & HTTPS CONNECT)
  - `shadowsocks` (AEAD & Shadowsocks-2022 `2022-blake3-*`)
  - `trojan` (TLS / browser-fingerprinted `uTLS` + WebSocket / gRPC)
  - `vmess` (VMess AEAD + TCP / WebSocket / gRPC)
  - `vless` (TLS / **Reality** X25519+HKDF+AES-GCM / **`xtls-rprx-vision`** + TCP / WebSocket / gRPC)
  - `hysteria2` (QUIC + Salamander BLAKE2b obfuscation + UDP Port Hopping + Brutal pacing + QUIC Datagram UDP)
  - `tuic` (TUIC v5 over QUIC, 0-RTT, native datagram & stream UDP)
  - `anytls` (Multiplexed session framing with configurable padding pool)
- **Cross-Platform Userspace TUN**: macOS `utun` and Windows `WinTun` backed by `smoltcp` + `198.18.0.0/15` persistent Fake-IP DNS.

## CLI Usage

```bash
# Validate configuration
traffic-box --disable-color check -c config.json

# Run proxy & TUN engine
traffic-box --disable-color run -c config.json

# Decompile binary .srs rule-set to JSON
traffic-box rule-set decompile geosite-cn.srs -o geosite-cn.json

# Run standalone unified control daemon (config.json + /api/* + optional static UI directory)
traffic-box serve --config-dir ./data --ui-dir ./ui_dist
```

## License

Dual-licensed under `MIT OR Apache-2.0`.
