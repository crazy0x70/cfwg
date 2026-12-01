<div align="center">

# cfwg

A lightweight, high-performance Cloudflare WARP SOCKS5 proxy in Rust for Docker.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE) [![Rust](https://img.shields.io/badge/Rust-2024-orange.svg?logo=rust)](./Cargo.toml) [![Docker](https://img.shields.io/badge/Docker-scratch-2496ED.svg?logo=docker)](./Dockerfile)

**English** · [简体中文](./README_zh-CN.md)

</div>

## Features
- **Kernel WireGuard**: Uses host kernel WireGuard with only `CAP_NET_ADMIN` — no `/dev/net/tun` required.
- **Async Rust SOCKS5**: High-performance TCP and stateful NAT-preserving UDP Associate for QUIC/HTTP3, WebRTC, and DNS over IPv4/IPv6.
- **Tiny `FROM scratch` Image**: ~10 MB static `musl` container with single-digit MB RAM and zero GC pauses.
- **Smart Probing & Persistence**: Stack-aware dual-stack connectivity probing and persistent `state.json` device state.

## Quick Start
Requires a Linux Docker host with kernel WireGuard and `CAP_NET_ADMIN` (enable host/Docker IPv6 if using IPv6); mount `./data` to persist `state.json`.
```yaml
services:
  cfwg:
    image: ghcr.io/crazy0x70/cfwg:latest
    container_name: cfwg
    restart: unless-stopped
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    sysctls:
      net.ipv6.conf.all.disable_ipv6: "0"
    tmpfs:
      - /tmp
      - /run
    ports:
      - "127.0.0.1:1080:1080/tcp"
      - "127.0.0.1:1080:1080/udp"
    environment:
      PROXY_PUBLIC_HOST: 127.0.0.1
      PROXY_PUBLIC_PORT: 1080
    volumes:
      - ./data:/var/lib/warp-socks
    networks:
      - default

networks:
  default:
    name: cfwg
```

Start the container and verify WARP routing (expect `warp=on`; health endpoints at `http://127.0.0.1:9090`: `/healthz`, `/readyz`, `/status`):
```bash
mkdir -p ./data && docker compose up -d
curl --proxy socks5://127.0.0.1:1080 -H 'Host: cloudflare.com' http://1.1.1.1/cdn-cgi/trace -4
curl --proxy socks5://127.0.0.1:1080 -g -H 'Host: cloudflare.com' 'http://[2606:4700:4700::1111]/cdn-cgi/trace'
```

## Configuration
### Protocol & Auth (case-sensitive lowercase)
| Variable | Description |
| :--- | :--- |
| `proxy-stack` | `4`, `6`, or empty for dual-stack (do not use `dual`) |
| `warp-license` | Optional WARP+ license key |
| `uname` | SOCKS5 username (must be set together with `upwd`) |
| `upwd` | SOCKS5 password (must be set together with `uname`) |

### Runtime
| Variable | Default | Description |
| :--- | :--- | :--- |
| `PROXY_PUBLIC_HOST` | `127.0.0.1` | Advertised host for UDP Associate |
| `PROXY_PUBLIC_PORT` | `1080` | Advertised port for UDP Associate |
| `WARP_STATE_DIR` | `/var/lib/warp-socks` | Persistent directory for `state.json` |
| `HEALTHCHECK_URL` | `http://127.0.0.1:9090/readyz` | Health check target URL and HTTP listen address |
| `SOCKS5_UDP_TIMEOUT_SECS` | `60` | Idle timeout (seconds) for UDP Associate sessions |
| `SOCKS5_MAX_CONNECTIONS` | `8192` | Maximum concurrent TCP connections |
| `WARP_CONNECTIVITY_PROBE_URL` | *(auto)* | Optional custom connectivity probe URL |
| `WARP_CONNECTIVITY_PROBE_HOST` | *(auto)* | Optional `Host` header for probes (default `cloudflare.com`) |
| `WARP_SUPERVISOR_MODE` | `inproc` | Proxy runtime mode (`inproc` or `subproc`) |

## Build from Source
```bash
cargo build --release
cargo test --workspace
docker build -t cfwg:local .
```

## FAQ
- **`/dev/net/tun` error**: Remove any `/dev/net/tun` device mapping — `cfwg` uses kernel WireGuard, not TUN.
- **`proxy-stack` option**: Set `4`, `6`, or leave empty for dual-stack; do not use `dual`.
- **Single-stack hosts**: Stack-aware probing handles IPv4-only and IPv6-only hosts automatically.
- **Check tunnel status**: Run `docker exec cfwg ip addr show dev wgcf` to inspect the WireGuard interface.

## License
Released under the [MIT License](./LICENSE).
