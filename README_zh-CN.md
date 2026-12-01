<div align="center">

# cfwg

基于 Rust 构建的轻量、高性能 Cloudflare WARP SOCKS5 Docker 代理。

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE) [![Rust](https://img.shields.io/badge/Rust-2021-orange.svg?logo=rust)](./Cargo.toml) [![Docker](https://img.shields.io/badge/Docker-scratch-2496ED.svg?logo=docker)](./Dockerfile)

[English](./README.md) · **简体中文**

</div>

## 特性
- **内核态 WireGuard**：直接使用宿主机 Linux 内核 WireGuard，仅需 `CAP_NET_ADMIN` 权限，无需 `/dev/net/tun`。
- **高性能异步 Rust SOCKS5**：支持 TCP 及有状态 NAT 保持的 UDP Associate，完整支持 IPv4/IPv6 下的 QUIC/HTTP3、WebRTC 与 DNS。
- **极简 `FROM scratch` 镜像**：约 10 MB 静态 `musl` 容器，个位数 MB 内存占用且无 GC 停顿。
- **智能探测与持久化**：内置协议栈感知的双栈连通性探测，并通过 `state.json` 持久化设备状态。

## 快速开始
需要具备内核 WireGuard 与 `CAP_NET_ADMIN` 权限的 Linux Docker 宿主机（使用 IPv6 需先启用宿主机与 Docker IPv6）；挂载 `./data` 持久化 `state.json`。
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

启动容器并验证 WARP 路由（预期输出 `warp=on`；健康检查监听在 `http://127.0.0.1:9090`，提供 `/healthz`、`/readyz`、`/status`）：
```bash
mkdir -p ./data && docker compose up -d
curl --proxy socks5://127.0.0.1:1080 -H 'Host: cloudflare.com' http://1.1.1.1/cdn-cgi/trace -4
curl --proxy socks5://127.0.0.1:1080 -g -H 'Host: cloudflare.com' 'http://[2606:4700:4700::1111]/cdn-cgi/trace'
```

## 配置说明
### 协议与认证（区分大小写，须小写）
| 变量 | 说明 |
| :--- | :--- |
| `proxy-stack` | `4`、`6` 或留空（双栈，请勿使用 `dual`） |
| `warp-license` | 可选，WARP+ License 密钥 |
| `uname` | SOCKS5 用户名（必须与 `upwd` 同时设置） |
| `upwd` | SOCKS5 密码（必须与 `uname` 同时设置） |

### 运行时变量
| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `PROXY_PUBLIC_HOST` | `127.0.0.1` | UDP Associate 返回的公网地址 |
| `PROXY_PUBLIC_PORT` | `1080` | UDP Associate 返回的公网端口 |
| `WARP_STATE_DIR` | `/var/lib/warp-socks` | `state.json` 持久化目录 |
| `HEALTHCHECK_URL` | `http://127.0.0.1:9090/readyz` | 健康检查目标 URL 及 HTTP 监听地址 |
| `SOCKS5_UDP_TIMEOUT_SECS` | `60` | UDP Associate 会话空闲超时（秒） |
| `SOCKS5_MAX_CONNECTIONS` | `8192` | 最大并发 TCP 连接数 |
| `WARP_CONNECTIVITY_PROBE_URL` | *(自动)* | 可选，自定义连通性探测 URL |
| `WARP_CONNECTIVITY_PROBE_HOST` | *(自动)* | 可选，探测请求的 `Host` 请求头（默认 `cloudflare.com`） |
| `WARP_SUPERVISOR_MODE` | `inproc` | 代理运行模式（`inproc` 或 `subproc`） |

## 源码构建
```bash
cargo build --release
cargo test --workspace
docker build -t cfwg:local .
```

## 常见问题
- **报错 `/dev/net/tun` 不存在**：移除 `/dev/net/tun` 设备映射，`cfwg` 使用内核 WireGuard，无需 TUN。
- **`proxy-stack` 配置值**：填 `4`、`6` 或留空表示双栈，请勿使用 `dual`。
- **单栈宿主机**：协议栈感知探测会自动适配仅 IPv4 或仅 IPv6 环境，无需额外配置。
- **检查隧道状态**：运行 `docker exec cfwg ip addr show dev wgcf` 查看 WireGuard 接口地址。

## 开源协议
本项目基于 [MIT License](./LICENSE) 开源。
