# cfwg

[English](./README.md) · **简体中文**

一个采用 100% 安全 Rust 编写、轻量高效的 Cloudflare WARP SOCKS5 Docker 代理。

## 架构与性能优化

`cfwg` 基于 `#![forbid(unsafe_code)]` 的 Rust Cargo 工作区实现（包含 `warp-socksd` 主程序及 `cfwg-socks5`、`cfwg-warp` 两个内部 crate），同时保持与现有 `compose.yaml`、`state.json`（`schema_version: 1`）、`socks5.json`、CLI 子命令（`serve-socks5 <path>`、`healthcheck`）、HTTP 端点（`/healthz`、`/readyz`、`/status`）以及环境变量的 **100% 无缝兼容**。

核心性能与可靠性优化：

*   **有状态 NAT 保持的 UDP Associate 中继**：为每个 UDP 会话维护持久的出站 IPv4/IPv6 UDP 套接字并复用缓冲区，取代每包创建临时套接字与堆分配的做法——为 QUIC (HTTP/3)、WebRTC 和高频 DNS 保持稳定的 NAT 源端口，同时完整支持 IPv4/IPv6 UDP 回包封装、按 RFC 1928 丢弃 `FRAG != 0` 数据报，以及内置并发 TTL DNS 缓存。
*   **低延迟零握手堆分配 TCP 数据面**：使用栈缓冲区与合并写入完成 RFC 1928 / RFC 1929 握手，启用 `TCP_NODELAY`，采用常量时间鉴权比对（`subtle`）、握手超时控制、有界并发连接数限制（默认 `8192`），以及 64 KiB 双向转发（`copy_bidirectional_with_sizes`）并正确处理 TCP 半关闭（half-close）。
*   **零 IPC 进程内异步 Tokio 运行时**：默认采用 `WARP_SUPERVISOR_MODE=inproc`，在单个 `warp-socksd` 进程内直接运行 SOCKS5 服务，消除子进程拉起、重复内存占用与 TCP 就绪轮询开销；同时保留 `WARP_SUPERVISOR_MODE=subproc` / `PROXY_BINARY_PATH` 与 `serve-socks5` 兼容模式。
*   **无锁就绪状态与协议栈感知探测**：使用 `AtomicBool` 维护 `/readyz` 与 `/status` 就绪状态，并根据 `proxy-stack` 智能排列双栈连通性探测顺序（例如 `proxy-stack=6` 会优先探测 IPv6 端点 `[2606:4700:4700::1111]`，避免等待 IPv4 超时）。
*   **静态裁剪 Musl 镜像（`FROM scratch`）**：启用 fat LTO、`codegen-units = 1`、`panic = "abort"`、符号裁剪及纯 Rust TLS（`rustls` + `ring`），产物极小、空闲常驻内存低至个位数 MB 且无 GC 停顿。

## 运行前提

在部署前，请确保宿主机满足以下要求：

*   **Linux Docker 环境**：宿主机内核具备 `WireGuard` 支持。
*   **容器权限**：必须具备 `CAP_NET_ADMIN` 权限。
*   **数据持久化**：挂载卷用于存放 WARP 状态数据。
*   **网络连接**：宿主机可正常访问 Cloudflare 及 WARP API。

若需使用 IPv6，请确认宿主机与 Docker 已启用 IPv6 网络支持。

## 快速开始

### Docker Compose（推荐）

仓库内置了可直接使用的 `compose.yaml`，并且默认 Docker 网络名固定为 `cfwg`，不会变成类似 `test_default` 这样的目录派生名称。

如果你需要查看或自定义，当前内容如下：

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

启动服务：

```bash
mkdir -p ./data
docker compose up -d
```

查看状态：

```bash
docker compose ps
docker compose logs -f
```

创建出来的 Docker 网络名会是：

- `cfwg`

## 验证

### 服务健康检查
容器内置健康检查接口 `http://127.0.0.1:9090/readyz`。你可以将此端口映射至宿主机进行检查：

```bash
curl http://127.0.0.1:9090/healthz
curl http://127.0.0.1:9090/readyz
curl http://127.0.0.1:9090/status
```

### 代理验证
使用追踪接口验证流量是否通过 WARP 路由：

```bash
curl --proxy socks5://127.0.0.1:1080 -H 'Host: cloudflare.com' http://1.1.1.1/cdn-cgi/trace -4
curl --proxy socks5://127.0.0.1:1080 -g -H 'Host: cloudflare.com' 'http://[2606:4700:4700::1111]/cdn-cgi/trace'
```

若输出中包含 `warp=on`，则表示流量已正确经由 WARP 代理。

## 配置项

### 运行时环境变量

| 变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `WARP_BACKEND` | `legacy` | WARP 后端模式 |
| `WARP_SUPERVISOR_MODE` | `inproc` | SOCKS5 运行模式：`inproc`（进程内 Tokio 运行时）或 `subproc`（通过 `PROXY_BINARY_PATH` 启动子进程） |
| `WARP_STATE_DIR` | `/var/lib/warp-socks` | 状态文件 `state.json` 目录 |
| `WARP_RUNTIME_DIR` | `/var/lib/warp-socks/runtime` | 运行时文件目录 |
| `SOCKS5_CONFIG_PATH` | `/var/lib/warp-socks/runtime/socks5.json` | 生成的 SOCKS5 配置路径 |
| `PROXY_PUBLIC_HOST` | `127.0.0.1` | UDP Associate 返回的公网地址 |
| `PROXY_PUBLIC_PORT` | `1080` | UDP Associate 返回的公网端口 |
| `SOCKS5_UDP_TIMEOUT_SECS` | `60` | UDP Associate 会话空闲超时时间（秒） |
| `SOCKS5_MAX_CONNECTIONS` | `8192` | 最大并发 TCP 客户端连接数 |
| `HEALTHCHECK_URL` | `http://127.0.0.1:9090/readyz` | 健康检查目标 URL 及监听地址 |
| `WARP_CONNECTIVITY_PROBE_URL` | *(自动)* | 可选：自定义连通性探测 URL（默认按协议栈顺序探测 Cloudflare IPv4/IPv6 trace 端点） |
| `WARP_CONNECTIVITY_PROBE_HOST` | *(自动)* | 可选：覆盖连通性探测请求的 `Host` 请求头（默认 `cloudflare.com`） |

### 认证与协议变量

*注意：以下变量区分大小写（均为小写）。*

| 变量 | 说明 |
| :--- | :--- |
| `proxy-stack` | 设置为 `4`、`6` 或留空（双栈，请勿使用 `dual`） |
| `warp-license` | 可选：WARP+ License 密钥 |
| `uname` | SOCKS5 用户名 |
| `upwd` | SOCKS5 密码 |

认证凭据（`uname` 和 `upwd`）必须同时提供，仅配置其中一个将导致配置错误。

## 数据持久化

强烈建议挂载持久化目录，以避免频繁重新注册设备：

```yaml
volumes:
  - ./data:/var/lib/warp-socks
```

`state.json` 文件（`schema_version: 1`）保存了设备标识、WireGuard 密钥、对端信息、分配的 IP 地址及 License 信息。

## API 接口参考

服务提供了以下 HTTP 端点：

*   `/healthz`：进程存活检查（Liveness）。
*   `/readyz`：隧道就绪检查（Readiness，基于无锁原子状态）。
*   `/status`：返回当前的运行状态快照。

## 本地构建与测试

项目采用 Rust Cargo 工作区组织（`src/` 为 `warp-socksd` 主程序，内部包含 `crates/cfwg-socks5`、`crates/cfwg-warp`，集成测试位于 `tests/`）：

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
docker build -t cfwg:local .
```

## 常见问题排查

*   **Docker 在容器启动前就报 `/dev/net/tun` 不存在**：删除 `--device /dev/net/tun:/dev/net/tun` 映射。`cfwg` 使用的是内核 `WireGuard`，并不依赖 TUN 设备节点。
*   **容器启动但代理不通**：检查宿主机内核是否支持 `WireGuard`，容器是否具备 `NET_ADMIN` 权限，以及宿主机到 Cloudflare 的网络连通性。
*   **认证失败**：确认 `uname` 与 `upwd` 是否成对配置。
*   **IPv6 配置**：配置 `proxy-stack` 为 `4` 或 `6`，或者保持空值（默认为双栈）。请勿使用字符串 `dual`。
*   **仅 IPv4 或仅 IPv6 部署**：内置连通性探测具备协议栈感知能力（`proxy-stack=6` 会优先探测 IPv6 `[2606:4700:4700::1111]`，双栈会依次尝试 IPv4 与 IPv6 Cloudflare trace 端点），因此单栈部署无需额外修改 probe 配置即可就绪。
*   **`docker compose` 创建出了 `test_default` 之类的网络名**：请直接使用仓库自带的 `compose.yaml`，或者在你自己的 compose 文件里显式设置 `networks.default.name: cfwg`。
*   **确认 WARP 状态**：使用 `docker exec cfwg ip -6 addr show dev wgcf` 或检查 `state.json` 文件查看网络详情。
