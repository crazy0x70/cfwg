use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::Socks5Error;

pub const DEFAULT_UDP_TIMEOUT: Duration = Duration::from_secs(60);
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TCP_BUFFER_SIZE: usize = 64 * 1024;
pub const DEFAULT_MAX_CONNECTIONS: usize = 8192;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(alias = "Username")]
    pub username: String,
    #[serde(alias = "Password")]
    pub password: String,
}

impl AuthConfig {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileConfig {
    pub listen_addr: String,
    #[serde(default)]
    pub public_host: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub public_port: u16,
    #[serde(default)]
    pub allow_udp: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upstream_socks5_addr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen_addr: String,
    pub public_host: String,
    pub public_port: u16,
    pub allow_udp: bool,
    pub upstream_socks5_addr: String,
    pub auth: Option<AuthConfig>,
    pub udp_timeout: Duration,
    pub handshake_timeout: Duration,
    pub tcp_buffer_size: usize,
    pub max_connections: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: String::new(),
            public_host: String::new(),
            public_port: 0,
            allow_udp: false,
            upstream_socks5_addr: String::new(),
            auth: None,
            udp_timeout: DEFAULT_UDP_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            tcp_buffer_size: DEFAULT_TCP_BUFFER_SIZE,
            max_connections: DEFAULT_MAX_CONNECTIONS,
        }
    }
}

impl From<FileConfig> for Config {
    fn from(file_cfg: FileConfig) -> Self {
        Self {
            listen_addr: file_cfg.listen_addr,
            public_host: file_cfg.public_host,
            public_port: file_cfg.public_port,
            allow_udp: file_cfg.allow_udp,
            upstream_socks5_addr: file_cfg.upstream_socks5_addr,
            auth: file_cfg.auth,
            ..Self::default()
        }
    }
}

impl Config {
    pub fn new(listen_addr: impl Into<String>) -> Self {
        Self {
            listen_addr: listen_addr.into(),
            ..Self::default()
        }
    }

    pub fn from_file_config(file_cfg: FileConfig) -> Self {
        Self::from(file_cfg)
    }

    pub fn with_public_host(mut self, host: impl Into<String>) -> Self {
        self.public_host = host.into();
        self
    }

    pub fn with_public_port(mut self, port: u16) -> Self {
        self.public_port = port;
        self
    }

    pub fn with_allow_udp(mut self, allow_udp: bool) -> Self {
        self.allow_udp = allow_udp;
        self
    }

    pub fn with_upstream_socks5_addr(mut self, addr: impl Into<String>) -> Self {
        self.upstream_socks5_addr = addr.into();
        self
    }

    pub fn with_auth(mut self, auth: Option<AuthConfig>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_udp_timeout(mut self, timeout: Duration) -> Self {
        self.udp_timeout = timeout;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_tcp_buffer_size(mut self, size: usize) -> Self {
        self.tcp_buffer_size = size;
        self
    }

    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections;
        self
    }

    pub(crate) fn effective_udp_timeout(&self) -> Duration {
        if self.udp_timeout.is_zero() {
            DEFAULT_UDP_TIMEOUT
        } else {
            self.udp_timeout
        }
    }

    pub(crate) fn effective_handshake_timeout(&self) -> Duration {
        if self.handshake_timeout.is_zero() {
            DEFAULT_HANDSHAKE_TIMEOUT
        } else {
            self.handshake_timeout
        }
    }

    pub(crate) fn effective_tcp_buffer_size(&self) -> usize {
        if self.tcp_buffer_size == 0 {
            DEFAULT_TCP_BUFFER_SIZE
        } else {
            self.tcp_buffer_size
        }
    }

    pub(crate) fn effective_max_connections(&self) -> usize {
        if self.max_connections == 0 {
            DEFAULT_MAX_CONNECTIONS
        } else {
            self.max_connections
        }
    }
}

pub fn write_file_config(path: impl AsRef<Path>, cfg: &FileConfig) -> Result<(), Socks5Error> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() {
        return Err(Socks5Error::InvalidConfig(
            "socks5 config path is required".to_string(),
        ));
    }
    if cfg.listen_addr.is_empty() {
        return Err(Socks5Error::InvalidConfig(
            "socks5 listen address is required".to_string(),
        ));
    }

    let mut normalized = cfg.clone();
    if normalized.public_host.is_empty() {
        normalized.public_host = "127.0.0.1".to_string();
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o750);
            }
            builder.create(parent)?;
        }
    }

    let mut payload = serde_json::to_string_pretty(&normalized)?;
    payload.push('\n');

    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o640);
    }

    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o640))?;
    }
    file.write_all(payload.as_bytes())?;
    file.flush()?;
    Ok(())
}

pub fn load_file_config(path: impl AsRef<Path>) -> Result<Config, Socks5Error> {
    let path = path.as_ref();
    if path.as_os_str().is_empty() {
        return Err(Socks5Error::InvalidConfig(
            "socks5 config path is required".to_string(),
        ));
    }
    let payload = fs::read(path)?;
    let file_cfg: FileConfig = serde_json::from_slice(&payload)?;
    Ok(Config::from(file_cfg))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenAddr {
    /// Go-style `":<port>"` syntax: dual-stack `[::]:<port>` with IPv4 `0.0.0.0:<port>` fallback.
    DualStack(u16),
    /// Explicit IPv4 or IPv6 socket address.
    Socket(SocketAddr),
    /// Hostname and port (resolved on bind).
    HostPort(String, u16),
}

pub fn parse_listen_addr(addr: &str) -> Result<ListenAddr, Socks5Error> {
    if addr.is_empty() {
        return Err(Socks5Error::InvalidAddress(
            "listen address is required".to_string(),
        ));
    }

    if let Some(port_str) = addr.strip_prefix(':') {
        if !port_str.contains(':') {
            let port = port_str.parse::<u16>().map_err(|_| {
                Socks5Error::InvalidAddress(format!("invalid listen port in {addr:?}"))
            })?;
            return Ok(ListenAddr::DualStack(port));
        }
    }

    if let Ok(socket_addr) = addr.parse::<SocketAddr>() {
        return Ok(ListenAddr::Socket(socket_addr));
    }

    let (host, port_str) = split_host_port(addr)?;
    if host.is_empty() {
        return Err(Socks5Error::InvalidAddress(format!(
            "empty listen host in {addr:?}"
        )));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| Socks5Error::InvalidAddress(format!("invalid listen port in {addr:?}")))?;

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ListenAddr::Socket(SocketAddr::new(ip, port)));
    }

    Ok(ListenAddr::HostPort(host.to_string(), port))
}

pub(crate) fn split_host_port(addr: &str) -> Result<(&str, &str), Socks5Error> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, after) = rest.split_once("]:").ok_or_else(|| {
            Socks5Error::InvalidAddress(format!("invalid bracketed address {addr:?}"))
        })?;
        return Ok((host, after));
    }

    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| Socks5Error::InvalidAddress(format!("missing port in address {addr:?}")))?;
    if host.contains(':') {
        return Err(Socks5Error::InvalidAddress(format!(
            "unbracketed IPv6 address {addr:?}"
        )));
    }
    Ok((host, port))
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

pub(crate) fn canonical_socket_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(canonical_ip(addr.ip()), addr.port())
}

pub(crate) fn adapt_addr_for_socket(local_is_v6: bool, dst: SocketAddr) -> SocketAddr {
    if local_is_v6 {
        match dst {
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
            SocketAddr::V6(_) => dst,
        }
    } else {
        canonical_socket_addr(dst)
    }
}

fn should_fallback_to_v4(err: &std::io::Error) -> bool {
    !matches!(
        err.kind(),
        ErrorKind::AddrInUse | ErrorKind::PermissionDenied
    )
}

fn bind_tcp_v6_dual_stack(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_only_v6(false)?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
}

fn bind_tcp_socket_addr(addr: SocketAddr) -> std::io::Result<tokio::net::TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            let _ = socket.set_only_v6(false);
        }
    }
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = socket.into();
    tokio::net::TcpListener::from_std(std_listener)
}

pub(crate) async fn bind_tcp_listener(
    target: &ListenAddr,
) -> Result<tokio::net::TcpListener, Socks5Error> {
    match target {
        ListenAddr::DualStack(port) => match bind_tcp_v6_dual_stack(*port) {
            Ok(ln) => Ok(ln),
            Err(err) if should_fallback_to_v4(&err) => {
                let v4_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, *port));
                Ok(bind_tcp_socket_addr(v4_addr)?)
            }
            Err(err) => Err(err.into()),
        },
        ListenAddr::Socket(addr) => Ok(bind_tcp_socket_addr(*addr)?),
        ListenAddr::HostPort(host, port) => {
            let mut addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
            let mut last_err = None;
            for addr in &mut addrs {
                match bind_tcp_socket_addr(addr) {
                    Ok(ln) => return Ok(ln),
                    Err(err) => last_err = Some(err),
                }
            }
            match last_err {
                Some(err) => Err(err.into()),
                None => Err(Socks5Error::InvalidAddress(format!(
                    "could not resolve listen host {host}:{port}"
                ))),
            }
        }
    }
}

fn bind_udp_v6_dual_stack(port: u16) -> std::io::Result<tokio::net::UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    socket.set_only_v6(false)?;
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
    socket.bind(&SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

fn bind_udp_socket_addr(addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            let _ = socket.set_only_v6(false);
        }
    }
    socket.bind(&SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = socket.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

pub(crate) fn bind_udp_listener(
    target: &ListenAddr,
    tcp_local_addr: SocketAddr,
) -> Result<tokio::net::UdpSocket, Socks5Error> {
    let resolved_port = tcp_local_addr.port();
    if matches!(target, ListenAddr::DualStack(_))
        && tcp_local_addr.is_ipv6()
        && tcp_local_addr.ip().is_unspecified()
    {
        return match bind_udp_v6_dual_stack(resolved_port) {
            Ok(sock) => Ok(sock),
            Err(err) if should_fallback_to_v4(&err) => {
                let v4_addr =
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, resolved_port));
                Ok(bind_udp_socket_addr(v4_addr)?)
            }
            Err(err) => Err(err.into()),
        };
    }

    let udp_addr = SocketAddr::new(tcp_local_addr.ip(), resolved_port);
    Ok(bind_udp_socket_addr(udp_addr)?)
}
