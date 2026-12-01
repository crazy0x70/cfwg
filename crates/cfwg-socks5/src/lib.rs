#![forbid(unsafe_code)]

pub mod config;
pub mod dns_cache;
pub mod protocol;
pub mod server;
pub mod udp;

pub use config::{
    load_file_config, parse_listen_addr, write_file_config, AuthConfig, Config, FileConfig,
    ListenAddr, DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_CONNECTIONS, DEFAULT_TCP_BUFFER_SIZE,
    DEFAULT_UDP_TIMEOUT,
};
pub use dns_cache::DnsCache;
pub use protocol::{
    build_udp_reply, build_udp_request, parse_udp_request, write_reply, TargetAddr, TargetAddrRef,
};
pub use server::{Dialer, Server};

#[derive(Debug, thiserror::Error)]
pub enum Socks5Error {
    #[error("invalid config: {0}")]
    InvalidConfig(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("command unsupported: {0:#04x}")]
    CommandUnsupported(u8),
    #[error("address type unsupported: {0:#04x}")]
    AddressTypeUnsupported(u8),
    #[error("connect reply rejected with code {0:#04x}")]
    ConnectRejected(u8),
    #[error("timeout: {0}")]
    Timeout(String),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
