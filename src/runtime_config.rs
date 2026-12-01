use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use cfwg_warp::warpapi::DEFAULT_WARP_API_BASE_URL;
use cfwg_warp::wgdev::{DEFAULT_DEVICE_NAME, DEFAULT_MTU};
use url::Url;

pub const DEFAULT_HEALTHCHECK_URL: &str = "http://127.0.0.1:9090/readyz";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/warp-socks";
pub const DEFAULT_PROXY_PORT: u16 = 1080;
pub const DEFAULT_PROXY_PUBLIC_PORT: u16 = DEFAULT_PROXY_PORT;
pub const DEFAULT_PROXY_PUBLIC_HOST: &str = "127.0.0.1";
pub const DEFAULT_PROXY_BINARY_PATH: &str = "/app/warp-socksd";
pub const DEFAULT_SOCKS5_UDP_TIMEOUT_SECS: u64 = 60;
pub const DEFAULT_SOCKS5_MAX_CONNECTIONS: usize = 8192;

#[derive(Debug, thiserror::Error)]
pub enum RuntimeConfigError {
    #[error("WARP_BACKEND must be legacy")]
    InvalidBackend,
    #[error("WARP_SUPERVISOR_MODE must be inproc or subproc")]
    InvalidSupervisorMode,
    #[error("parse HEALTHCHECK_URL: {0}")]
    InvalidHealthcheckUrl(String),
    #[error("HEALTHCHECK_URL must include host:port")]
    MissingHealthcheckHost,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WarpBackend {
    #[default]
    Legacy,
}

impl fmt::Display for WarpBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy => f.write_str("legacy"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SupervisorMode {
    #[default]
    InProcess,
    Subprocess,
}

impl fmt::Display for SupervisorMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InProcess => f.write_str("inproc"),
            Self::Subprocess => f.write_str("subproc"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub backend: WarpBackend,
    pub supervisor_mode: SupervisorMode,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub socks5_config_path: PathBuf,
    pub proxy_binary_path: PathBuf,
    pub proxy_public_host: String,
    pub proxy_public_port: u16,
    pub healthcheck_url: String,
    pub health_listen_addr: String,
    pub warp_api_base_url: String,
    pub legacy_device_name: String,
    pub legacy_probe_url: String,
    pub legacy_probe_host: String,
    pub legacy_mtu: u16,
    pub socks5_udp_timeout: Duration,
    pub socks5_max_connections: usize,
}

impl RuntimeConfig {
    pub fn load_from_env<F>(getenv: F) -> Result<Self, RuntimeConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let state_dir = PathBuf::from(value_or_default(
            getenv("WARP_STATE_DIR").as_deref(),
            DEFAULT_STATE_DIR,
        ));
        let default_runtime_dir = state_dir.join("runtime");
        let runtime_dir = match getenv("WARP_RUNTIME_DIR").filter(|s| !s.is_empty()) {
            Some(dir) => PathBuf::from(dir),
            None => default_runtime_dir,
        };
        let socks5_config_path = match getenv("SOCKS5_CONFIG_PATH").filter(|s| !s.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => runtime_dir.join("socks5.json"),
        };

        let healthcheck_url = value_or_default(
            getenv("HEALTHCHECK_URL").as_deref(),
            DEFAULT_HEALTHCHECK_URL,
        );
        let health_listen_addr = health_listen_addr_from_url(&healthcheck_url)?;

        let backend = parse_warp_backend(getenv("WARP_BACKEND").as_deref())?;
        let raw_proxy_binary = getenv("PROXY_BINARY_PATH");
        let supervisor_mode = parse_supervisor_mode(
            getenv("WARP_SUPERVISOR_MODE").as_deref(),
            raw_proxy_binary.as_deref(),
        )?;

        let proxy_binary_path = match raw_proxy_binary.filter(|s| !s.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => current_executable_path(),
        };

        let proxy_public_host = value_or_default(
            getenv("PROXY_PUBLIC_HOST").as_deref(),
            DEFAULT_PROXY_PUBLIC_HOST,
        );
        let proxy_public_port = parse_u16_or_default(
            getenv("PROXY_PUBLIC_PORT").as_deref(),
            DEFAULT_PROXY_PUBLIC_PORT,
        );
        let udp_timeout_secs = parse_u64_or_default(
            getenv("SOCKS5_UDP_TIMEOUT_SECS").as_deref(),
            DEFAULT_SOCKS5_UDP_TIMEOUT_SECS,
        );
        let max_connections = parse_usize_or_default(
            getenv("SOCKS5_MAX_CONNECTIONS").as_deref(),
            DEFAULT_SOCKS5_MAX_CONNECTIONS,
        );

        Ok(Self {
            backend,
            supervisor_mode,
            state_dir,
            runtime_dir,
            socks5_config_path,
            proxy_binary_path,
            proxy_public_host,
            proxy_public_port,
            healthcheck_url,
            health_listen_addr,
            warp_api_base_url: DEFAULT_WARP_API_BASE_URL.to_string(),
            legacy_device_name: DEFAULT_DEVICE_NAME.to_string(),
            legacy_probe_url: getenv("WARP_CONNECTIVITY_PROBE_URL").unwrap_or_default(),
            legacy_probe_host: getenv("WARP_CONNECTIVITY_PROBE_HOST").unwrap_or_default(),
            legacy_mtu: DEFAULT_MTU,
            socks5_udp_timeout: Duration::from_secs(udp_timeout_secs),
            socks5_max_connections: max_connections,
        })
    }

    pub fn load_from_process_env() -> Result<Self, RuntimeConfigError> {
        Self::load_from_env(|key| std::env::var(key).ok())
    }
}

pub fn parse_warp_backend(raw: Option<&str>) -> Result<WarpBackend, RuntimeConfigError> {
    match raw.filter(|s| !s.is_empty()).unwrap_or("legacy") {
        "legacy" => Ok(WarpBackend::Legacy),
        _ => Err(RuntimeConfigError::InvalidBackend),
    }
}

pub fn parse_supervisor_mode(
    mode_raw: Option<&str>,
    proxy_binary_raw: Option<&str>,
) -> Result<SupervisorMode, RuntimeConfigError> {
    match mode_raw.filter(|s| !s.is_empty()) {
        Some("inproc") => Ok(SupervisorMode::InProcess),
        Some("subproc") => Ok(SupervisorMode::Subprocess),
        Some(_) => Err(RuntimeConfigError::InvalidSupervisorMode),
        None => {
            if proxy_binary_raw.is_some_and(|s| !s.is_empty()) {
                Ok(SupervisorMode::Subprocess)
            } else {
                Ok(SupervisorMode::InProcess)
            }
        }
    }
}

pub fn health_listen_addr_from_url(raw_url: &str) -> Result<String, RuntimeConfigError> {
    let parsed = Url::parse(raw_url)
        .map_err(|err| RuntimeConfigError::InvalidHealthcheckUrl(err.to_string()))?;

    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(RuntimeConfigError::MissingHealthcheckHost)?;

    if let Some(port) = parsed.port().or_else(|| parsed.port_or_known_default()) {
        Ok(format!("{host}:{port}"))
    } else {
        Ok(host.to_string())
    }
}

pub fn current_executable_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PROXY_BINARY_PATH))
}

pub fn value_or_default(value: Option<&str>, fallback: &str) -> String {
    match value {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => fallback.to_string(),
    }
}

pub fn parse_u16_or_default(raw: Option<&str>, fallback: u16) -> u16 {
    raw.filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(fallback)
}

pub fn parse_u64_or_default(raw: Option<&str>, fallback: u64) -> u64 {
    raw.filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(fallback)
}

pub fn parse_usize_or_default(raw: Option<&str>, fallback: usize) -> usize {
    raw.filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_legacy_and_inproc() {
        let cfg = RuntimeConfig::load_from_env(|_| None).expect("default config should load");
        assert_eq!(cfg.backend, WarpBackend::Legacy);
        assert_eq!(cfg.supervisor_mode, SupervisorMode::InProcess);
        assert_eq!(cfg.state_dir, PathBuf::from(DEFAULT_STATE_DIR));
        assert_eq!(
            cfg.runtime_dir,
            PathBuf::from("/var/lib/warp-socks/runtime")
        );
        assert_eq!(
            cfg.socks5_config_path,
            PathBuf::from("/var/lib/warp-socks/runtime/socks5.json")
        );
        assert_eq!(cfg.proxy_public_host, "127.0.0.1");
        assert_eq!(cfg.proxy_public_port, 1080);
        assert_eq!(cfg.healthcheck_url, DEFAULT_HEALTHCHECK_URL);
        assert_eq!(cfg.health_listen_addr, "127.0.0.1:9090");
        assert_eq!(cfg.socks5_udp_timeout, Duration::from_secs(60));
        assert_eq!(cfg.socks5_max_connections, 8192);
    }

    #[test]
    fn rejects_invalid_backend() {
        let err =
            RuntimeConfig::load_from_env(|k| (k == "WARP_BACKEND").then(|| "broken".to_string()))
                .expect_err("invalid backend should fail");
        assert_eq!(err.to_string(), "WARP_BACKEND must be legacy");
    }

    #[test]
    fn proxy_binary_path_switches_supervisor_to_subproc_when_mode_unset() {
        let cfg = RuntimeConfig::load_from_env(|k| {
            (k == "PROXY_BINARY_PATH").then(|| "/custom/warp-socksd".to_string())
        })
        .expect("config should load");
        assert_eq!(cfg.supervisor_mode, SupervisorMode::Subprocess);
        assert_eq!(cfg.proxy_binary_path, PathBuf::from("/custom/warp-socksd"));
    }

    #[test]
    fn explicit_inproc_overrides_proxy_binary_path() {
        let cfg = RuntimeConfig::load_from_env(|k| match k {
            "PROXY_BINARY_PATH" => Some("/custom/warp-socksd".to_string()),
            "WARP_SUPERVISOR_MODE" => Some("inproc".to_string()),
            _ => None,
        })
        .expect("config should load");
        assert_eq!(cfg.supervisor_mode, SupervisorMode::InProcess);
    }

    #[test]
    fn rejects_invalid_supervisor_mode() {
        let err = RuntimeConfig::load_from_env(|k| {
            (k == "WARP_SUPERVISOR_MODE").then(|| "weird".to_string())
        })
        .expect_err("invalid supervisor mode should fail");
        assert_eq!(
            err.to_string(),
            "WARP_SUPERVISOR_MODE must be inproc or subproc"
        );
    }

    #[test]
    fn parses_ipv6_healthcheck_url_and_rejects_missing_host() {
        assert_eq!(
            health_listen_addr_from_url("http://[::1]:9090/readyz").unwrap(),
            "[::1]:9090"
        );
        assert_eq!(
            health_listen_addr_from_url("http://127.0.0.1:80/readyz").unwrap(),
            "127.0.0.1:80"
        );
        assert!(health_listen_addr_from_url("/readyz").is_err());
        assert!(health_listen_addr_from_url("file:///readyz").is_err());
    }

    #[test]
    fn invalid_or_zero_numeric_overrides_fall_back_to_defaults() {
        let cfg = RuntimeConfig::load_from_env(|k| match k {
            "PROXY_PUBLIC_PORT" => Some("0".to_string()),
            "SOCKS5_UDP_TIMEOUT_SECS" => Some("-5".to_string()),
            "SOCKS5_MAX_CONNECTIONS" => Some("abc".to_string()),
            _ => None,
        })
        .expect("config should fall back cleanly");
        assert_eq!(cfg.proxy_public_port, 1080);
        assert_eq!(cfg.socks5_udp_timeout, Duration::from_secs(60));
        assert_eq!(cfg.socks5_max_connections, 8192);
    }
}
