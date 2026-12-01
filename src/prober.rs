use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use cfwg_warp::config::{StackMode, UNSPECIFIED};
use reqwest::header::HOST;
use reqwest::{Client, Proxy, StatusCode};

pub const DEFAULT_LEGACY_PROBE_URL_V4: &str = "http://1.1.1.1/cdn-cgi/trace";
pub const DEFAULT_LEGACY_PROBE_URL_V6: &str = "http://[2606:4700:4700::1111]/cdn-cgi/trace";
pub const DEFAULT_LEGACY_PROBE_HOST: &str = "cloudflare.com";
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_RETRY_WINDOW: Duration = Duration::from_secs(30);
pub const DEFAULT_RETRY_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, thiserror::Error)]
pub enum ProberError {
    #[error("probe url is required")]
    MissingUrl,
    #[error("configure socks5 probe proxy: {0}")]
    InvalidProxy(String),
    #[error("build probe http client: {0}")]
    BuildClient(String),
    #[error("perform probe request: {0}")]
    Request(String),
    #[error("read probe response: {0}")]
    ReadBody(String),
    #[error("probe returned status {0}")]
    UnexpectedStatus(u16),
    #[error("probe response does not confirm warp tunnel")]
    WarpNotConfirmed,
    #[error("probe cancelled")]
    Cancelled,
}

#[async_trait]
pub trait Prober: Send + Sync {
    async fn check(&self) -> Result<(), ProberError>;
}

#[async_trait]
impl<T: Prober + ?Sized> Prober for Arc<T> {
    async fn check(&self) -> Result<(), ProberError> {
        (**self).check().await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub url: String,
    pub host_header: String,
}

impl ProbeTarget {
    pub fn new(url: impl Into<String>, host_header: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            host_header: host_header.into(),
        }
    }
}

pub fn build_probe_targets(
    stack: StackMode,
    probe_url: &str,
    probe_host: &str,
) -> Vec<ProbeTarget> {
    if !probe_url.is_empty() {
        return vec![ProbeTarget::new(probe_url, probe_host)];
    }

    match stack {
        StackMode::V6 => vec![
            ProbeTarget::new(DEFAULT_LEGACY_PROBE_URL_V6, DEFAULT_LEGACY_PROBE_HOST),
            ProbeTarget::new(DEFAULT_LEGACY_PROBE_URL_V4, DEFAULT_LEGACY_PROBE_HOST),
        ],
        StackMode::Dual | StackMode::V4 => vec![
            ProbeTarget::new(DEFAULT_LEGACY_PROBE_URL_V4, DEFAULT_LEGACY_PROBE_HOST),
            ProbeTarget::new(DEFAULT_LEGACY_PROBE_URL_V6, DEFAULT_LEGACY_PROBE_HOST),
        ],
    }
}

pub fn new_socks5_http_client(
    server_addr: &str,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<Client, ProberError> {
    let mut proxy = Proxy::all(format!("socks5h://{server_addr}"))
        .map_err(|err| ProberError::InvalidProxy(err.to_string()))?;

    if !username.is_empty()
        && !password.is_empty()
        && username != UNSPECIFIED
        && password != UNSPECIFIED
    {
        proxy = proxy.basic_auth(username, password);
    }

    let effective_timeout = if timeout.is_zero() {
        DEFAULT_PROBE_TIMEOUT
    } else {
        timeout
    };

    Client::builder()
        .tls_backend_rustls()
        .proxy(proxy)
        .timeout(effective_timeout)
        .build()
        .map_err(|err| ProberError::BuildClient(err.to_string()))
}

#[derive(Clone, Debug)]
pub struct HttpProber {
    pub targets: Vec<ProbeTarget>,
    pub client: Client,
    pub retry_window: Duration,
    pub retry_interval: Duration,
}

impl HttpProber {
    pub fn new(targets: Vec<ProbeTarget>, client: Client) -> Self {
        Self {
            targets,
            client,
            retry_window: DEFAULT_RETRY_WINDOW,
            retry_interval: DEFAULT_RETRY_INTERVAL,
        }
    }

    pub fn with_retry(mut self, retry_window: Duration, retry_interval: Duration) -> Self {
        self.retry_window = retry_window;
        self.retry_interval = retry_interval;
        self
    }

    pub fn from_socks5_config(
        server_addr: &str,
        stack: StackMode,
        username: &str,
        password: &str,
        probe_url: &str,
        probe_host: &str,
    ) -> Result<Self, ProberError> {
        let client =
            new_socks5_http_client(server_addr, username, password, DEFAULT_PROBE_TIMEOUT)?;
        let targets = build_probe_targets(stack, probe_url, probe_host);
        Ok(Self::new(targets, client))
    }

    pub fn targets(&self) -> &[ProbeTarget] {
        &self.targets
    }

    async fn check_targets(&self) -> Result<(), ProberError> {
        let mut tried_any = false;
        let mut last_err = None;

        for target in &self.targets {
            if target.url.is_empty() {
                continue;
            }
            tried_any = true;
            match self.check_once(target).await {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }

        if !tried_any {
            return Err(ProberError::MissingUrl);
        }

        Err(last_err.unwrap_or(ProberError::MissingUrl))
    }

    async fn check_once(&self, target: &ProbeTarget) -> Result<(), ProberError> {
        let mut req = self.client.get(&target.url);
        if !target.host_header.is_empty() {
            req = req.header(HOST, &target.host_header);
        }

        let resp = req
            .send()
            .await
            .map_err(|err| ProberError::Request(err.to_string()))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|err| ProberError::ReadBody(err.to_string()))?;

        if status != StatusCode::OK {
            return Err(ProberError::UnexpectedStatus(status.as_u16()));
        }
        if !body.contains("warp=on") {
            return Err(ProberError::WarpNotConfirmed);
        }

        Ok(())
    }
}

#[async_trait]
impl Prober for HttpProber {
    async fn check(&self) -> Result<(), ProberError> {
        let retry_window = if self.retry_window.is_zero() {
            DEFAULT_RETRY_WINDOW
        } else {
            self.retry_window
        };
        let retry_interval = if self.retry_interval.is_zero() {
            DEFAULT_RETRY_INTERVAL
        } else {
            self.retry_interval
        };

        let deadline = Instant::now() + retry_window;
        loop {
            match self.check_targets().await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if Instant::now() >= deadline {
                        return Err(err);
                    }
                    tokio::time::sleep(retry_interval).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_aware_probe_targets() {
        let dual = build_probe_targets(StackMode::Dual, "", "");
        assert_eq!(dual.len(), 2);
        assert_eq!(dual[0].url, DEFAULT_LEGACY_PROBE_URL_V4);
        assert_eq!(dual[0].host_header, DEFAULT_LEGACY_PROBE_HOST);
        assert_eq!(dual[1].url, DEFAULT_LEGACY_PROBE_URL_V6);
        assert_eq!(dual[1].host_header, DEFAULT_LEGACY_PROBE_HOST);

        let v6 = build_probe_targets(StackMode::V6, "", "");
        assert_eq!(v6.len(), 2);
        assert_eq!(v6[0].url, DEFAULT_LEGACY_PROBE_URL_V6);
        assert_eq!(v6[1].url, DEFAULT_LEGACY_PROBE_URL_V4);

        let custom = build_probe_targets(
            StackMode::V6,
            "https://example.com/trace",
            "trace.example.com",
        );
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0].url, "https://example.com/trace");
        assert_eq!(custom[0].host_header, "trace.example.com");
    }
}
