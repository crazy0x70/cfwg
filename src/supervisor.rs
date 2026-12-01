use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use cfwg_socks5::{
    load_file_config, parse_listen_addr, ListenAddr, Server, Socks5Error, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_UDP_TIMEOUT,
};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::sync::{oneshot, watch, Mutex};

pub const DEFAULT_SUBPROCESS_READINESS_TIMEOUT: Duration = Duration::from_secs(5);
const READINESS_DIAL_TIMEOUT: Duration = Duration::from_millis(200);
const READINESS_POLL_INTERVAL: Duration = Duration::from_millis(50);
const STOP_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error("{0}")]
    InvalidConfig(String),
    #[error("load socks5 config: {0}")]
    LoadConfig(#[from] Socks5Error),
    #[error("resolve socks5 readiness address: {0}")]
    ReadinessAddress(String),
    #[error("start socks5 process: {0}")]
    Spawn(String),
    #[error("wait for socks5 readiness: {0}")]
    Readiness(String),
    #[error("process exited unexpectedly: {0}")]
    UnexpectedExit(String),
    #[error("stop socks5 process: {0}")]
    Stop(String),
}

#[async_trait]
pub trait Supervisor: Send + Sync {
    async fn start(&self, config_path: &Path) -> Result<(), SupervisorError>;
    async fn stop(&self) -> Result<(), SupervisorError>;
    async fn wait_done(&self) -> Option<Result<(), SupervisorError>>;
}

#[async_trait]
impl<T: Supervisor + ?Sized> Supervisor for Arc<T> {
    async fn start(&self, config_path: &Path) -> Result<(), SupervisorError> {
        (**self).start(config_path).await
    }

    async fn stop(&self) -> Result<(), SupervisorError> {
        (**self).stop().await
    }

    async fn wait_done(&self) -> Option<Result<(), SupervisorError>> {
        (**self).wait_done().await
    }
}

struct InProcessRunning {
    server: Server,
    exit_tx: watch::Sender<Option<Result<(), String>>>,
    exit_rx: watch::Receiver<Option<Result<(), String>>>,
}

/// Runs `cfwg_socks5::Server` directly inside the current Tokio runtime with
/// zero child-process IPC or TCP polling overhead.
pub struct InProcessSupervisor {
    udp_timeout: Duration,
    max_connections: usize,
    running: Mutex<Option<InProcessRunning>>,
}

impl InProcessSupervisor {
    pub fn new(udp_timeout: Duration, max_connections: usize) -> Self {
        Self {
            udp_timeout: if udp_timeout.is_zero() {
                DEFAULT_UDP_TIMEOUT
            } else {
                udp_timeout
            },
            max_connections: if max_connections == 0 {
                DEFAULT_MAX_CONNECTIONS
            } else {
                max_connections
            },
            running: Mutex::new(None),
        }
    }

    pub fn udp_timeout(&self) -> Duration {
        self.udp_timeout
    }

    pub fn max_connections(&self) -> usize {
        self.max_connections
    }

    pub async fn tcp_addr(&self) -> Option<SocketAddr> {
        self.running
            .lock()
            .await
            .as_ref()
            .and_then(|r| r.server.tcp_addr())
    }
}

impl Default for InProcessSupervisor {
    fn default() -> Self {
        Self::new(DEFAULT_UDP_TIMEOUT, DEFAULT_MAX_CONNECTIONS)
    }
}

#[async_trait]
impl Supervisor for InProcessSupervisor {
    async fn start(&self, config_path: &Path) -> Result<(), SupervisorError> {
        if config_path.as_os_str().is_empty() {
            return Err(SupervisorError::InvalidConfig(
                "socks5 config path is required".to_string(),
            ));
        }

        let cfg = load_file_config(config_path)?
            .with_udp_timeout(self.udp_timeout)
            .with_max_connections(self.max_connections);

        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return Err(SupervisorError::InvalidConfig(
                "socks5 server already running".to_string(),
            ));
        }

        let mut server = Server::new(cfg);
        server
            .start()
            .await
            .map_err(|err| SupervisorError::Spawn(err.to_string()))?;

        let (exit_tx, exit_rx) = watch::channel(None);
        *guard = Some(InProcessRunning {
            server,
            exit_tx,
            exit_rx,
        });
        Ok(())
    }

    async fn stop(&self) -> Result<(), SupervisorError> {
        let running = self.running.lock().await.take();
        if let Some(mut running) = running {
            let _ = running.exit_tx.send(Some(Ok(())));
            running.server.shutdown().await;
        }
        Ok(())
    }

    async fn wait_done(&self) -> Option<Result<(), SupervisorError>> {
        let mut exit_rx = {
            let guard = self.running.lock().await;
            guard.as_ref().map(|r| r.exit_rx.clone())
        }?;

        loop {
            if let Some(result) = exit_rx.borrow_and_update().clone() {
                return Some(result.map_err(SupervisorError::UnexpectedExit));
            }
            if exit_rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

struct SubprocessRunning {
    stop_tx: Option<oneshot::Sender<()>>,
    done_rx: watch::Receiver<Option<Result<(), String>>>,
}

#[derive(Default)]
struct SubprocessState {
    running: Option<SubprocessRunning>,
}

/// Supervises a child `<binary_path> serve-socks5 <config_path>` process.
pub struct SubprocessSupervisor {
    binary_path: PathBuf,
    readiness_timeout: Duration,
    state: Arc<Mutex<SubprocessState>>,
}

impl SubprocessSupervisor {
    pub fn new(binary_path: impl Into<PathBuf>) -> Self {
        Self {
            binary_path: binary_path.into(),
            readiness_timeout: DEFAULT_SUBPROCESS_READINESS_TIMEOUT,
            state: Arc::new(Mutex::new(SubprocessState::default())),
        }
    }

    pub fn with_readiness_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.readiness_timeout = timeout;
        }
        self
    }

    pub fn binary_path(&self) -> &Path {
        &self.binary_path
    }
}

#[async_trait]
impl Supervisor for SubprocessSupervisor {
    async fn start(&self, config_path: &Path) -> Result<(), SupervisorError> {
        if self.binary_path.as_os_str().is_empty() {
            return Err(SupervisorError::InvalidConfig(
                "socks5 binary path is required".to_string(),
            ));
        }
        if config_path.as_os_str().is_empty() {
            return Err(SupervisorError::InvalidConfig(
                "socks5 config path is required".to_string(),
            ));
        }

        let cfg = load_file_config(config_path)?;
        let readiness_addr = local_readiness_address(&cfg.listen_addr)?;

        let mut done_rx = {
            let mut guard = self.state.lock().await;
            if guard.running.is_some() {
                return Err(SupervisorError::InvalidConfig(
                    "socks5 process already running".to_string(),
                ));
            }

            let mut child = Command::new(&self.binary_path)
                .arg("serve-socks5")
                .arg(config_path)
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .kill_on_drop(true)
                .spawn()
                .map_err(|err| SupervisorError::Spawn(err.to_string()))?;

            let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
            let (done_tx, done_rx) = watch::channel::<Option<Result<(), String>>>(None);
            let state_ref = Arc::clone(&self.state);

            tokio::spawn(async move {
                let result = tokio::select! {
                    status = child.wait() => {
                        match status {
                            Ok(st) if st.success() => Ok(()),
                            Ok(st) => Err(format!("exit status: {st}")),
                            Err(err) => Err(err.to_string()),
                        }
                    }
                    _ = &mut stop_rx => {
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                        Ok(())
                    }
                };

                {
                    let mut guard = state_ref.lock().await;
                    guard.running = None;
                }
                let _ = done_tx.send(Some(result));
            });

            guard.running = Some(SubprocessRunning {
                stop_tx: Some(stop_tx),
                done_rx: done_rx.clone(),
            });
            done_rx
        };

        if let Err(err) =
            wait_for_tcp_ready(&mut done_rx, &readiness_addr, self.readiness_timeout).await
        {
            let _ = self.stop().await;
            return Err(SupervisorError::Readiness(err));
        }

        Ok(())
    }

    async fn stop(&self) -> Result<(), SupervisorError> {
        let running = {
            let mut guard = self.state.lock().await;
            guard.running.take()
        };

        let Some(mut running) = running else {
            return Ok(());
        };

        if let Some(stop_tx) = running.stop_tx.take() {
            let _ = stop_tx.send(());
        }

        let _ = tokio::time::timeout(STOP_WAIT_TIMEOUT, async {
            while running.done_rx.borrow_and_update().is_none() {
                if running.done_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;

        Ok(())
    }

    async fn wait_done(&self) -> Option<Result<(), SupervisorError>> {
        let mut done_rx = {
            let guard = self.state.lock().await;
            guard.running.as_ref().map(|r| r.done_rx.clone())
        }?;

        loop {
            if let Some(result) = done_rx.borrow_and_update().clone() {
                return Some(result.map_err(SupervisorError::UnexpectedExit));
            }
            if done_rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

pub fn local_readiness_address(listen_addr: &str) -> Result<String, SupervisorError> {
    let parsed = parse_listen_addr(listen_addr)
        .map_err(|err| SupervisorError::ReadinessAddress(err.to_string()))?;

    let addr = match parsed {
        ListenAddr::DualStack(port) => format!("127.0.0.1:{port}"),
        ListenAddr::Socket(sock) => {
            if sock.ip().is_unspecified() {
                format!("127.0.0.1:{}", sock.port())
            } else {
                sock.to_string()
            }
        }
        ListenAddr::HostPort(host, port) => format!("{host}:{port}"),
    };

    Ok(addr)
}

async fn wait_for_tcp_ready(
    done_rx: &mut watch::Receiver<Option<Result<(), String>>>,
    address: &str,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(READINESS_DIAL_TIMEOUT, TcpStream::connect(address)).await
        {
            drop(stream);
            return Ok(());
        }

        if let Some(exit) = done_rx.borrow_and_update().clone() {
            return match exit {
                Ok(()) => Err("socks5 process exited before becoming ready".to_string()),
                Err(msg) => Err(format!("process exited unexpectedly: {msg}")),
            };
        }

        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {address}"));
        }

        tokio::select! {
            _ = tokio::time::sleep(READINESS_POLL_INTERVAL) => {}
            changed = done_rx.changed() => {
                if changed.is_ok() {
                    if let Some(exit) = done_rx.borrow_and_update().clone() {
                        return match exit {
                            Ok(()) => Err("socks5 process exited before becoming ready".to_string()),
                            Err(msg) => Err(format!("process exited unexpectedly: {msg}")),
                        };
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_readiness_address_rewrites_wildcard_hosts() {
        assert_eq!(local_readiness_address(":1080").unwrap(), "127.0.0.1:1080");
        assert_eq!(
            local_readiness_address("0.0.0.0:1080").unwrap(),
            "127.0.0.1:1080"
        );
        assert_eq!(
            local_readiness_address("[::]:1080").unwrap(),
            "127.0.0.1:1080"
        );
        assert_eq!(
            local_readiness_address("127.0.0.1:19093").unwrap(),
            "127.0.0.1:19093"
        );
        assert_eq!(
            local_readiness_address("[::1]:19093").unwrap(),
            "[::1]:19093"
        );
        assert!(local_readiness_address("invalid-no-port").is_err());
    }
}
