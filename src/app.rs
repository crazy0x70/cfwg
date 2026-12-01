use std::path::PathBuf;
use std::sync::Arc;

use cfwg_warp::bootstrap::Bootstrapper;
use cfwg_warp::config::Config;
use cfwg_warp::network::NetworkManager;
use cfwg_warp::state::State;
use cfwg_warp::WarpError;
use tokio::sync::watch;

use crate::prober::{Prober, ProberError};
use crate::status::Readiness;
use crate::supervisor::Supervisor;

#[derive(Clone, Debug)]
pub struct ShutdownSignal {
    tx: watch::Sender<bool>,
}

impl ShutdownSignal {
    pub fn new() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self { tx }
    }

    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.tx.borrow()
    }

    pub async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("load config: {0}")]
    LoadConfig(String),
    #[error("load state: {0}")]
    LoadState(String),
    #[error("bootstrap device: {0}")]
    Bootstrap(String),
    #[error("save state: {0}")]
    SaveState(String),
    #[error("apply network: {0}")]
    ApplyNetwork(String),
    #[error("write proxy config: {0}")]
    WriteProxyConfig(String),
    #[error("start proxy runtime: {0}")]
    StartProxy(String),
    #[error("probe warp connectivity: {0}")]
    ProbeConnectivity(String),
    #[error("proxy runtime exited unexpectedly: {0}")]
    ProxyExitedUnexpectedly(String),
    #[error("stop proxy runtime: {0}")]
    StopProxy(String),
    #[error("cleanup network: {0}")]
    CleanupNetwork(String),
    #[error("{initial}; recover with fresh state: {recovery}")]
    RecoverWithFreshState { initial: String, recovery: String },
}

pub type ConfigLoader = Box<dyn Fn() -> Result<Config, WarpError> + Send + Sync>;
pub type StateLoader = Box<dyn Fn() -> Result<State, WarpError> + Send + Sync>;
pub type StateSaver = Box<dyn Fn(&State) -> Result<(), WarpError> + Send + Sync>;
pub type ProxyConfigWriter = Box<dyn Fn(&Config) -> Result<PathBuf, AppError> + Send + Sync>;
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

pub struct Dependencies {
    pub config_loader: ConfigLoader,
    pub state_loader: StateLoader,
    pub state_saver: StateSaver,
    pub bootstrapper: Arc<dyn Bootstrapper>,
    pub network_manager: Arc<dyn NetworkManager>,
    pub proxy_config_writer: ProxyConfigWriter,
    pub supervisor: Arc<dyn Supervisor>,
    pub prober: Arc<dyn Prober>,
    pub status: Arc<dyn Readiness>,
    pub logger: Option<LogSink>,
}

pub struct App {
    deps: Dependencies,
}

impl App {
    pub fn new(deps: Dependencies) -> Self {
        Self { deps }
    }

    pub fn dependencies(&self) -> &Dependencies {
        &self.deps
    }

    pub async fn run(&self, shutdown: ShutdownSignal) -> Result<(), AppError> {
        let cfg =
            (self.deps.config_loader)().map_err(|err| AppError::LoadConfig(err.to_string()))?;
        self.log(&format!(
            "cfwg: starting runtime stack={} auth_enabled={}",
            cfg.proxy_stack, cfg.auth.enabled
        ));

        let loaded_state =
            (self.deps.state_loader)().map_err(|err| AppError::LoadState(err.to_string()))?;
        self.log(&format!(
            "cfwg: loaded state has_device={} has_ipv4={} has_ipv6={}",
            !loaded_state.device_id.is_empty(),
            !loaded_state.ipv4.is_empty(),
            !loaded_state.ipv6.is_empty()
        ));

        let current_state = self
            .deps
            .bootstrapper
            .ensure_device(&cfg, loaded_state.clone())
            .await
            .map_err(|err| AppError::Bootstrap(err.to_string()))?;
        self.log(&format!(
            "cfwg: warp device ready ipv4={} ipv6={} endpoint={}",
            printable_value(&current_state.ipv4),
            printable_value(&current_state.ipv6),
            printable_value(&current_state.peer_endpoint)
        ));

        (self.deps.state_saver)(&current_state)
            .map_err(|err| AppError::SaveState(err.to_string()))?;
        self.log("cfwg: persisted runtime state");

        if let Err(err) = self
            .run_started_runtime(&cfg, &current_state, shutdown.clone())
            .await
        {
            if should_retry_with_fresh_state(&loaded_state) && !shutdown.is_cancelled() {
                self.log(&format!(
                    "cfwg: runtime failed with persisted state, retrying with fresh registration: {err}"
                ));

                let fresh_state = self
                    .deps
                    .bootstrapper
                    .ensure_device(&cfg, State::default())
                    .await
                    .map_err(|fresh_err| AppError::RecoverWithFreshState {
                        initial: err.to_string(),
                        recovery: format!("bootstrap device: {fresh_err}"),
                    })?;

                (self.deps.state_saver)(&fresh_state).map_err(|save_err| {
                    AppError::RecoverWithFreshState {
                        initial: err.to_string(),
                        recovery: format!("save state: {save_err}"),
                    }
                })?;

                self.log(&format!(
                    "cfwg: fresh warp device ready ipv4={} ipv6={} endpoint={}",
                    printable_value(&fresh_state.ipv4),
                    printable_value(&fresh_state.ipv6),
                    printable_value(&fresh_state.peer_endpoint)
                ));

                self.run_started_runtime(&cfg, &fresh_state, shutdown)
                    .await
                    .map_err(|retry_err| AppError::RecoverWithFreshState {
                        initial: err.to_string(),
                        recovery: retry_err.to_string(),
                    })?;
                return Ok(());
            }
            return Err(err);
        }

        Ok(())
    }

    async fn run_started_runtime(
        &self,
        cfg: &Config,
        current_state: &State,
        shutdown: ShutdownSignal,
    ) -> Result<(), AppError> {
        self.deps
            .network_manager
            .apply(cfg, current_state)
            .await
            .map_err(|err| AppError::ApplyNetwork(err.to_string()))?;
        self.log(&format!(
            "cfwg: network configured stack={} endpoint={}",
            cfg.proxy_stack,
            printable_value(&current_state.peer_endpoint)
        ));

        let proxy_config_path = (self.deps.proxy_config_writer)(cfg)?;
        self.log(&format!(
            "cfwg: proxy config rendered path={}",
            proxy_config_path.display()
        ));

        self.deps
            .supervisor
            .start(&proxy_config_path)
            .await
            .map_err(|err| AppError::StartProxy(err.to_string()))?;
        self.log("cfwg: proxy runtime started");

        let probe_result = tokio::select! {
            _ = shutdown.cancelled() => Err(ProberError::Cancelled),
            res = self.deps.prober.check() => res,
        };
        if let Err(err) = probe_result {
            let _ = self.deps.supervisor.stop().await;
            let _ = self.deps.network_manager.cleanup().await;
            return Err(AppError::ProbeConnectivity(err.to_string()));
        }

        self.deps.status.set_ready(true);
        self.log("cfwg: runtime is ready");

        let mut run_err: Option<AppError> = None;
        tokio::select! {
            _ = shutdown.cancelled() => {
                self.log("cfwg: shutdown requested");
            }
            exit = self.deps.supervisor.wait_done() => {
                if let Some(Err(err)) = exit {
                    self.log(&format!("cfwg: proxy runtime exited unexpectedly: {err}"));
                    run_err = Some(AppError::ProxyExitedUnexpectedly(err.to_string()));
                }
            }
        }
        self.deps.status.set_ready(false);

        let stop_err = self.deps.supervisor.stop().await.err();
        let cleanup_err = self.deps.network_manager.cleanup().await.err();

        if let Some(err) = run_err {
            return Err(err);
        }
        if let Some(err) = stop_err {
            return Err(AppError::StopProxy(err.to_string()));
        }
        if let Some(err) = cleanup_err {
            return Err(AppError::CleanupNetwork(err.to_string()));
        }

        self.log("cfwg: runtime stopped cleanly");
        Ok(())
    }

    fn log(&self, message: &str) {
        if let Some(logger) = &self.deps.logger {
            logger(message);
        } else {
            tracing::info!("{message}");
        }
    }
}

pub fn should_retry_with_fresh_state(loaded_state: &State) -> bool {
    !loaded_state.device_id.is_empty()
        && !loaded_state.access_token.is_empty()
        && !loaded_state.private_key.is_empty()
}

pub fn printable_value(value: &str) -> &str {
    if value.is_empty() {
        "n/a"
    } else {
        value
    }
}
