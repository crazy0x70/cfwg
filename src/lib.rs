#![forbid(unsafe_code)]

pub mod app;
pub mod health;
pub mod prober;
pub mod runtime_config;
pub mod status;
pub mod supervisor;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cfwg_socks5::{
    load_file_config, write_file_config, AuthConfig as Socks5AuthConfig, FileConfig, Server,
};
use cfwg_warp::bootstrap::{Bootstrapper, LegacyBootstrapper};
use cfwg_warp::config::{load_from_env as load_warp_config_from_env, Config, StackMode};
use cfwg_warp::network::{LegacyNetworkManager, NetworkManager};
use cfwg_warp::router::{Manager as RouterManager, RouteManager};
use cfwg_warp::state::Store as StateStore;
use cfwg_warp::system::ExecRunner;
use cfwg_warp::warpapi::{Client as WarpApiClient, WarpApi};
use cfwg_warp::wgdev::{Manager as WgDeviceManager, WireGuardDeviceManager};
use reqwest::{Client as HttpClient, StatusCode};
use tokio::net::TcpListener;

pub use app::{App, AppError, Dependencies, LogSink, ShutdownSignal};
pub use prober::{
    build_probe_targets, new_socks5_http_client, HttpProber, ProbeTarget, Prober, ProberError,
    DEFAULT_LEGACY_PROBE_HOST, DEFAULT_LEGACY_PROBE_URL_V4, DEFAULT_LEGACY_PROBE_URL_V6,
};
pub use runtime_config::{
    health_listen_addr_from_url, parse_supervisor_mode, parse_u16_or_default, parse_u64_or_default,
    parse_usize_or_default, parse_warp_backend, RuntimeConfig, RuntimeConfigError, SupervisorMode,
    WarpBackend, DEFAULT_HEALTHCHECK_URL, DEFAULT_PROXY_BINARY_PATH, DEFAULT_PROXY_PORT,
    DEFAULT_PROXY_PUBLIC_HOST, DEFAULT_PROXY_PUBLIC_PORT, DEFAULT_SOCKS5_MAX_CONNECTIONS,
    DEFAULT_SOCKS5_UDP_TIMEOUT_SECS, DEFAULT_STATE_DIR,
};
pub use status::{Readiness, Snapshot, Status, StatusSource};
pub use supervisor::{
    local_readiness_address, InProcessSupervisor, SubprocessSupervisor, Supervisor, SupervisorError,
};

const HEALTHCHECK_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_SERVER_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("{0}")]
    InvalidArgs(String),
    #[error("unknown subcommand {0:?}")]
    UnknownSubcommand(String),
    #[error(transparent)]
    RuntimeConfig(#[from] RuntimeConfigError),
    #[error(transparent)]
    Warp(#[from] cfwg_warp::WarpError),
    #[error(transparent)]
    Socks5(#[from] cfwg_socks5::Socks5Error),
    #[error(transparent)]
    Prober(#[from] ProberError),
    #[error(transparent)]
    App(#[from] AppError),
    #[error("healthcheck request failed: {0}")]
    HealthcheckRequest(String),
    #[error("healthcheck returned status {0}")]
    HealthcheckStatus(u16),
    #[error("serve health endpoints: {0}")]
    HealthServer(String),
    #[error("shutdown health server: {0}")]
    HealthServerShutdown(String),
}

pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

pub type WarpApiFactory =
    Arc<dyn Fn(&str) -> Result<Arc<dyn WarpApi>, cfwg_warp::WarpError> + Send + Sync>;
pub type WgManagerFactory = Arc<dyn Fn() -> Arc<dyn WireGuardDeviceManager> + Send + Sync>;
pub type RouteManagerFactory = Arc<dyn Fn() -> Arc<dyn RouteManager> + Send + Sync>;
pub type ProberFactory = Arc<
    dyn Fn(&str, StackMode, &str, &str, &str, &str) -> Result<Arc<dyn Prober>, ProberError>
        + Send
        + Sync,
>;
pub type SupervisorFactory = Arc<dyn Fn(&RuntimeConfig) -> Arc<dyn Supervisor> + Send + Sync>;

#[derive(Clone, Default)]
pub struct RuntimeFactories {
    pub warp_api: Option<WarpApiFactory>,
    pub wg_manager: Option<WgManagerFactory>,
    pub route_manager: Option<RouteManagerFactory>,
    pub prober: Option<ProberFactory>,
    pub supervisor: Option<SupervisorFactory>,
    pub logger: Option<LogSink>,
}

pub fn build_default_supervisor(cfg: &RuntimeConfig) -> Arc<dyn Supervisor> {
    match cfg.supervisor_mode {
        SupervisorMode::InProcess => Arc::new(InProcessSupervisor::new(
            cfg.socks5_udp_timeout,
            cfg.socks5_max_connections,
        )),
        SupervisorMode::Subprocess => Arc::new(SubprocessSupervisor::new(&cfg.proxy_binary_path)),
    }
}

pub fn build_default_prober(
    server_addr: &str,
    stack: StackMode,
    username: &str,
    password: &str,
    probe_url: &str,
    probe_host: &str,
) -> Result<HttpProber, ProberError> {
    HttpProber::from_socks5_config(
        server_addr,
        stack,
        username,
        password,
        probe_url,
        probe_host,
    )
}

pub fn write_socks5_config(
    path: &Path,
    cfg: &Config,
    public_host: &str,
    public_port: u16,
    allow_udp: bool,
    upstream_socks5_addr: &str,
) -> Result<PathBuf, AppError> {
    let effective_public_port = if public_port == 0 {
        DEFAULT_PROXY_PUBLIC_PORT
    } else {
        public_port
    };
    let effective_public_host = if public_host.is_empty() {
        DEFAULT_PROXY_PUBLIC_HOST.to_string()
    } else {
        public_host.to_string()
    };

    let auth = if cfg.auth.enabled {
        Some(Socks5AuthConfig::new(
            cfg.auth.username.clone(),
            cfg.auth.password.clone(),
        ))
    } else {
        None
    };

    let file_cfg = FileConfig {
        listen_addr: format!(":{DEFAULT_PROXY_PORT}"),
        public_host: effective_public_host,
        public_port: effective_public_port,
        allow_udp,
        upstream_socks5_addr: upstream_socks5_addr.to_string(),
        auth,
    };

    write_file_config(path, &file_cfg)
        .map_err(|err| AppError::WriteProxyConfig(err.to_string()))?;
    Ok(path.to_path_buf())
}

pub fn build_runtime_dependencies(
    getenv: EnvLookup,
    cfg: &RuntimeConfig,
    status: Arc<Status>,
    factories: &RuntimeFactories,
) -> Result<Dependencies, DaemonError> {
    match cfg.backend {
        WarpBackend::Legacy => build_legacy_runtime_dependencies(getenv, cfg, status, factories),
    }
}

fn build_legacy_runtime_dependencies(
    getenv: EnvLookup,
    cfg: &RuntimeConfig,
    status: Arc<Status>,
    factories: &RuntimeFactories,
) -> Result<Dependencies, DaemonError> {
    let store = StateStore::new(&cfg.state_dir);

    let supervisor: Arc<dyn Supervisor> = match &factories.supervisor {
        Some(factory) => factory(cfg),
        None => build_default_supervisor(cfg),
    };

    let warp_api: Arc<dyn WarpApi> = match &factories.warp_api {
        Some(factory) => factory(&cfg.warp_api_base_url)?,
        None => Arc::new(WarpApiClient::new(&cfg.warp_api_base_url, None)?),
    };
    let bootstrapper: Arc<dyn Bootstrapper> = Arc::new(LegacyBootstrapper::new(warp_api));

    let wg_manager: Arc<dyn WireGuardDeviceManager> = match &factories.wg_manager {
        Some(factory) => factory(),
        None => Arc::new(WgDeviceManager::new(ExecRunner)),
    };
    let route_manager: Arc<dyn RouteManager> = match &factories.route_manager {
        Some(factory) => factory(),
        None => Arc::new(RouterManager::new(ExecRunner)),
    };
    let network_manager: Arc<dyn NetworkManager> = Arc::new(LegacyNetworkManager::new(
        &cfg.legacy_device_name,
        cfg.legacy_mtu,
        wg_manager,
        route_manager,
    ));

    let stack = load_warp_config_from_env(|key| getenv(key))
        .map(|c| c.proxy_stack)
        .unwrap_or(StackMode::Dual);
    let username = getenv("uname").unwrap_or_default();
    let password = getenv("upwd").unwrap_or_default();
    let probe_server_addr = format!("127.0.0.1:{DEFAULT_PROXY_PORT}");

    let prober: Arc<dyn Prober> = match &factories.prober {
        Some(factory) => factory(
            &probe_server_addr,
            stack,
            &username,
            &password,
            &cfg.legacy_probe_url,
            &cfg.legacy_probe_host,
        )?,
        None => Arc::new(build_default_prober(
            &probe_server_addr,
            stack,
            &username,
            &password,
            &cfg.legacy_probe_url,
            &cfg.legacy_probe_host,
        )?),
    };

    let config_getenv = Arc::clone(&getenv);
    let load_store = store.clone();
    let save_store = store;
    let socks5_config_path = cfg.socks5_config_path.clone();
    let public_host = cfg.proxy_public_host.clone();
    let public_port = cfg.proxy_public_port;

    Ok(Dependencies {
        config_loader: Box::new(move || load_warp_config_from_env(|key| config_getenv(key))),
        state_loader: Box::new(move || load_store.load()),
        state_saver: Box::new(move |state| save_store.save(state)),
        bootstrapper,
        network_manager,
        proxy_config_writer: Box::new(move |app_cfg| {
            write_socks5_config(
                &socks5_config_path,
                app_cfg,
                &public_host,
                public_port,
                true,
                "",
            )
        }),
        supervisor,
        prober,
        status,
        logger: factories.logger.clone(),
    })
}

pub async fn healthcheck(url: &str) -> Result<(), DaemonError> {
    let client = HttpClient::builder()
        .use_rustls_tls()
        .no_proxy()
        .timeout(HEALTHCHECK_TIMEOUT)
        .build()
        .map_err(|err| DaemonError::HealthcheckRequest(err.to_string()))?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|err| DaemonError::HealthcheckRequest(err.to_string()))?;

    if resp.status() != StatusCode::OK {
        return Err(DaemonError::HealthcheckStatus(resp.status().as_u16()));
    }

    Ok(())
}

pub async fn run_socks5_server(
    shutdown: ShutdownSignal,
    config_path: &Path,
    udp_timeout: Duration,
    max_connections: usize,
) -> Result<(), DaemonError> {
    let mut cfg = load_file_config(config_path)?;
    if !udp_timeout.is_zero() {
        cfg = cfg.with_udp_timeout(udp_timeout);
    }
    if max_connections > 0 {
        cfg = cfg.with_max_connections(max_connections);
    }

    let mut server = Server::new(cfg);
    server.start().await?;
    shutdown.cancelled().await;
    server.shutdown().await;
    Ok(())
}

pub async fn run_with_env<F>(
    shutdown: ShutdownSignal,
    args: &[String],
    getenv: F,
) -> Result<(), DaemonError>
where
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    run_with_env_and_factories(shutdown, args, getenv, &RuntimeFactories::default()).await
}

pub async fn run_with_env_and_factories<F>(
    shutdown: ShutdownSignal,
    args: &[String],
    getenv: F,
    factories: &RuntimeFactories,
) -> Result<(), DaemonError>
where
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let getenv: EnvLookup = Arc::new(getenv);

    if let Some(subcommand) = args.first().map(String::as_str) {
        if subcommand == "serve-socks5" {
            if args.len() != 2 {
                return Err(DaemonError::InvalidArgs(
                    "serve-socks5 requires exactly one config path argument".to_string(),
                ));
            }
            let udp_timeout = Duration::from_secs(parse_u64_or_default(
                getenv("SOCKS5_UDP_TIMEOUT_SECS").as_deref(),
                DEFAULT_SOCKS5_UDP_TIMEOUT_SECS,
            ));
            let max_connections = parse_usize_or_default(
                getenv("SOCKS5_MAX_CONNECTIONS").as_deref(),
                DEFAULT_SOCKS5_MAX_CONNECTIONS,
            );
            return run_socks5_server(shutdown, Path::new(&args[1]), udp_timeout, max_connections)
                .await;
        }
    }

    let cfg = RuntimeConfig::load_from_env(|key| getenv(key))?;

    if let Some(subcommand) = args.first().map(String::as_str) {
        if subcommand == "healthcheck" {
            return healthcheck(&cfg.healthcheck_url).await;
        }
        return Err(DaemonError::UnknownSubcommand(subcommand.to_string()));
    }

    let status = Arc::new(Status::now());
    let deps = build_runtime_dependencies(getenv, &cfg, Arc::clone(&status), factories)?;
    let application = App::new(deps);

    let listener = TcpListener::bind(&cfg.health_listen_addr)
        .await
        .map_err(|err| DaemonError::HealthServer(err.to_string()))?;

    let run_shutdown = ShutdownSignal::new();
    let health_shutdown = ShutdownSignal::new();

    // Forward external shutdown into run_shutdown.
    let ext_shutdown = shutdown.clone();
    let app_shutdown_forwarder = run_shutdown.clone();
    let forwarder_task = tokio::spawn(async move {
        ext_shutdown.cancelled().await;
        app_shutdown_forwarder.cancel();
    });

    let server_shutdown_trigger = health_shutdown.clone();
    let server_app_cancel = run_shutdown.clone();
    let server_status: Arc<dyn StatusSource> = status;
    let mut server_task = tokio::spawn(async move {
        let res = health::serve_with_listener(listener, server_status, async move {
            server_shutdown_trigger.cancelled().await;
        })
        .await;
        if let Err(err) = res {
            server_app_cancel.cancel();
            return Err(DaemonError::HealthServer(err.to_string()));
        }
        Ok(())
    });

    let app_shutdown = run_shutdown.clone();
    let mut app_task = tokio::spawn(async move { application.run(app_shutdown).await });

    let mut run_err: Option<DaemonError> = None;
    let mut server_already_finished = false;

    tokio::select! {
        app_res = &mut app_task => {
            match app_res {
                Ok(Ok(())) => {}
                Ok(Err(err)) => run_err = Some(DaemonError::App(err)),
                Err(err) => run_err = Some(DaemonError::App(AppError::ProxyExitedUnexpectedly(err.to_string()))),
            }
        }
        server_res = &mut server_task => {
            server_already_finished = true;
            if let Ok(Err(err)) = server_res {
                run_err = Some(err);
            } else if let Err(err) = server_res {
                run_err = Some(DaemonError::HealthServer(err.to_string()));
            }
            run_shutdown.cancel();
            let _ = app_task.await;
        }
    }

    forwarder_task.abort();
    health_shutdown.cancel();

    if !server_already_finished {
        match tokio::time::timeout(HEALTH_SERVER_SHUTDOWN_TIMEOUT, server_task).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(err))) => {
                if run_err.is_none() {
                    run_err = Some(err);
                }
            }
            Ok(Err(err)) => {
                if run_err.is_none() {
                    run_err = Some(DaemonError::HealthServerShutdown(err.to_string()));
                }
            }
            Err(_) => {
                if run_err.is_none() {
                    run_err = Some(DaemonError::HealthServerShutdown(
                        "timed out waiting for health server shutdown".to_string(),
                    ));
                }
            }
        }
    }

    match run_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}
