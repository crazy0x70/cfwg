#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use cfwg::{
    App, DEFAULT_LEGACY_PROBE_HOST, DEFAULT_LEGACY_PROBE_URL_V4, DEFAULT_LEGACY_PROBE_URL_V6,
    DEFAULT_PROXY_PORT, Dependencies, HttpProber, InProcessSupervisor, ProbeTarget, Prober,
    ProberError, Readiness, RuntimeConfig, RuntimeFactories, ShutdownSignal, Status, StatusSource,
    SubprocessSupervisor, Supervisor, SupervisorError, SupervisorMode, WarpBackend,
    build_default_prober, build_default_supervisor, build_runtime_dependencies, health,
    healthcheck, run_with_env, run_with_env_and_factories, write_socks5_config,
};
use cfwg_socks5::{
    AuthConfig as Socks5AuthConfig, Config as Socks5Config, Dialer, FileConfig, Server,
    write_file_config,
};
use cfwg_warp::WarpError;
use cfwg_warp::bootstrap::Bootstrapper;
use cfwg_warp::config::{AuthConfig, Config, StackMode};
use cfwg_warp::network::NetworkManager;
use cfwg_warp::router::{Plan, RouteManager};
use cfwg_warp::state::State;
use cfwg_warp::warpapi::{
    Account, Device, DeviceConfig, Endpoint, Interface, InterfaceAddresses, LicenseUpdateInput,
    Peer, RegistrationInput, WarpApi,
};
use cfwg_warp::wgdev::{DesiredConfig, WireGuardDeviceManager};
use chrono::{TimeZone, Utc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("cfwg-it-{prefix}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn pick_free_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

async fn spawn_http_server(router: Router) -> (SocketAddr, ShutdownSignal) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = ShutdownSignal::new();
    let shutdown_clone = shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                shutdown_clone.cancelled().await;
            })
            .await;
    });
    (addr, shutdown)
}

async fn start_uppercase_tcp_echo_server() -> (SocketAddr, ShutdownSignal) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = ShutdownSignal::new();
    let shutdown_clone = shutdown.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_clone.cancelled() => break,
                accept_res = listener.accept() => {
                    let Ok((mut stream, _)) = accept_res else {
                        break;
                    };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => {
                                    let upper = String::from_utf8_lossy(&buf[..n]).to_uppercase();
                                    if stream.write_all(upper.as_bytes()).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    (addr, shutdown)
}

fn legacy_state_device_fixture() -> Device {
    Device {
        id: "device-id".to_string(),
        token: "access-token".to_string(),
        key: "public-key".to_string(),
        key_type: "curve25519".to_string(),
        tunnel_type: "wireguard".to_string(),
        created: "2026-04-09T00:00:00Z".to_string(),
        updated: "2026-04-09T00:00:01Z".to_string(),
        warp_enabled: true,
        policy: Default::default(),
        account: Account {
            license: String::new(),
        },
        config: DeviceConfig {
            client_id: "client-id".to_string(),
            interface: Interface {
                addresses: InterfaceAddresses {
                    v4: "172.16.0.2".to_string(),
                    v6: "2606:4700:110:85c4:e805:abea:31e5:7b51".to_string(),
                },
            },
            peers: vec![Peer {
                public_key: "peer-public-key".to_string(),
                endpoint: Endpoint {
                    host: "engage.cloudflareclient.com:2408".to_string(),
                    v4: "162.159.192.8:2408".to_string(),
                    v6: "[2606:4700:d0::a29f:c008]:2408".to_string(),
                    ports: vec![2408],
                },
            }],
        },
    }
}

struct FakeWarpApi {
    register_device: Device,
    source_device: Device,
}

#[async_trait]
impl WarpApi for FakeWarpApi {
    async fn register(&self, _input: RegistrationInput) -> Result<Device, WarpError> {
        Ok(self.register_device.clone())
    }

    async fn get_source_device(&self, _device_id: &str, _token: &str) -> Result<Device, WarpError> {
        Ok(self.source_device.clone())
    }

    async fn update_license(&self, _input: LicenseUpdateInput) -> Result<(), WarpError> {
        Ok(())
    }

    async fn set_warp_enabled(
        &self,
        _device_id: &str,
        _token: &str,
        _enabled: bool,
    ) -> Result<(), WarpError> {
        Ok(())
    }
}

struct StubWgManager;

#[async_trait]
impl WireGuardDeviceManager for StubWgManager {
    async fn apply(&self, _cfg: &DesiredConfig) -> Result<(), WarpError> {
        Ok(())
    }

    async fn delete(&self, _name: &str) -> Result<(), WarpError> {
        Ok(())
    }
}

struct StubRouteManager;

#[async_trait]
impl RouteManager for StubRouteManager {
    async fn apply(&self, _interface_name: &str, _plan: &Plan) -> Result<(), WarpError> {
        Ok(())
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        Ok(())
    }
}

struct NoopProber;

#[async_trait]
impl Prober for NoopProber {
    async fn check(&self) -> Result<(), ProberError> {
        Ok(())
    }
}

struct IdleSupervisor {
    exit_notify: Notify,
}

impl IdleSupervisor {
    fn new() -> Self {
        Self {
            exit_notify: Notify::new(),
        }
    }
}

#[async_trait]
impl Supervisor for IdleSupervisor {
    async fn start(&self, _config_path: &Path) -> Result<(), SupervisorError> {
        Ok(())
    }

    async fn stop(&self) -> Result<(), SupervisorError> {
        self.exit_notify.notify_waiters();
        Ok(())
    }

    async fn wait_done(&self) -> Option<Result<(), SupervisorError>> {
        self.exit_notify.notified().await;
        Some(Ok(()))
    }
}

// =========================================================================
// CLI, runtime_config, and run_with_env tests (from main_test.go)
// =========================================================================

#[tokio::test]
async fn run_with_env_healthcheck_uses_configured_url() {
    let router = Router::new().route("/readyz", get(|| async { (StatusCode::OK, "ready") }));
    let (addr, shutdown_srv) = spawn_http_server(router).await;
    let url = format!("http://{addr}/readyz");

    let url_for_env = url.clone();
    let res = run_with_env(
        ShutdownSignal::new(),
        &["healthcheck".to_string()],
        move |key| (key == "HEALTHCHECK_URL").then(|| url_for_env.clone()),
    )
    .await;
    shutdown_srv.cancel();

    assert!(res.is_ok(), "expected healthcheck to succeed, got {res:?}");
}

#[tokio::test]
async fn run_with_env_healthcheck_fails_on_503() {
    let router = Router::new().route(
        "/readyz",
        get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "not ready\n") }),
    );
    let (addr, shutdown_srv) = spawn_http_server(router).await;
    let url = format!("http://{addr}/readyz");

    let err = run_with_env(
        ShutdownSignal::new(),
        &["healthcheck".to_string()],
        move |key| (key == "HEALTHCHECK_URL").then(|| url.clone()),
    )
    .await
    .expect_err("expected 503 healthcheck to fail");
    shutdown_srv.cancel();

    assert!(err.to_string().contains("503"), "unexpected error: {err}");
}

#[tokio::test]
async fn run_with_env_rejects_unknown_subcommand_and_bad_serve_args() {
    let err = run_with_env(ShutdownSignal::new(), &["unknown-cmd".to_string()], |_| {
        None
    })
    .await
    .expect_err("unknown subcommand should fail");
    assert_eq!(err.to_string(), r#"unknown subcommand "unknown-cmd""#);

    let err = run_with_env(ShutdownSignal::new(), &["serve-socks5".to_string()], |_| {
        None
    })
    .await
    .expect_err("serve-socks5 without path should fail");
    assert!(
        err.to_string()
            .contains("serve-socks5 requires exactly one config path argument"),
        "unexpected error: {err}"
    );
}

#[test]
fn load_runtime_config_backend_and_overrides() {
    let cfg = RuntimeConfig::load_from_env(|_| None).unwrap();
    assert_eq!(cfg.backend, WarpBackend::Legacy);
    assert_eq!(cfg.supervisor_mode, SupervisorMode::InProcess);

    let cfg = RuntimeConfig::load_from_env(|k| match k {
        "WARP_BACKEND" => Some("legacy".to_string()),
        "PROXY_PUBLIC_PORT" => Some("18080".to_string()),
        "WARP_CONNECTIVITY_PROBE_URL" => Some("https://example.com/trace".to_string()),
        "WARP_CONNECTIVITY_PROBE_HOST" => Some("trace.example.com".to_string()),
        "SOCKS5_UDP_TIMEOUT_SECS" => Some("120".to_string()),
        "SOCKS5_MAX_CONNECTIONS" => Some("4096".to_string()),
        "WARP_SUPERVISOR_MODE" => Some("subproc".to_string()),
        _ => None,
    })
    .unwrap();
    assert_eq!(cfg.backend, WarpBackend::Legacy);
    assert_eq!(cfg.supervisor_mode, SupervisorMode::Subprocess);
    assert_eq!(cfg.proxy_public_port, 18080);
    assert_eq!(cfg.legacy_probe_url, "https://example.com/trace");
    assert_eq!(cfg.legacy_probe_host, "trace.example.com");
    assert_eq!(cfg.socks5_udp_timeout, Duration::from_secs(120));
    assert_eq!(cfg.socks5_max_connections, 4096);

    let err = RuntimeConfig::load_from_env(|k| (k == "WARP_BACKEND").then(|| "broken".to_string()))
        .expect_err("invalid backend should fail");
    assert_eq!(err.to_string(), "WARP_BACKEND must be legacy");
}

#[tokio::test]
async fn run_with_env_starts_runtime_and_writes_artifacts() {
    let tmp = TestTempDir::new("runtime-artifacts");
    let state_dir = tmp.path().to_path_buf();
    let runtime_dir = state_dir.join("runtime");
    let socks5_config_path = runtime_dir.join("socks5.json");
    let health_addr = pick_free_address().await;
    let health_url = format!("http://{health_addr}/readyz");

    let factories = RuntimeFactories {
        warp_api: Some(Arc::new(|_| {
            Ok(Arc::new(FakeWarpApi {
                register_device: legacy_state_device_fixture(),
                source_device: legacy_state_device_fixture(),
            }))
        })),
        wg_manager: Some(Arc::new(|| Arc::new(StubWgManager))),
        route_manager: Some(Arc::new(|| Arc::new(StubRouteManager))),
        prober: Some(Arc::new(|_, _, _, _, _, _| Ok(Arc::new(NoopProber)))),
        supervisor: Some(Arc::new(|_| Arc::new(IdleSupervisor::new()))),
        logger: Some(Arc::new(|_| {})),
    };

    let shutdown = ShutdownSignal::new();
    let env_map: HashMap<&'static str, String> = HashMap::from([
        ("WARP_STATE_DIR", state_dir.to_string_lossy().into_owned()),
        (
            "WARP_RUNTIME_DIR",
            runtime_dir.to_string_lossy().into_owned(),
        ),
        (
            "SOCKS5_CONFIG_PATH",
            socks5_config_path.to_string_lossy().into_owned(),
        ),
        ("HEALTHCHECK_URL", health_url.clone()),
    ]);

    let run_shutdown = shutdown.clone();
    let mut handle = tokio::spawn(async move {
        run_with_env_and_factories(
            run_shutdown,
            &[],
            move |key| env_map.get(key).cloned(),
            &factories,
        )
        .await
    });

    let state_path = state_dir.join("state.json");
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if socks5_config_path.exists()
            && state_path.exists()
            && healthcheck(&health_url).await.is_ok()
        {
            break;
        }
        if handle.is_finished() {
            let res = handle.await.unwrap();
            panic!("runtime exited early: {res:?}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(socks5_config_path.exists(), "socks5.json should be written");
    assert!(state_path.exists(), "state.json should be written");
    healthcheck(&health_url)
        .await
        .expect("runtime should become healthy");

    shutdown.cancel();

    let result = tokio::time::timeout(Duration::from_secs(3), &mut handle)
        .await
        .expect("timed out waiting for runtime shutdown")
        .expect("runtime task panicked");
    assert!(result.is_ok(), "expected clean shutdown, got {result:?}");
}

#[tokio::test]
async fn run_with_env_serve_socks5_subcommand() {
    let tmp = TestTempDir::new("serve-socks5");
    let config_path = tmp.path().join("socks5.json");
    let listen_addr = pick_free_address().await;

    write_file_config(
        &config_path,
        &FileConfig {
            listen_addr: listen_addr.to_string(),
            public_host: "127.0.0.1".to_string(),
            public_port: 0,
            allow_udp: false,
            upstream_socks5_addr: String::new(),
            auth: None,
        },
    )
    .unwrap();

    let shutdown = ShutdownSignal::new();
    let task_shutdown = shutdown.clone();
    let cfg_str = config_path.to_string_lossy().into_owned();
    let handle = tokio::spawn(async move {
        run_with_env(
            task_shutdown,
            &["serve-socks5".to_string(), cfg_str],
            |_| None,
        )
        .await
    });

    let mut conn = wait_for_tcp_connect(listen_addr).await;
    conn.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut reply = [0u8; 2];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0x00]);
    drop(conn);

    shutdown.cancel();
    let res = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("timed out waiting for serve-socks5 shutdown")
        .expect("serve-socks5 task panicked");
    assert!(res.is_ok(), "expected clean shutdown, got {res:?}");
}

#[tokio::test]
async fn run_with_env_serve_socks5_subcommand_uses_configured_socks5_upstream() {
    let (echo_addr, echo_shutdown) = start_uppercase_tcp_echo_server().await;

    let mut upstream = Server::new(
        Socks5Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(false),
    );
    upstream.start().await.unwrap();
    let upstream_addr = upstream.tcp_addr().unwrap();

    let tmp = TestTempDir::new("serve-socks5-upstream");
    let config_path = tmp.path().join("socks5-upstream.json");
    let listen_addr = pick_free_address().await;

    write_file_config(
        &config_path,
        &FileConfig {
            listen_addr: listen_addr.to_string(),
            public_host: "127.0.0.1".to_string(),
            public_port: 0,
            allow_udp: false,
            upstream_socks5_addr: upstream_addr.to_string(),
            auth: None,
        },
    )
    .unwrap();

    let shutdown = ShutdownSignal::new();
    let task_shutdown = shutdown.clone();
    let cfg_str = config_path.to_string_lossy().into_owned();
    let handle = tokio::spawn(async move {
        run_with_env(
            task_shutdown,
            &["serve-socks5".to_string(), cfg_str],
            |_| None,
        )
        .await
    });

    let _ = wait_for_tcp_connect(listen_addr).await;

    let dialer = Dialer::new(listen_addr.to_string()).with_timeout(Duration::from_secs(5));
    let mut conn = dialer.connect(&echo_addr.to_string()).await.unwrap();

    let payload = b"hello runtime wiring";
    conn.write_all(payload).await.unwrap();

    let mut reply = vec![0u8; payload.len()];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, b"HELLO RUNTIME WIRING");
    drop(conn);

    shutdown.cancel();
    let res = tokio::time::timeout(Duration::from_secs(3), handle)
        .await
        .expect("timed out waiting for chained serve-socks5 shutdown")
        .unwrap();
    assert!(res.is_ok(), "expected clean shutdown, got {res:?}");

    upstream.shutdown().await;
    echo_shutdown.cancel();
}

// =========================================================================
// Prober tests (from prober_test.go + SOCKS5 end-to-end probe)
// =========================================================================

#[tokio::test]
async fn http_prober_check_uses_host_header() {
    let seen_host = Arc::new(Mutex::new(String::new()));
    let seen_clone = Arc::clone(&seen_host);

    let router = Router::new().route(
        "/cdn-cgi/trace",
        get(move |headers: HeaderMap| {
            let seen = Arc::clone(&seen_clone);
            async move {
                let host = headers
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *seen.lock().unwrap() = host;
                (StatusCode::OK, "fl=1\nwarp=on\n")
            }
        }),
    );
    let (addr, shutdown_srv) = spawn_http_server(router).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let prober = HttpProber::new(
        vec![ProbeTarget::new(
            format!("http://{addr}/cdn-cgi/trace"),
            "cloudflare.com",
        )],
        client,
    )
    .with_retry(Duration::from_secs(1), Duration::from_millis(50));

    prober.check().await.expect("prober should succeed");
    shutdown_srv.cancel();

    assert_eq!(*seen_host.lock().unwrap(), "cloudflare.com");
}

#[tokio::test]
async fn http_prober_check_falls_back_to_second_target() {
    let primary_router = Router::new().route(
        "/trace",
        get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "not ready") }),
    );
    let (primary_addr, primary_shutdown) = spawn_http_server(primary_router).await;

    let fallback_host = Arc::new(Mutex::new(String::new()));
    let fallback_host_clone = Arc::clone(&fallback_host);
    let fallback_router = Router::new().route(
        "/trace",
        get(move |headers: HeaderMap| {
            let seen = Arc::clone(&fallback_host_clone);
            async move {
                let host = headers
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                *seen.lock().unwrap() = host;
                (StatusCode::OK, "warp=on")
            }
        }),
    );
    let (fallback_addr, fallback_shutdown) = spawn_http_server(fallback_router).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let prober = HttpProber::new(
        vec![
            ProbeTarget::new(format!("http://{primary_addr}/trace"), "cloudflare.com"),
            ProbeTarget::new(format!("http://{fallback_addr}/trace"), "cloudflare.com"),
        ],
        client,
    )
    .with_retry(Duration::from_secs(1), Duration::from_millis(50));

    prober
        .check()
        .await
        .expect("prober fallback target should succeed");
    primary_shutdown.cancel();
    fallback_shutdown.cancel();

    assert_eq!(*fallback_host.lock().unwrap(), "cloudflare.com");
}

#[tokio::test]
async fn http_prober_rejects_response_without_warp_on() {
    let router = Router::new().route("/trace", get(|| async { (StatusCode::OK, "warp=off") }));
    let (addr, shutdown_srv) = spawn_http_server(router).await;

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let prober = HttpProber::new(
        vec![ProbeTarget::new(
            format!("http://{addr}/trace"),
            "cloudflare.com",
        )],
        client,
    )
    .with_retry(Duration::from_millis(120), Duration::from_millis(30));

    let err = prober
        .check()
        .await
        .expect_err("expected warp=off response to fail");
    shutdown_srv.cancel();

    assert!(
        err.to_string().contains("does not confirm warp tunnel"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn http_prober_routes_through_authenticated_socks5_server() {
    let router = Router::new().route(
        "/cdn-cgi/trace",
        get(|headers: HeaderMap| async move {
            let host = headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if host == "cloudflare.com" {
                (StatusCode::OK, "warp=on")
            } else {
                (StatusCode::BAD_REQUEST, "wrong host")
            }
        }),
    );
    let (trace_addr, trace_shutdown) = spawn_http_server(router).await;

    let mut socks = Server::new(
        Socks5Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(false)
            .with_auth(Some(Socks5AuthConfig::new("alice", "s3cret"))),
    );
    socks.start().await.unwrap();
    let socks_addr = socks.tcp_addr().unwrap();

    let prober = HttpProber::from_socks5_config(
        &socks_addr.to_string(),
        StackMode::Dual,
        "alice",
        "s3cret",
        &format!("http://{trace_addr}/cdn-cgi/trace"),
        "cloudflare.com",
    )
    .unwrap()
    .with_retry(Duration::from_secs(2), Duration::from_millis(50));

    prober
        .check()
        .await
        .expect("authenticated socks5 probe should succeed");

    // Wrong credentials must fail.
    let bad_prober = HttpProber::from_socks5_config(
        &socks_addr.to_string(),
        StackMode::Dual,
        "alice",
        "wrong-pass",
        &format!("http://{trace_addr}/cdn-cgi/trace"),
        "cloudflare.com",
    )
    .unwrap()
    .with_retry(Duration::from_millis(120), Duration::from_millis(30));

    assert!(bad_prober.check().await.is_err());

    socks.shutdown().await;
    trace_shutdown.cancel();
}

// =========================================================================
// Backend wiring tests (from backend_wiring_test.go)
// =========================================================================

#[test]
fn build_runtime_dependencies_wires_legacy_backend_and_socks5_config() {
    let tmp = TestTempDir::new("wiring-legacy");
    let socks5_path = tmp.path().join("socks5.json");
    let cfg = RuntimeConfig {
        backend: WarpBackend::Legacy,
        supervisor_mode: SupervisorMode::InProcess,
        state_dir: tmp.path().join("state"),
        runtime_dir: tmp.path().join("runtime"),
        socks5_config_path: socks5_path.clone(),
        proxy_binary_path: PathBuf::from("/app/warp-socksd"),
        proxy_public_host: "127.0.0.1".to_string(),
        proxy_public_port: DEFAULT_PROXY_PORT,
        healthcheck_url: "http://127.0.0.1:9090/readyz".to_string(),
        health_listen_addr: "127.0.0.1:9090".to_string(),
        warp_api_base_url: "https://api.cloudflareclient.com".to_string(),
        legacy_device_name: "wgcf".to_string(),
        legacy_probe_url: String::new(),
        legacy_probe_host: String::new(),
        legacy_mtu: 1280,
        socks5_udp_timeout: Duration::from_secs(60),
        socks5_max_connections: 8192,
    };

    let status = Arc::new(Status::new(
        Utc.with_ymd_and_hms(2026, 4, 7, 8, 0, 0).unwrap(),
    ));
    let deps = build_runtime_dependencies(
        Arc::new(|_| None),
        &cfg,
        status,
        &RuntimeFactories::default(),
    )
    .expect("build dependencies");

    let rendered_path = (deps.proxy_config_writer)(&Config::default()).unwrap();
    assert_eq!(rendered_path, socks5_path);

    let raw = fs::read_to_string(&rendered_path).unwrap();
    let decoded: FileConfig = serde_json::from_str(&raw).unwrap();
    assert_eq!(decoded.listen_addr, ":1080");
    assert_eq!(decoded.public_host, "127.0.0.1");
    assert_eq!(decoded.public_port, DEFAULT_PROXY_PORT);
    assert!(decoded.auth.is_none());
    assert!(decoded.allow_udp);
    assert!(decoded.upstream_socks5_addr.is_empty());

    // Also verify auth rendering when enabled.
    let auth_cfg = Config {
        proxy_stack: StackMode::Dual,
        warp_license: String::new(),
        auth: AuthConfig {
            enabled: true,
            username: "user1".to_string(),
            password: "pass1".to_string(),
        },
    };
    let rendered_auth = write_socks5_config(
        &tmp.path().join("socks5-auth.json"),
        &auth_cfg,
        "10.0.0.1",
        18080,
        true,
        "",
    )
    .unwrap();
    let decoded_auth: FileConfig =
        serde_json::from_str(&fs::read_to_string(rendered_auth).unwrap()).unwrap();
    assert_eq!(decoded_auth.public_host, "10.0.0.1");
    assert_eq!(decoded_auth.public_port, 18080);
    assert_eq!(
        decoded_auth.auth,
        Some(Socks5AuthConfig::new("user1", "pass1"))
    );

    // Verify default prober targets for Dual, V6, and explicit overrides.
    let dual_prober =
        build_default_prober("127.0.0.1:1080", StackMode::Dual, "", "", "", "").unwrap();
    assert_eq!(dual_prober.targets().len(), 2);
    assert_eq!(dual_prober.targets()[0].url, DEFAULT_LEGACY_PROBE_URL_V4);
    assert_eq!(
        dual_prober.targets()[0].host_header,
        DEFAULT_LEGACY_PROBE_HOST
    );
    assert_eq!(dual_prober.targets()[1].url, DEFAULT_LEGACY_PROBE_URL_V6);
    assert_eq!(
        dual_prober.targets()[1].host_header,
        DEFAULT_LEGACY_PROBE_HOST
    );

    let v6_prober = build_default_prober("127.0.0.1:1080", StackMode::V6, "", "", "", "").unwrap();
    assert_eq!(v6_prober.targets().len(), 2);
    assert_eq!(v6_prober.targets()[0].url, DEFAULT_LEGACY_PROBE_URL_V6);
    assert_eq!(v6_prober.targets()[1].url, DEFAULT_LEGACY_PROBE_URL_V4);

    let override_prober = build_default_prober(
        "127.0.0.1:1080",
        StackMode::Dual,
        "",
        "",
        "https://example.com/trace",
        "trace.example.com",
    )
    .unwrap();
    assert_eq!(override_prober.targets().len(), 1);
    assert_eq!(
        override_prober.targets()[0].url,
        "https://example.com/trace"
    );
    assert_eq!(
        override_prober.targets()[0].host_header,
        "trace.example.com"
    );

    // Verify build_default_supervisor handles both modes without panic.
    let _inproc = build_default_supervisor(&cfg);
    let mut subproc_cfg = cfg;
    subproc_cfg.supervisor_mode = SupervisorMode::Subprocess;
    let _subproc = build_default_supervisor(&subproc_cfg);
}

// =========================================================================
// App lifecycle tests (from internal/app/app_test.go)
// =========================================================================

type EnsureDeviceFn = Box<dyn Fn(&Config, State) -> Result<State, WarpError> + Send + Sync>;
type NetworkApplyFn = Box<dyn Fn(&Config, &State) -> Result<(), WarpError> + Send + Sync>;
type NetworkCleanupFn = Box<dyn Fn() -> Result<(), WarpError> + Send + Sync>;
type SupervisorStartFn = Box<dyn Fn(&Path) -> Result<(), SupervisorError> + Send + Sync>;
type SupervisorStopFn = Box<dyn Fn() -> Result<(), SupervisorError> + Send + Sync>;

struct ClosureBootstrapper {
    f: EnsureDeviceFn,
}

#[async_trait]
impl Bootstrapper for ClosureBootstrapper {
    async fn ensure_device(&self, cfg: &Config, current: State) -> Result<State, WarpError> {
        (self.f)(cfg, current)
    }
}

struct ClosureNetworkManager {
    apply: NetworkApplyFn,
    cleanup: NetworkCleanupFn,
}

#[async_trait]
impl NetworkManager for ClosureNetworkManager {
    async fn apply(&self, cfg: &Config, state: &State) -> Result<(), WarpError> {
        (self.apply)(cfg, state)
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        (self.cleanup)()
    }
}

struct ClosureProber {
    f: Box<dyn Fn() -> Result<(), ProberError> + Send + Sync>,
}

#[async_trait]
impl Prober for ClosureProber {
    async fn check(&self) -> Result<(), ProberError> {
        (self.f)()
    }
}

struct RecordingStatus {
    states: Arc<Mutex<Vec<bool>>>,
    ready_notify: Arc<Notify>,
}

impl Readiness for RecordingStatus {
    fn set_ready(&self, ready: bool) {
        self.states.lock().unwrap().push(ready);
        if ready {
            self.ready_notify.notify_waiters();
        }
    }
}

struct MockSupervisor {
    on_start: SupervisorStartFn,
    on_stop: SupervisorStopFn,
    exit_rx: tokio::sync::Mutex<mpsc::Receiver<Result<(), SupervisorError>>>,
}

#[async_trait]
impl Supervisor for MockSupervisor {
    async fn start(&self, config_path: &Path) -> Result<(), SupervisorError> {
        (self.on_start)(config_path)
    }

    async fn stop(&self) -> Result<(), SupervisorError> {
        (self.on_stop)()
    }

    async fn wait_done(&self) -> Option<Result<(), SupervisorError>> {
        self.exit_rx.lock().await.recv().await
    }
}

#[tokio::test]
async fn app_run_starts_dependencies_in_order() {
    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let ready_states = Arc::new(Mutex::new(Vec::<bool>::new()));
    let ready_notify = Arc::new(Notify::new());
    let (_exit_tx, exit_rx) = mpsc::channel(1);

    let rec = |label: &'static str, order: &Arc<Mutex<Vec<String>>>| {
        order.lock().unwrap().push(label.to_string());
    };

    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);
    let o3 = Arc::clone(&order);
    let o4 = Arc::clone(&order);
    let o5 = Arc::clone(&order);
    let o6 = Arc::clone(&order);
    let o7 = Arc::clone(&order);
    let o8 = Arc::clone(&order);
    let o9 = Arc::clone(&order);
    let o10 = Arc::clone(&order);

    let app = App::new(Dependencies {
        config_loader: Box::new(move || {
            rec("config", &o1);
            Ok(Config {
                proxy_stack: StackMode::Dual,
                ..Default::default()
            })
        }),
        state_loader: Box::new(move || {
            rec("load-state", &o2);
            Ok(State {
                schema_version: 1,
                ..Default::default()
            })
        }),
        state_saver: Box::new(move |_| {
            rec("save-state", &o3);
            Ok(())
        }),
        bootstrapper: Arc::new(ClosureBootstrapper {
            f: Box::new(move |_, mut current| {
                rec("bootstrap", &o4);
                current.device_id = "device-1".to_string();
                Ok(current)
            }),
        }),
        network_manager: Arc::new(ClosureNetworkManager {
            apply: Box::new(move |_, _| {
                rec("network-apply", &o5);
                Ok(())
            }),
            cleanup: Box::new(move || {
                rec("network-cleanup", &o6);
                Ok(())
            }),
        }),
        proxy_config_writer: Box::new(move |_| {
            rec("write-proxy-config", &o7);
            Ok(PathBuf::from("/tmp/proxy.json"))
        }),
        supervisor: Arc::new(MockSupervisor {
            on_start: Box::new(move |_| {
                rec("start-proxy", &o8);
                Ok(())
            }),
            on_stop: Box::new(move || {
                rec("stop-proxy", &o9);
                Ok(())
            }),
            exit_rx: tokio::sync::Mutex::new(exit_rx),
        }),
        prober: Arc::new(ClosureProber {
            f: Box::new(move || {
                rec("probe", &o10);
                Ok(())
            }),
        }),
        status: Arc::new(RecordingStatus {
            states: Arc::clone(&ready_states),
            ready_notify: Arc::clone(&ready_notify),
        }),
        logger: Some(Arc::new(|_| {})),
    });

    let shutdown = ShutdownSignal::new();
    let run_shutdown = shutdown.clone();
    let handle = tokio::spawn(async move { app.run(run_shutdown).await });

    tokio::time::timeout(Duration::from_secs(2), ready_notify.notified())
        .await
        .expect("timed out waiting for ready notification");

    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "config",
            "load-state",
            "bootstrap",
            "save-state",
            "network-apply",
            "write-proxy-config",
            "start-proxy",
            "probe",
        ]
    );
    assert_eq!(*ready_states.lock().unwrap(), vec![true]);

    shutdown.cancel();

    let res = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("timed out waiting for app shutdown")
        .unwrap();
    assert!(res.is_ok(), "expected clean shutdown, got {res:?}");

    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "config",
            "load-state",
            "bootstrap",
            "save-state",
            "network-apply",
            "write-proxy-config",
            "start-proxy",
            "probe",
            "stop-proxy",
            "network-cleanup",
        ]
    );
    assert_eq!(*ready_states.lock().unwrap(), vec![true, false]);
}

#[tokio::test]
async fn app_run_emits_lifecycle_logs() {
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_sink = Arc::clone(&logs);
    let ready_notify = Arc::new(Notify::new());
    let (_exit_tx, exit_rx) = mpsc::channel(1);

    let app = App::new(Dependencies {
        config_loader: Box::new(|| {
            Ok(Config {
                proxy_stack: StackMode::Dual,
                ..Default::default()
            })
        }),
        state_loader: Box::new(|| {
            Ok(State {
                schema_version: 1,
                ..Default::default()
            })
        }),
        state_saver: Box::new(|_| Ok(())),
        bootstrapper: Arc::new(ClosureBootstrapper {
            f: Box::new(|_, _| {
                Ok(State {
                    schema_version: 1,
                    device_id: "device-1".to_string(),
                    access_token: "token-1".to_string(),
                    private_key: "private-1".to_string(),
                    ipv4: "172.16.0.2".to_string(),
                    ipv6: "2606:4700::2".to_string(),
                    peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
                    ..Default::default()
                })
            }),
        }),
        network_manager: Arc::new(ClosureNetworkManager {
            apply: Box::new(|_, _| Ok(())),
            cleanup: Box::new(|| Ok(())),
        }),
        proxy_config_writer: Box::new(|_| Ok(PathBuf::from("/tmp/proxy.json"))),
        supervisor: Arc::new(MockSupervisor {
            on_start: Box::new(|_| Ok(())),
            on_stop: Box::new(|| Ok(())),
            exit_rx: tokio::sync::Mutex::new(exit_rx),
        }),
        prober: Arc::new(NoopProber),
        status: Arc::new(RecordingStatus {
            states: Arc::new(Mutex::new(Vec::new())),
            ready_notify: Arc::clone(&ready_notify),
        }),
        logger: Some(Arc::new(move |msg| {
            logs_sink.lock().unwrap().push(msg.to_string());
        })),
    });

    let shutdown = ShutdownSignal::new();
    let run_shutdown = shutdown.clone();
    let handle = tokio::spawn(async move { app.run(run_shutdown).await });

    tokio::time::timeout(Duration::from_secs(2), ready_notify.notified())
        .await
        .expect("timed out waiting for ready");

    shutdown.cancel();
    handle.await.unwrap().unwrap();

    let joined = logs.lock().unwrap().join("\n");
    for expected in [
        "cfwg: starting runtime",
        "cfwg: warp device ready",
        "cfwg: proxy runtime started",
        "cfwg: runtime is ready",
        "cfwg: runtime stopped cleanly",
    ] {
        assert!(
            joined.contains(expected),
            "expected logs to contain {expected:?}, got:\n{joined}"
        );
    }
}

#[tokio::test]
async fn app_run_returns_error_when_supervisor_exits_unexpectedly() {
    let (exit_tx, exit_rx) = mpsc::channel(1);
    let tx_clone = exit_tx.clone();

    let app = App::new(Dependencies {
        config_loader: Box::new(|| Ok(Config::default())),
        state_loader: Box::new(|| {
            Ok(State {
                schema_version: 1,
                ..Default::default()
            })
        }),
        state_saver: Box::new(|_| Ok(())),
        bootstrapper: Arc::new(ClosureBootstrapper {
            f: Box::new(|_, s| Ok(s)),
        }),
        network_manager: Arc::new(ClosureNetworkManager {
            apply: Box::new(|_, _| Ok(())),
            cleanup: Box::new(|| Ok(())),
        }),
        proxy_config_writer: Box::new(|_| Ok(PathBuf::from("/tmp/proxy.json"))),
        supervisor: Arc::new(MockSupervisor {
            on_start: Box::new(move |_| {
                let _ = tx_clone.try_send(Err(SupervisorError::UnexpectedExit(
                    "proxy runtime crashed".to_string(),
                )));
                Ok(())
            }),
            on_stop: Box::new(|| Ok(())),
            exit_rx: tokio::sync::Mutex::new(exit_rx),
        }),
        prober: Arc::new(NoopProber),
        status: Arc::new(Status::now()),
        logger: Some(Arc::new(|_| {})),
    });

    let err = app
        .run(ShutdownSignal::new())
        .await
        .expect_err("expected unexpected supervisor exit error");
    assert!(
        err.to_string().contains("proxy runtime crashed"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn app_run_returns_error_when_probe_fails() {
    let (_exit_tx, exit_rx) = mpsc::channel(1);
    let app = App::new(Dependencies {
        config_loader: Box::new(|| Ok(Config::default())),
        state_loader: Box::new(|| {
            Ok(State {
                schema_version: 1,
                ..Default::default()
            })
        }),
        state_saver: Box::new(|_| Ok(())),
        bootstrapper: Arc::new(ClosureBootstrapper {
            f: Box::new(|_, s| Ok(s)),
        }),
        network_manager: Arc::new(ClosureNetworkManager {
            apply: Box::new(|_, _| Ok(())),
            cleanup: Box::new(|| Ok(())),
        }),
        proxy_config_writer: Box::new(|_| Ok(PathBuf::from("/tmp/proxy.json"))),
        supervisor: Arc::new(MockSupervisor {
            on_start: Box::new(|_| Ok(())),
            on_stop: Box::new(|| Ok(())),
            exit_rx: tokio::sync::Mutex::new(exit_rx),
        }),
        prober: Arc::new(ClosureProber {
            f: Box::new(|| Err(ProberError::Request("warp probe failed".to_string()))),
        }),
        status: Arc::new(Status::now()),
        logger: Some(Arc::new(|_| {})),
    });

    let err = app
        .run(ShutdownSignal::new())
        .await
        .expect_err("expected probe failure error");
    assert!(
        err.to_string().contains("warp probe failed"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn app_run_retries_with_fresh_state_after_probe_failure() {
    let order = Arc::new(Mutex::new(Vec::<String>::new()));
    let ready_states = Arc::new(Mutex::new(Vec::<bool>::new()));
    let ready_notify = Arc::new(Notify::new());
    let starts = Arc::new(AtomicUsize::new(0));
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let (_exit_tx, exit_rx) = mpsc::channel(1);

    let o_cfg = Arc::clone(&order);
    let o_load = Arc::clone(&order);
    let o_save = Arc::clone(&order);
    let o_boot = Arc::clone(&order);
    let o_net_apply = Arc::clone(&order);
    let o_net_clean = Arc::clone(&order);
    let o_write = Arc::clone(&order);
    let o_start = Arc::clone(&order);
    let o_stop = Arc::clone(&order);
    let o_probe = Arc::clone(&order);
    let starts_start = Arc::clone(&starts);
    let starts_probe = Arc::clone(&starts);
    let logs_sink = Arc::clone(&logs);

    let app = App::new(Dependencies {
        config_loader: Box::new(move || {
            o_cfg.lock().unwrap().push("config".to_string());
            Ok(Config {
                proxy_stack: StackMode::Dual,
                ..Default::default()
            })
        }),
        state_loader: Box::new(move || {
            o_load.lock().unwrap().push("load-state".to_string());
            Ok(State {
                schema_version: 1,
                device_id: "stale-device".to_string(),
                access_token: "stale-token".to_string(),
                private_key: "stale-private".to_string(),
                ..Default::default()
            })
        }),
        state_saver: Box::new(move |s| {
            o_save
                .lock()
                .unwrap()
                .push(format!("save-state:{}", s.device_id));
            Ok(())
        }),
        bootstrapper: Arc::new(ClosureBootstrapper {
            f: Box::new(move |_, mut current| {
                if current.device_id.is_empty() {
                    o_boot.lock().unwrap().push("bootstrap:fresh".to_string());
                    Ok(State {
                        schema_version: 1,
                        device_id: "fresh-device".to_string(),
                        access_token: "fresh-token".to_string(),
                        private_key: "fresh-private".to_string(),
                        ..Default::default()
                    })
                } else {
                    o_boot.lock().unwrap().push("bootstrap:reuse".to_string());
                    current.device_id = "stale-device".to_string();
                    Ok(current)
                }
            }),
        }),
        network_manager: Arc::new(ClosureNetworkManager {
            apply: Box::new(move |_, current| {
                o_net_apply
                    .lock()
                    .unwrap()
                    .push(format!("network-apply:{}", current.device_id));
                Ok(())
            }),
            cleanup: Box::new(move || {
                o_net_clean
                    .lock()
                    .unwrap()
                    .push("network-cleanup".to_string());
                Ok(())
            }),
        }),
        proxy_config_writer: Box::new(move |_| {
            o_write
                .lock()
                .unwrap()
                .push("write-proxy-config".to_string());
            Ok(PathBuf::from("/tmp/proxy.json"))
        }),
        supervisor: Arc::new(MockSupervisor {
            on_start: Box::new(move |_| {
                starts_start.fetch_add(1, Ordering::SeqCst);
                o_start.lock().unwrap().push("start-proxy".to_string());
                Ok(())
            }),
            on_stop: Box::new(move || {
                o_stop.lock().unwrap().push("stop-proxy".to_string());
                Ok(())
            }),
            exit_rx: tokio::sync::Mutex::new(exit_rx),
        }),
        prober: Arc::new(ClosureProber {
            f: Box::new(move || {
                if starts_probe.load(Ordering::SeqCst) == 1 {
                    o_probe.lock().unwrap().push("probe:fail".to_string());
                    Err(ProberError::Request("stale state probe failed".to_string()))
                } else {
                    o_probe.lock().unwrap().push("probe:pass".to_string());
                    Ok(())
                }
            }),
        }),
        status: Arc::new(RecordingStatus {
            states: Arc::clone(&ready_states),
            ready_notify: Arc::clone(&ready_notify),
        }),
        logger: Some(Arc::new(move |msg| {
            logs_sink.lock().unwrap().push(msg.to_string());
        })),
    });

    let shutdown = ShutdownSignal::new();
    let run_shutdown = shutdown.clone();
    let handle = tokio::spawn(async move { app.run(run_shutdown).await });

    tokio::time::timeout(Duration::from_secs(2), ready_notify.notified())
        .await
        .expect("timed out waiting for recovery readiness");

    shutdown.cancel();
    let res = tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("timed out waiting for shutdown after recovery")
        .unwrap();
    assert!(
        res.is_ok(),
        "expected clean shutdown after recovery, got {res:?}"
    );

    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "config",
            "load-state",
            "bootstrap:reuse",
            "save-state:stale-device",
            "network-apply:stale-device",
            "write-proxy-config",
            "start-proxy",
            "probe:fail",
            "stop-proxy",
            "network-cleanup",
            "bootstrap:fresh",
            "save-state:fresh-device",
            "network-apply:fresh-device",
            "write-proxy-config",
            "start-proxy",
            "probe:pass",
            "stop-proxy",
            "network-cleanup",
        ]
    );
    assert_eq!(*ready_states.lock().unwrap(), vec![true, false]);

    let joined_logs = logs.lock().unwrap().join("\n");
    assert!(
        joined_logs.contains(
            "cfwg: runtime failed with persisted state, retrying with fresh registration"
        )
    );
}

// =========================================================================
// Live Health Server & Status tests (from internal/health + internal/runtime)
// =========================================================================

#[tokio::test]
async fn health_server_serves_healthz_readyz_and_status_over_tcp() {
    let started_at = Utc.with_ymd_and_hms(2026, 4, 7, 8, 0, 0).unwrap();
    let status = Arc::new(Status::new(started_at));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let shutdown = ShutdownSignal::new();
    let srv_shutdown = shutdown.clone();
    let status_source: Arc<dyn StatusSource> = Arc::clone(&status) as Arc<dyn StatusSource>;
    let handle = tokio::spawn(async move {
        health::serve_with_listener(listener, status_source, async move {
            srv_shutdown.cancelled().await;
        })
        .await
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    let healthz = client
        .get(format!("http://{addr}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::OK);
    assert_eq!(healthz.text().await.unwrap(), "ok");

    let not_ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(not_ready.text().await.unwrap(), "not ready\n");

    status.set_ready(true);

    let ready = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);
    assert_eq!(ready.text().await.unwrap(), "ready");

    let status_resp = client
        .get(format!("http://{addr}/status"))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), StatusCode::OK);
    let json: serde_json::Value = status_resp.json().await.unwrap();
    assert_eq!(json["ready"], serde_json::json!(true));
    assert_eq!(json["startedAt"], serde_json::json!("2026-04-07T08:00:00Z"));

    shutdown.cancel();
    handle.await.unwrap().unwrap();
}

// =========================================================================
// Supervisor tests (InProcess + Subprocess, from socks5_supervisor_test.go)
// =========================================================================

#[tokio::test]
async fn in_process_supervisor_starts_serves_stops_and_restarts() {
    let tmp = TestTempDir::new("inproc-supervisor");
    let config_path = tmp.path().join("socks5.json");
    let listen_addr = pick_free_address().await;

    write_file_config(
        &config_path,
        &FileConfig {
            listen_addr: listen_addr.to_string(),
            public_host: "127.0.0.1".to_string(),
            public_port: 0,
            allow_udp: true,
            upstream_socks5_addr: String::new(),
            auth: None,
        },
    )
    .unwrap();

    let supervisor = InProcessSupervisor::new(Duration::from_secs(30), 1024);
    supervisor.start(&config_path).await.unwrap();
    assert_eq!(supervisor.tcp_addr().await, Some(listen_addr));

    let mut conn = TcpStream::connect(listen_addr).await.unwrap();
    conn.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut reply = [0u8; 2];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0x00]);
    drop(conn);

    supervisor.stop().await.unwrap();
    assert!(supervisor.tcp_addr().await.is_none());

    // Restart on the same supervisor instance (needed for fresh-state recovery).
    supervisor.start(&config_path).await.unwrap();
    assert_eq!(supervisor.tcp_addr().await, Some(listen_addr));
    supervisor.stop().await.unwrap();
}

#[tokio::test]
async fn subprocess_supervisor_start_returns_error_when_binary_missing() {
    let tmp = TestTempDir::new("subproc-missing");
    let config_path = tmp.path().join("socks5.json");
    fs::write(&config_path, r#"{"listen_addr":"127.0.0.1:19091"}"#).unwrap();

    let supervisor = SubprocessSupervisor::new("/missing/warp-socksd");
    let err = supervisor
        .start(&config_path)
        .await
        .expect_err("expected missing binary to fail");
    assert!(
        err.to_string().contains("start socks5 process"),
        "unexpected error: {err}"
    );
}

#[tokio::test]
async fn subprocess_supervisor_stop_terminates_started_process() {
    let tmp = TestTempDir::new("subproc-stop");
    let config_path = tmp.path().join("socks5.json");
    let listen_addr = pick_free_address().await;
    fs::write(
        &config_path,
        format!(r#"{{"listen_addr":"{listen_addr}","public_host":"127.0.0.1"}}"#),
    )
    .unwrap();

    let binary = PathBuf::from(env!("CARGO_BIN_EXE_warp-socksd"));
    let supervisor = SubprocessSupervisor::new(binary);
    supervisor
        .start(&config_path)
        .await
        .expect("subprocess start should succeed");

    // Verify SOCKS5 greeting works against real child process.
    let mut conn = TcpStream::connect(listen_addr).await.unwrap();
    conn.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut reply = [0u8; 2];
    conn.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [0x05, 0x00]);
    drop(conn);

    supervisor
        .stop()
        .await
        .expect("subprocess stop should succeed");
}

#[cfg(unix)]
#[tokio::test]
async fn subprocess_supervisor_start_waits_for_delayed_listener() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TestTempDir::new("subproc-delayed");
    let listen_addr = pick_free_address().await;
    let config_path = tmp.path().join("socks5.json");
    fs::write(
        &config_path,
        format!(r#"{{"listen_addr":"{listen_addr}","public_host":"127.0.0.1"}}"#),
    )
    .unwrap();

    let real_bin = env!("CARGO_BIN_EXE_warp-socksd");
    let wrapper_path = tmp.path().join("delayed-warp-socksd.sh");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" != \"serve-socks5\" ]; then exit 9; fi\nsleep 1\nexec \"{real_bin}\" serve-socks5 \"$2\"\n"
    );
    fs::write(&wrapper_path, script).unwrap();
    fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o755)).unwrap();

    let supervisor = SubprocessSupervisor::new(&wrapper_path);
    let started = Instant::now();
    supervisor
        .start(&config_path)
        .await
        .expect("delayed subprocess start should succeed");
    let elapsed = started.elapsed();

    assert!(
        elapsed >= Duration::from_millis(800),
        "expected start to wait for delayed listener, returned in {elapsed:?}"
    );

    let conn = tokio::time::timeout(Duration::from_millis(300), TcpStream::connect(listen_addr))
        .await
        .expect("timed out connecting to delayed listener")
        .expect("expected listener to be reachable once start returns");
    drop(conn);

    supervisor.stop().await.unwrap();
}

async fn wait_for_tcp_connect(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(stream) = TcpStream::connect(addr).await {
            return stream;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("tcp service never became reachable at {addr}");
}
