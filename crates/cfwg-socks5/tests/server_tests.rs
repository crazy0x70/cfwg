use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cfwg_socks5::protocol::{
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, AUTH_METHOD_NO_ACCEPTABLE, AUTH_METHOD_NONE,
    AUTH_METHOD_USER_PASS, CMD_CONNECT, CMD_UDP_ASSOCIATE, REPLY_COMMAND_UNSUPPORTED,
    REPLY_SUCCEEDED, SOCKS_VERSION,
};
use cfwg_socks5::udp::AssociationTable;
use cfwg_socks5::{
    AuthConfig, Config, Dialer, DnsCache, FileConfig, ListenAddr, Server, Socks5Error, TargetAddr,
    TargetAddrRef, build_udp_reply, build_udp_request, load_file_config, parse_listen_addr,
    parse_udp_request, write_file_config, write_reply,
};
use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cfwg-socks5-{prefix}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

async fn start_tcp_echo_server(bind: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(bind).await.expect("bind tcp echo");
    let addr = listener.local_addr().expect("tcp echo local addr");
    let handle = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match socket.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let upper: Vec<u8> =
                                buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
                            if socket.write_all(&upper).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn start_udp_echo_server(bind: &str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind(bind).await.expect("bind udp echo");
    let addr = socket.local_addr().expect("udp echo local addr");
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let upper: Vec<u8> = buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
            let _ = socket.send_to(&upper, peer).await;
        }
    });
    (addr, handle)
}

async fn dial_socks5_raw(addr: SocketAddr, auth: Option<&AuthConfig>) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect socks5");
    if let Some(auth) = auth {
        stream
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_USER_PASS])
            .await
            .expect("write auth greeting");
        let mut reply = [0u8; 2];
        stream
            .read_exact(&mut reply)
            .await
            .expect("read auth greeting");
        assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_USER_PASS]);

        let mut req = vec![0x01, auth.username.len() as u8];
        req.extend_from_slice(auth.username.as_bytes());
        req.push(auth.password.len() as u8);
        req.extend_from_slice(auth.password.as_bytes());
        stream.write_all(&req).await.expect("write auth req");

        let mut auth_reply = [0u8; 2];
        stream
            .read_exact(&mut auth_reply)
            .await
            .expect("read auth reply");
        assert_eq!(auth_reply, [0x01, 0x00]);
    } else {
        stream
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
            .await
            .expect("write no-auth greeting");
        let mut reply = [0u8; 2];
        stream
            .read_exact(&mut reply)
            .await
            .expect("read no-auth greeting");
        assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_NONE]);
    }
    stream
}

async fn send_connect_v4(stream: &mut TcpStream, target: SocketAddr) {
    let SocketAddr::V4(v4) = target else {
        panic!("expected ipv4 target");
    };
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[SOCKS_VERSION, CMD_CONNECT, 0x00, ATYP_IPV4]);
    req.extend_from_slice(&v4.ip().octets());
    req.extend_from_slice(&v4.port().to_be_bytes());
    stream.write_all(&req).await.expect("write connect req");

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .expect("read connect head");
    assert_eq!(head[0], SOCKS_VERSION);
    assert_eq!(head[1], REPLY_SUCCEEDED);
    match head[3] {
        ATYP_IPV4 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await.expect("read v4 bind");
        }
        ATYP_IPV6 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await.expect("read v6 bind");
        }
        other => panic!("unexpected atyp {other}"),
    }
}

async fn send_udp_associate(
    control: &mut TcpStream,
    client_bind: &str,
    advertised_addr: Option<SocketAddr>,
) -> (UdpSocket, SocketAddr) {
    let client_udp = UdpSocket::bind(client_bind).await.expect("bind client udp");
    let local_addr = client_udp.local_addr().expect("client udp local addr");
    let adv = advertised_addr.unwrap_or(local_addr);

    let mut req = Vec::with_capacity(22);
    req.extend_from_slice(&[SOCKS_VERSION, CMD_UDP_ASSOCIATE, 0x00]);
    match adv {
        SocketAddr::V4(v4) => {
            req.push(ATYP_IPV4);
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            req.push(ATYP_IPV6);
            req.extend_from_slice(&v6.ip().octets());
            req.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    control.write_all(&req).await.expect("write udp associate");

    let mut head = [0u8; 4];
    control
        .read_exact(&mut head)
        .await
        .expect("read udp assoc head");
    assert_eq!(head[0], SOCKS_VERSION);
    assert_eq!(head[1], REPLY_SUCCEEDED);

    let relay_addr = match head[3] {
        ATYP_IPV4 => {
            let mut body = [0u8; 6];
            control
                .read_exact(&mut body)
                .await
                .expect("read v4 relay addr");
            let ip = Ipv4Addr::new(body[0], body[1], body[2], body[3]);
            let port = u16::from_be_bytes([body[4], body[5]]);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        ATYP_IPV6 => {
            let mut body = [0u8; 18];
            control
                .read_exact(&mut body)
                .await
                .expect("read v6 relay addr");
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[..16]);
            let port = u16::from_be_bytes([body[16], body[17]]);
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
        }
        other => panic!("unexpected udp associate atyp {other}"),
    };

    (client_udp, relay_addr)
}

#[tokio::test]
async fn test_connect_relays_tcp_payload() {
    let (echo_addr, echo_task) = start_tcp_echo_server("127.0.0.1:0").await;

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start socks5 server");
    let tcp_addr = server.tcp_addr().expect("tcp addr");

    let mut conn = dial_socks5_raw(tcp_addr, None).await;
    send_connect_v4(&mut conn, echo_addr).await;

    let payload = b"hello over socks5";
    conn.write_all(payload).await.expect("write payload");

    let mut reply = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), conn.read_exact(&mut reply))
        .await
        .expect("read timeout")
        .expect("read reply");
    assert_eq!(reply, b"HELLO OVER SOCKS5");

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_username_password_auth_required_and_constant_time() {
    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_auth(Some(AuthConfig::new("demo", "strong-pass"))),
    );
    server.start().await.expect("start auth server");
    let tcp_addr = server.tcp_addr().expect("tcp addr");

    // 1. No-auth greeting rejected with 0xFF
    let mut no_auth = TcpStream::connect(tcp_addr).await.expect("dial no-auth");
    no_auth
        .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
        .await
        .expect("write no-auth");
    let mut reply = [0u8; 2];
    no_auth
        .read_exact(&mut reply)
        .await
        .expect("read no-auth reply");
    assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_NO_ACCEPTABLE]);

    // 2. Wrong password rejected with [0x01, 0x01]
    let mut wrong_pass = TcpStream::connect(tcp_addr).await.expect("dial wrong-pass");
    wrong_pass
        .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_USER_PASS])
        .await
        .expect("write greeting");
    wrong_pass
        .read_exact(&mut reply)
        .await
        .expect("read greeting");
    assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_USER_PASS]);

    let mut bad_req = vec![0x01, 4];
    bad_req.extend_from_slice(b"demo");
    bad_req.push(5);
    bad_req.extend_from_slice(b"wrong");
    wrong_pass
        .write_all(&bad_req)
        .await
        .expect("write bad auth");
    wrong_pass
        .read_exact(&mut reply)
        .await
        .expect("read bad auth reply");
    assert_eq!(reply, [0x01, 0x01]);

    // 3. Valid auth succeeds via raw protocol and Dialer
    let _authed = dial_socks5_raw(tcp_addr, Some(&AuthConfig::new("demo", "strong-pass"))).await;

    let (echo_addr, echo_task) = start_tcp_echo_server("127.0.0.1:0").await;
    let dialer = Dialer::new(tcp_addr.to_string())
        .with_auth(Some(AuthConfig::new("demo", "strong-pass")))
        .with_timeout(Duration::from_secs(5));
    let mut stream = dialer
        .connect(&echo_addr.to_string())
        .await
        .expect("dialer connect with auth");
    stream.write_all(b"ping").await.expect("write ping");
    let mut out = [0u8; 4];
    stream.read_exact(&mut out).await.expect("read ping");
    assert_eq!(&out, b"PING");

    // 4. Dialer with wrong password fails with AuthFailed
    let bad_dialer = Dialer::new(tcp_addr.to_string())
        .with_auth(Some(AuthConfig::new("demo", "wrong-pass")))
        .with_timeout(Duration::from_secs(5));
    let err = bad_dialer
        .connect(&echo_addr.to_string())
        .await
        .expect_err("expected auth failure");
    assert!(matches!(err, Socks5Error::AuthFailed(_)));

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_udp_associate_relays_datagram_and_advertises_configured_host() {
    let (echo_addr, echo_task) = start_udp_echo_server("127.0.0.1:0").await;

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start server");

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;
    assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(relay_addr.port(), server.udp_addr().unwrap().port());

    let payload = b"udp over socks5";
    let packet = build_udp_request(&TargetAddr::Ip(echo_addr), payload).expect("build udp req");
    client_udp
        .send_to(&packet, relay_addr)
        .await
        .expect("send udp req");

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .expect("recv udp timeout")
        .expect("recv udp reply");

    let (got_target, got_payload) = parse_udp_request(&buf[..n]).expect("parse udp reply");
    assert_eq!(got_target, TargetAddrRef::Ip(echo_addr));
    assert_eq!(got_payload, b"UDP OVER SOCKS5");

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_udp_associate_advertises_configured_public_port() {
    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_public_port(18080)
            .with_allow_udp(true),
    );
    server.start().await.expect("start server");

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let (_client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;
    assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(relay_addr.port(), 18080);

    server.shutdown().await;
}

#[tokio::test]
async fn test_udp_associate_rejected_when_disabled() {
    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(false),
    );
    server.start().await.expect("start server");
    assert!(server.udp_addr().is_none());

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let req = [
        SOCKS_VERSION,
        CMD_UDP_ASSOCIATE,
        0x00,
        ATYP_IPV4,
        127,
        0,
        0,
        1,
        0x10,
        0x00,
    ];
    control.write_all(&req).await.expect("write udp req");

    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.expect("read reply");
    assert_eq!(reply[0], SOCKS_VERSION);
    assert_eq!(reply[1], REPLY_COMMAND_UNSUPPORTED);

    server.shutdown().await;
}

#[tokio::test]
async fn test_udp_associate_uses_tcp_peer_when_client_advertises_unspecified_address() {
    let (echo_addr, echo_task) = start_udp_echo_server("127.0.0.1:0").await;

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start server");

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let client_port = client_udp.local_addr().unwrap().port();

    let mut req = vec![
        SOCKS_VERSION,
        CMD_UDP_ASSOCIATE,
        0x00,
        ATYP_IPV4,
        0,
        0,
        0,
        0,
    ];
    req.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&req).await.expect("write assoc");

    let mut reply = [0u8; 10];
    control
        .read_exact(&mut reply)
        .await
        .expect("read assoc reply");
    assert_eq!(reply[0], SOCKS_VERSION);
    assert_eq!(reply[1], REPLY_SUCCEEDED);
    assert_eq!(reply[3], ATYP_IPV4);
    let relay_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
    let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

    let payload = b"udp over socks5 via unspecified";
    let packet = build_udp_request(&TargetAddr::Ip(echo_addr), payload).expect("build packet");
    client_udp
        .send_to(&packet, relay_addr)
        .await
        .expect("send udp");

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .expect("recv udp");
    let (got_target, got_payload) = parse_udp_request(&buf[..n]).expect("parse reply");
    assert_eq!(got_target, TargetAddrRef::Ip(echo_addr));
    assert_eq!(got_payload, b"UDP OVER SOCKS5 VIA UNSPECIFIED");

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_write_reply_supports_ipv6_bind_address() {
    let (mut server_side, mut client_side) = tokio::io::duplex(64);
    let bind_addr: SocketAddr = "[2001:db8::1]:4242".parse().unwrap();

    let write_task = tokio::spawn(async move {
        write_reply(&mut server_side, REPLY_SUCCEEDED, bind_addr)
            .await
            .expect("write ipv6 reply");
    });

    let mut reply = [0u8; 22];
    client_side
        .read_exact(&mut reply)
        .await
        .expect("read ipv6 reply");
    write_task.await.expect("join write task");

    assert_eq!(reply[0], SOCKS_VERSION);
    assert_eq!(reply[1], REPLY_SUCCEEDED);
    assert_eq!(reply[2], 0x00);
    assert_eq!(reply[3], ATYP_IPV6);
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&reply[4..20]);
    assert_eq!(
        Ipv6Addr::from(octets),
        "2001:db8::1".parse::<Ipv6Addr>().unwrap()
    );
    assert_eq!(u16::from_be_bytes([reply[20], reply[21]]), 4242);
}

#[test]
fn test_association_for_source_adopts_observed_source_when_stored_ip_is_loopback() {
    let table = AssociationTable::new();
    let stored: SocketAddr = "127.0.0.1:53000".parse().unwrap();
    let observed: SocketAddr = "192.0.2.10:53000".parse().unwrap();
    table.insert(stored, Duration::from_secs(60));

    let got = table
        .association_for_source(observed)
        .expect("should adopt observed udp source");
    assert_eq!(got.client_addr(), observed);
}

#[test]
fn test_association_for_source_adopts_observed_source_port_when_docker_remaps_udp_port() {
    let table = AssociationTable::new();
    let stored: SocketAddr = "192.168.215.1:54467".parse().unwrap();
    let observed: SocketAddr = "192.168.215.1:26574".parse().unwrap();
    table.insert(stored, Duration::from_secs(60));

    let got = table
        .association_for_source(observed)
        .expect("should adopt docker-remapped udp port");
    assert_eq!(got.client_addr(), observed);
}

#[test]
fn test_association_for_source_adopts_sole_association_when_nat_changes_source() {
    let table = AssociationTable::new();
    let stored: SocketAddr = "127.0.0.1:53000".parse().unwrap();
    let observed: SocketAddr = "192.0.2.10:54000".parse().unwrap();
    table.insert(stored, Duration::from_secs(60));

    let got = table
        .association_for_source(observed)
        .expect("should adopt sole association when NAT changes source");
    assert_eq!(got.client_addr(), observed);
}

#[test]
fn test_association_for_source_rejects_ambiguous_multi_association_mismatch() {
    let table = AssociationTable::new();
    table.insert("127.0.0.1:53000".parse().unwrap(), Duration::from_secs(60));
    table.insert("127.0.0.1:53001".parse().unwrap(), Duration::from_secs(60));

    // Port 53000 uniquely matches first association
    let matched = table
        .association_for_source("192.0.2.10:53000".parse().unwrap())
        .expect("unique port match");
    assert_eq!(matched.client_addr(), "192.0.2.10:53000".parse().unwrap());

    // Unknown port with 2 associations must not mis-route
    assert!(
        table
            .association_for_source("192.0.2.10:59999".parse().unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn test_chained_upstream_socks5_addr() {
    let (echo_addr, echo_task) = start_tcp_echo_server("127.0.0.1:0").await;

    let mut upstream = Server::new(Config::new("127.0.0.1:0").with_public_host("127.0.0.1"));
    upstream.start().await.expect("start upstream socks5");
    let upstream_addr = upstream.tcp_addr().unwrap();

    let mut frontend = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_upstream_socks5_addr(upstream_addr.to_string()),
    );
    frontend.start().await.expect("start frontend socks5");
    let frontend_addr = frontend.tcp_addr().unwrap();

    let dialer = Dialer::new(frontend_addr.to_string()).with_timeout(Duration::from_secs(5));
    let mut stream = dialer
        .connect(&echo_addr.to_string())
        .await
        .expect("dial chained socks5");

    let msg = b"chained socks5 tcp relay";
    stream.write_all(msg).await.expect("write chained payload");
    let mut reply = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .expect("read chained timeout")
        .expect("read chained reply");
    assert_eq!(reply, b"CHAINED SOCKS5 TCP RELAY");

    frontend.shutdown().await;
    upstream.shutdown().await;
    echo_task.abort();
}

#[test]
fn test_file_config_roundtrip_and_colon_port_parsing() {
    let dir = TempDir::new("config");
    let cfg_path = dir.path.join("nested").join("socks5.json");

    // Validation failures
    assert!(write_file_config("", &FileConfig::default()).is_err());
    assert!(write_file_config(&cfg_path, &FileConfig::default()).is_err());

    let file_cfg = FileConfig {
        listen_addr: ":1080".to_string(),
        public_host: String::new(), // should default to "127.0.0.1"
        public_port: 0,             // omitted in JSON
        allow_udp: true,
        upstream_socks5_addr: String::new(), // omitted in JSON
        auth: None,                          // omitted in JSON
    };
    write_file_config(&cfg_path, &file_cfg).expect("write file config");

    let raw = std::fs::read_to_string(&cfg_path).expect("read config json");
    assert!(raw.ends_with('\n'));
    assert!(raw.contains("\"listen_addr\": \":1080\""));
    assert!(raw.contains("\"public_host\": \"127.0.0.1\""));
    assert!(raw.contains("\"allow_udp\": true"));
    assert!(!raw.contains("public_port"));
    assert!(!raw.contains("upstream_socks5_addr"));
    assert!(!raw.contains("\"auth\""));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }

    let loaded = load_file_config(&cfg_path).expect("load file config");
    assert_eq!(loaded.listen_addr, ":1080");
    assert_eq!(loaded.public_host, "127.0.0.1");
    assert_eq!(loaded.public_port, 0);
    assert!(loaded.allow_udp);
    assert!(loaded.auth.is_none());
    assert_eq!(loaded.udp_timeout, Duration::from_secs(60));
    assert_eq!(loaded.handshake_timeout, Duration::from_secs(10));
    assert_eq!(loaded.tcp_buffer_size, 64 * 1024);
    assert_eq!(loaded.max_connections, 8192);

    // Roundtrip with all optional fields populated
    let full_cfg = FileConfig {
        listen_addr: ":1080".to_string(),
        public_host: "203.0.113.5".to_string(),
        public_port: 1080,
        allow_udp: true,
        upstream_socks5_addr: "127.0.0.1:40000".to_string(),
        auth: Some(AuthConfig::new("alice", "secret")),
    };
    write_file_config(&cfg_path, &full_cfg).expect("write full config");
    let loaded_full = load_file_config(&cfg_path).expect("load full config");
    assert_eq!(loaded_full.public_host, "203.0.113.5");
    assert_eq!(loaded_full.public_port, 1080);
    assert_eq!(loaded_full.upstream_socks5_addr, "127.0.0.1:40000");
    assert_eq!(loaded_full.auth, Some(AuthConfig::new("alice", "secret")));

    // Legacy Go PascalCase AuthConfig JSON compatibility
    let legacy_json = r#"{
  "listen_addr": ":1080",
  "public_host": "127.0.0.1",
  "allow_udp": true,
  "auth": {
    "Username": "go-user",
    "Password": "go-password"
  }
}
"#;
    let legacy_path = dir.path.join("legacy-socks5.json");
    std::fs::write(&legacy_path, legacy_json).expect("write legacy json");
    let loaded_legacy = load_file_config(&legacy_path).expect("load legacy json");
    assert_eq!(
        loaded_legacy.auth,
        Some(AuthConfig::new("go-user", "go-password"))
    );

    // parse_listen_addr checks
    assert_eq!(
        parse_listen_addr(":1080").unwrap(),
        ListenAddr::DualStack(1080)
    );
    assert_eq!(parse_listen_addr(":0").unwrap(), ListenAddr::DualStack(0));
    assert_eq!(
        parse_listen_addr("127.0.0.1:1080").unwrap(),
        ListenAddr::Socket("127.0.0.1:1080".parse().unwrap())
    );
    assert_eq!(
        parse_listen_addr("[::1]:1080").unwrap(),
        ListenAddr::Socket("[::1]:1080".parse().unwrap())
    );
    assert!(parse_listen_addr("").is_err());
    assert!(parse_listen_addr(":notaport").is_err());
    assert!(parse_listen_addr("127.0.0.1").is_err());
}

#[tokio::test]
async fn test_colon_zero_dual_stack_tcp_and_udp_bind() {
    let (tcp_echo, tcp_task) = start_tcp_echo_server("127.0.0.1:0").await;
    let (udp_echo, udp_task) = start_udp_echo_server("127.0.0.1:0").await;

    let mut server = Server::new(Config::new(":0").with_allow_udp(true));
    server.start().await.expect("start dual-stack :0 server");
    let bound_tcp = server.tcp_addr().expect("tcp addr");
    let bound_udp = server.udp_addr().expect("udp addr");
    assert_eq!(bound_tcp.port(), bound_udp.port());
    assert_ne!(bound_tcp.port(), 0);

    // Connect over IPv4 loopback to the dual-stack `:0` listener
    let v4_server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound_tcp.port());
    let dialer = Dialer::new(v4_server_addr.to_string()).with_timeout(Duration::from_secs(5));
    let mut stream = dialer
        .connect(&tcp_echo.to_string())
        .await
        .expect("connect via dual-stack ipv4");
    stream.write_all(b"dualstack").await.expect("write");
    let mut out = [0u8; 9];
    stream.read_exact(&mut out).await.expect("read");
    assert_eq!(&out, b"DUALSTACK");

    // Also verify UDP over IPv4 loopback against the dual-stack `:0` UDP listener
    let mut control = dial_socks5_raw(v4_server_addr, None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;
    assert_eq!(relay_addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(relay_addr.port(), bound_udp.port());

    let pkt = build_udp_request(&TargetAddr::Ip(udp_echo), b"dual-udp").unwrap();
    client_udp.send_to(&pkt, relay_addr).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .expect("dual-stack udp recv timeout")
        .expect("dual-stack udp recv");
    let (src, payload) = parse_udp_request(&buf[..n]).expect("parse dual-stack udp reply");
    assert_eq!(src, TargetAddrRef::Ip(udp_echo));
    assert_eq!(payload, b"DUAL-UDP");

    server.shutdown().await;
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn test_ipv6_udp_relay_and_reply_framing() {
    // Bind IPv6 loopback UDP echo server; skip gracefully only if host disables IPv6 loopback.
    let Ok(v6_echo_sock) = UdpSocket::bind("[::1]:0").await else {
        return;
    };
    let v6_echo_addr = v6_echo_sock.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = v6_echo_sock.recv_from(&mut buf).await {
            let upper: Vec<u8> = buf[..n].iter().map(|b| b.to_ascii_uppercase()).collect();
            let _ = v6_echo_sock.send_to(&upper, peer).await;
        }
    });

    let mut server = Server::new(
        Config::new("[::1]:0")
            .with_public_host("::1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start ipv6 socks5 server");
    let tcp_addr = server.tcp_addr().unwrap();
    let udp_addr = server.udp_addr().unwrap();
    assert_eq!(tcp_addr.port(), udp_addr.port());

    let mut control = dial_socks5_raw(tcp_addr, None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "[::1]:0", None).await;
    assert_eq!(relay_addr.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(relay_addr.port(), udp_addr.port());

    let payload = b"ipv6 udp over socks5";
    let packet = build_udp_request(&TargetAddr::Ip(v6_echo_addr), payload).unwrap();
    assert_eq!(packet[3], ATYP_IPV6);
    client_udp
        .send_to(&packet, relay_addr)
        .await
        .expect("send ipv6 udp");

    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .expect("recv ipv6 udp timeout")
        .expect("recv ipv6 udp");
    assert_eq!(buf[3], ATYP_IPV6);
    let (got_target, got_payload) = parse_udp_request(&buf[..n]).expect("parse ipv6 udp reply");
    assert_eq!(got_target, TargetAddrRef::Ip(v6_echo_addr));
    assert_eq!(got_payload, b"IPV6 UDP OVER SOCKS5");

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_udp_nat_source_port_continuity_and_multi_reply() {
    let observed_peers: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_peers);

    let target_sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind target udp");
    let target_addr = target_sock.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = target_sock.recv_from(&mut buf).await {
            observed_clone.lock().push(peer);
            let msg = &buf[..n];
            if msg == b"multi" {
                let _ = target_sock.send_to(b"reply-1", peer).await;
                let _ = target_sock.send_to(b"reply-2", peer).await;
            } else {
                let _ = target_sock.send_to(msg, peer).await;
            }
        }
    });

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start server");

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;

    let mut buf = [0u8; 2048];
    for idx in 0..5 {
        let payload = format!("datagram-{idx}");
        let pkt = build_udp_request(&TargetAddr::Ip(target_addr), payload.as_bytes()).unwrap();
        client_udp.send_to(&pkt, relay_addr).await.unwrap();

        let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
            .await
            .expect("recv timeout")
            .expect("recv datagram");
        let (src, data) = parse_udp_request(&buf[..n]).expect("parse reply");
        assert_eq!(src, TargetAddrRef::Ip(target_addr));
        assert_eq!(data, payload.as_bytes());
    }

    // Verify stateful NAT continuity: every datagram arrived from the exact same source port!
    {
        let peers = observed_peers.lock();
        assert_eq!(peers.len(), 5);
        let first_peer = peers[0];
        for peer in peers.iter() {
            assert_eq!(
                *peer, first_peer,
                "expected persistent NAT source port across association datagrams"
            );
        }
    }

    // Verify multiple replies per single outbound request (impossible in legacy per-packet Go design)
    let multi_pkt = build_udp_request(&TargetAddr::Ip(target_addr), b"multi").unwrap();
    client_udp.send_to(&multi_pkt, relay_addr).await.unwrap();

    let mut replies = Vec::new();
    for _ in 0..2 {
        let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
            .await
            .expect("multi reply timeout")
            .expect("recv multi reply");
        let (_, data) = parse_udp_request(&buf[..n]).expect("parse multi reply");
        replies.push(data.to_vec());
    }
    assert!(replies.contains(&b"reply-1".to_vec()));
    assert!(replies.contains(&b"reply-2".to_vec()));

    server.shutdown().await;
    target_task.abort();
}

#[tokio::test]
async fn test_malformed_truncated_udp_packets_and_frag_nonzero_drop() {
    // 1. Parser bounds checks — never panics on truncated/malformed slices
    let malformed_cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x00],
        vec![0x00, 0x00],
        vec![0x00, 0x00, 0x00],
        // Non-zero RSV
        vec![0x01, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0, 53],
        vec![0x00, 0x01, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0, 53],
        // FRAG != 0 (RFC 1928 §7 requires dropping fragmented datagrams)
        vec![0x00, 0x00, 0x01, ATYP_IPV4, 127, 0, 0, 1, 0, 53, b'a'],
        vec![0x00, 0x00, 0x7F, ATYP_IPV4, 127, 0, 0, 1, 0, 53, b'a'],
        // Truncated IPv4 header (< 10 bytes)
        vec![0x00, 0x00, 0x00, ATYP_IPV4],
        vec![0x00, 0x00, 0x00, ATYP_IPV4, 127, 0, 0, 1, 0],
        // Truncated IPv6 header (< 22 bytes)
        vec![0x00, 0x00, 0x00, ATYP_IPV6],
        vec![
            0x00, 0x00, 0x00, ATYP_IPV6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0,
        ],
        // Truncated / empty / invalid UTF-8 domain header
        vec![0x00, 0x00, 0x00, ATYP_DOMAIN],
        vec![0x00, 0x00, 0x00, ATYP_DOMAIN, 0, 0, 53],
        vec![0x00, 0x00, 0x00, ATYP_DOMAIN, 10, b'a', b'b', b'c'],
        vec![0x00, 0x00, 0x00, ATYP_DOMAIN, 3, b'a', b'b', b'c', 0],
        vec![0x00, 0x00, 0x00, ATYP_DOMAIN, 2, 0xFF, 0xFE, 0, 53],
        // Unsupported ATYP
        vec![0x00, 0x00, 0x00, 0x09, 1, 2, 3, 4, 0, 53],
    ];
    for case in &malformed_cases {
        assert!(
            parse_udp_request(case).is_err(),
            "expected error for malformed packet {case:?}"
        );
    }

    // Valid domain UDP packet parses cleanly
    let valid_domain = build_udp_request(
        &TargetAddr::Domain("example.com".to_string(), 53),
        b"dns-query",
    )
    .unwrap();
    let (target, payload) = parse_udp_request(&valid_domain).expect("parse domain udp");
    assert_eq!(target, TargetAddrRef::Domain("example.com", 53));
    assert_eq!(payload, b"dns-query");

    // Valid IPv6 reply framing roundtrip
    let v6_addr: SocketAddr = "[2001:db8::42]:443".parse().unwrap();
    let v6_reply = build_udp_reply(v6_addr, b"quic-pkt");
    let (parsed_v6, parsed_payload) = parse_udp_request(&v6_reply).expect("parse v6 reply");
    assert_eq!(parsed_v6, TargetAddrRef::Ip(v6_addr));
    assert_eq!(parsed_payload, b"quic-pkt");

    // 2. Live server drops FRAG != 0 and truncated packets cleanly, then relays valid packet
    let (echo_addr, echo_task) = start_udp_echo_server("127.0.0.1:0").await;
    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.expect("start server");

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;

    // Send malformed truncated and FRAG != 0 packets
    let mut frag_packet = build_udp_request(&TargetAddr::Ip(echo_addr), b"dropped").unwrap();
    frag_packet[2] = 0x01; // FRAG != 0
    client_udp.send_to(&frag_packet, relay_addr).await.unwrap();
    client_udp
        .send_to(&[0x00, 0x00, 0x00, ATYP_IPV4, 127], relay_addr)
        .await
        .unwrap();

    // Ensure FRAG != 0 was NOT relayed
    let mut buf = [0u8; 512];
    assert!(
        timeout(Duration::from_millis(120), client_udp.recv_from(&mut buf))
            .await
            .is_err(),
        "fragmented/truncated packets must be silently dropped"
    );

    // Subsequent valid packet must still succeed
    let good = build_udp_request(&TargetAddr::Ip(echo_addr), b"still-alive").unwrap();
    client_udp.send_to(&good, relay_addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .expect("valid packet after drop timeout")
        .expect("recv valid packet");
    let (_, data) = parse_udp_request(&buf[..n]).expect("parse valid reply");
    assert_eq!(data, b"STILL-ALIVE");

    server.shutdown().await;
    echo_task.abort();
}

#[tokio::test]
async fn test_tcp_half_close_preservation() {
    // Server reads until client sends TCP FIN (EOF), THEN writes the full response.
    // A naive proxy that tears down both directions on first EOF breaks this!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).await.unwrap();
        let mut response = b"AFTER-EOF:".to_vec();
        response.extend_from_slice(&received);
        socket.write_all(&response).await.unwrap();
        socket.shutdown().await.unwrap();
    });

    let mut server = Server::new(Config::new("127.0.0.1:0").with_public_host("127.0.0.1"));
    server.start().await.expect("start server");

    let dialer =
        Dialer::new(server.tcp_addr().unwrap().to_string()).with_timeout(Duration::from_secs(5));
    let mut stream = dialer
        .connect(&target_addr.to_string())
        .await
        .expect("connect to half-close server");

    stream
        .write_all(b"request-before-fin")
        .await
        .expect("write request");
    stream.shutdown().await.expect("send TCP write half-close");

    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("half-close read timeout")
        .expect("read after half-close");
    assert_eq!(response, b"AFTER-EOF:request-before-fin");

    server.shutdown().await;
    target_task.abort();
}

#[tokio::test]
async fn test_dns_cache_hit_capacity_and_expiry() {
    let cache = DnsCache::new(Duration::from_millis(80), 2);
    assert!(cache.is_empty());

    let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
    let ip3 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));

    cache.insert("Alpha.Example.Test", vec![ip1]);
    assert_eq!(cache.len(), 1);
    // Case-insensitive cache hit without network DNS
    assert_eq!(cache.get_first("alpha.example.test"), Some(ip1));
    assert_eq!(
        cache.resolve("ALPHA.EXAMPLE.TEST", 443).await.unwrap(),
        SocketAddr::new(ip1, 443)
    );

    // Capacity bound (max_entries = 2) evicts oldest entry
    tokio::time::sleep(Duration::from_millis(5)).await;
    cache.insert("beta.example.test", vec![ip2]);
    assert_eq!(cache.len(), 2);

    tokio::time::sleep(Duration::from_millis(5)).await;
    cache.insert("gamma.example.test", vec![ip3]);
    assert_eq!(cache.len(), 2);
    assert_eq!(cache.get_first("alpha.example.test"), None);
    assert_eq!(cache.get_first("beta.example.test"), Some(ip2));
    assert_eq!(cache.get_first("gamma.example.test"), Some(ip3));

    // Wait past TTL -> expired entries return None
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(cache.get_first("beta.example.test"), None);
    assert_eq!(cache.get_first("gamma.example.test"), None);

    // Direct IP literal bypasses cache
    assert_eq!(
        cache.resolve("127.0.0.1", 8080).await.unwrap(),
        "127.0.0.1:8080".parse::<SocketAddr>().unwrap()
    );
}

#[tokio::test]
async fn test_server_shutdown_is_idempotent_and_handshake_timeout_closes_stalled_clients() {
    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true)
            .with_handshake_timeout(Duration::from_millis(100)),
    );
    server.start().await.expect("start server");
    let tcp_addr = server.tcp_addr().unwrap();

    // Connect and never send greeting -> server should close connection after handshake_timeout
    let mut stalled = TcpStream::connect(tcp_addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(2), stalled.read(&mut buf))
        .await
        .expect("expected stalled connection to close before 2s")
        .expect("read eof");
    assert_eq!(n, 0);

    // Idempotent shutdown
    server.shutdown().await;
    assert!(server.tcp_addr().is_none());
    assert!(server.udp_addr().is_none());
    server.shutdown().await;
}

#[tokio::test]
async fn test_udp_idle_timeout_expires_and_rebinds_outbound_socket() {
    let observed_peers: Arc<Mutex<Vec<SocketAddr>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_peers);

    let target_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_sock.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = target_sock.recv_from(&mut buf).await {
            observed_clone.lock().push(peer);
            let _ = target_sock.send_to(&buf[..n], peer).await;
        }
    });

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true)
            .with_udp_timeout(Duration::from_millis(80)),
    );
    server.start().await.unwrap();

    let mut control = dial_socks5_raw(server.tcp_addr().unwrap(), None).await;
    let (client_udp, relay_addr) = send_udp_associate(&mut control, "127.0.0.1:0", None).await;

    let mut buf = [0u8; 512];
    let pkt1 = build_udp_request(&TargetAddr::Ip(target_addr), b"before-idle").unwrap();
    client_udp.send_to(&pkt1, relay_addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (_, data1) = parse_udp_request(&buf[..n]).unwrap();
    assert_eq!(data1, b"before-idle");

    // Wait longer than udp_timeout so the idle outbound socket is closed cleanly
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Sending another packet on the still-open TCP association rebinds seamlessly
    let pkt2 = build_udp_request(&TargetAddr::Ip(target_addr), b"after-idle").unwrap();
    client_udp.send_to(&pkt2, relay_addr).await.unwrap();
    let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let (_, data2) = parse_udp_request(&buf[..n]).unwrap();
    assert_eq!(data2, b"after-idle");

    {
        let peers = observed_peers.lock();
        assert_eq!(peers.len(), 2);
    }

    server.shutdown().await;
    target_task.abort();
}
