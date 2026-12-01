use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

use crate::config::{
    bind_tcp_listener, bind_udp_listener, canonical_ip, canonical_socket_addr, parse_listen_addr,
    AuthConfig, Config, DEFAULT_HANDSHAKE_TIMEOUT,
};
use crate::dns_cache::DnsCache;
use crate::protocol::{
    client_connect, client_handshake, negotiate_auth, read_request, write_reply, TargetAddr,
    CMD_CONNECT, CMD_UDP_ASSOCIATE, REPLY_ADDR_TYPE_UNSUPPORTED, REPLY_COMMAND_UNSUPPORTED,
    REPLY_CONNECTION_REFUSED, REPLY_GENERAL_FAILURE, REPLY_SUCCEEDED,
};
use crate::udp::{run_udp_loop, AssociationTable, UdpAssociation};
use crate::Socks5Error;

/// Outbound SOCKS5 TCP dialer supporting IPv4, IPv6, and domain targets with
/// `TCP_NODELAY` and optional RFC 1929 username/password authentication.
#[derive(Clone, Debug)]
pub struct Dialer {
    pub server_addr: String,
    pub auth: Option<AuthConfig>,
    pub timeout: Duration,
}

impl Default for Dialer {
    fn default() -> Self {
        Self {
            server_addr: String::new(),
            auth: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

impl Dialer {
    pub fn new(server_addr: impl Into<String>) -> Self {
        Self {
            server_addr: server_addr.into(),
            ..Self::default()
        }
    }

    pub fn with_auth(mut self, auth: Option<AuthConfig>) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub async fn connect(&self, target_addr: &str) -> Result<TcpStream, Socks5Error> {
        if self.server_addr.is_empty() {
            return Err(Socks5Error::InvalidConfig(
                "socks5 dialer server address is required".to_string(),
            ));
        }

        let target = TargetAddr::parse(target_addr)?;
        let timeout = if self.timeout.is_zero() {
            DEFAULT_HANDSHAKE_TIMEOUT
        } else {
            self.timeout
        };

        let dial_addr = if let Some(port_str) = self.server_addr.strip_prefix(':') {
            if !port_str.contains(':') {
                format!("127.0.0.1:{port_str}")
            } else {
                self.server_addr.clone()
            }
        } else {
            self.server_addr.clone()
        };

        tokio::time::timeout(timeout, async {
            let mut stream = TcpStream::connect(&dial_addr).await?;
            let _ = stream.set_nodelay(true);
            client_handshake(&mut stream, self.auth.as_ref()).await?;
            client_connect(&mut stream, &target).await?;
            Ok(stream)
        })
        .await
        .map_err(|_| {
            Socks5Error::Timeout(format!(
                "socks5 dial to {target_addr} via {} timed out",
                self.server_addr
            ))
        })?
    }
}

struct ServerState {
    cfg: Config,
    tcp_addr: SocketAddr,
    udp_addr: Option<SocketAddr>,
    udp_socket: Option<Arc<UdpSocket>>,
    associations: Arc<AssociationTable>,
    conn_semaphore: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    upstream_dialer: Option<Dialer>,
}

impl ServerState {
    fn public_host_ip(&self) -> IpAddr {
        if !self.cfg.public_host.is_empty() {
            return self
                .cfg
                .public_host
                .parse::<IpAddr>()
                .map(canonical_ip)
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        }

        let ip = canonical_ip(self.tcp_addr.ip());
        if ip.is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            ip
        }
    }

    fn public_port(&self) -> u16 {
        if self.cfg.public_port > 0 {
            return self.cfg.public_port;
        }
        if let Some(udp_addr) = self.udp_addr {
            return udp_addr.port();
        }
        self.tcp_addr.port()
    }
}

struct RunningServer {
    state: Arc<ServerState>,
    accept_task: JoinHandle<()>,
    udp_task: Option<JoinHandle<()>>,
}

/// High-performance async SOCKS5 server supporting TCP CONNECT (direct or chained
/// via an upstream SOCKS5 proxy) and stateful NAT-preserving UDP ASSOCIATE.
pub struct Server {
    cfg: Config,
    running: Option<RunningServer>,
    associations: Arc<AssociationTable>,
    dns_cache: DnsCache,
}

impl Server {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            running: None,
            associations: Arc::new(AssociationTable::new()),
            dns_cache: DnsCache::default(),
        }
    }

    pub async fn start(&mut self) -> Result<(), Socks5Error> {
        if self.running.is_some() {
            return Err(Socks5Error::InvalidConfig(
                "socks5 server is already running".to_string(),
            ));
        }

        let listen_target = parse_listen_addr(&self.cfg.listen_addr)?;
        let tcp_listener = bind_tcp_listener(&listen_target).await?;
        let tcp_addr = tcp_listener.local_addr()?;

        let (udp_socket, udp_addr, udp_is_v6) = if self.cfg.allow_udp {
            let sock = bind_udp_listener(&listen_target, tcp_addr)?;
            let addr = sock.local_addr()?;
            let is_v6 = addr.is_ipv6();
            (Some(Arc::new(sock)), Some(addr), is_v6)
        } else {
            (None, None, false)
        };

        let mut normalized_cfg = self.cfg.clone();
        normalized_cfg.udp_timeout = self.cfg.effective_udp_timeout();
        normalized_cfg.handshake_timeout = self.cfg.effective_handshake_timeout();
        normalized_cfg.tcp_buffer_size = self.cfg.effective_tcp_buffer_size();
        normalized_cfg.max_connections = self.cfg.effective_max_connections();

        let upstream_dialer = if !normalized_cfg.upstream_socks5_addr.is_empty() {
            Some(Dialer {
                server_addr: normalized_cfg.upstream_socks5_addr.clone(),
                auth: None,
                timeout: normalized_cfg.handshake_timeout,
            })
        } else {
            None
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(ServerState {
            conn_semaphore: Arc::new(Semaphore::new(normalized_cfg.max_connections)),
            cfg: normalized_cfg,
            tcp_addr,
            udp_addr,
            udp_socket: udp_socket.clone(),
            associations: Arc::clone(&self.associations),
            shutdown_tx,
            upstream_dialer,
        });

        let accept_state = Arc::clone(&state);
        let accept_shutdown = shutdown_rx.clone();
        let accept_task = tokio::spawn(async move {
            run_accept_loop(tcp_listener, accept_state, accept_shutdown).await;
        });

        let udp_task = udp_socket.map(|sock| {
            let associations = Arc::clone(&self.associations);
            let dns_cache = self.dns_cache.clone();
            tokio::spawn(async move {
                run_udp_loop(sock, udp_is_v6, associations, dns_cache, shutdown_rx).await;
            })
        });

        self.running = Some(RunningServer {
            state,
            accept_task,
            udp_task,
        });

        Ok(())
    }

    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.running.as_ref().map(|r| r.state.tcp_addr)
    }

    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.running.as_ref().and_then(|r| r.state.udp_addr)
    }

    pub async fn shutdown(&mut self) {
        let Some(running) = self.running.take() else {
            self.associations.close_all();
            return;
        };

        let _ = running.state.shutdown_tx.send(true);
        running.state.associations.close_all();

        let _ = running.accept_task.await;
        if let Some(udp_task) = running.udp_task {
            let _ = udp_task.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn associations(&self) -> &Arc<AssociationTable> {
        &self.associations
    }

    #[cfg(test)]
    pub(crate) fn dns_cache(&self) -> &DnsCache {
        &self.dns_cache
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(running) = self.running.take() {
            let _ = running.state.shutdown_tx.send(true);
            running.state.associations.close_all();
            running.accept_task.abort();
            if let Some(udp_task) = running.udp_task {
                udp_task.abort();
            }
        } else {
            self.associations.close_all();
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                };

                let Ok(permit) = Arc::clone(&state.conn_semaphore).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };

                let _ = stream.set_nodelay(true);
                let conn_state = Arc::clone(&state);
                let conn_shutdown = state.shutdown_tx.subscribe();

                tokio::spawn(async move {
                    let _permit = permit;
                    handle_client(stream, peer_addr, conn_state, conn_shutdown).await;
                });
            }
        }
    }
}

async fn handle_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<ServerState>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let handshake_res = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return,
        res = tokio::time::timeout(state.cfg.handshake_timeout, async {
            negotiate_auth(&mut stream, state.cfg.auth.as_ref()).await?;
            read_request(&mut stream).await
        }) => res,
    };

    let (cmd, target) = match handshake_res {
        Ok(Ok(req)) => req,
        Ok(Err(Socks5Error::AddressTypeUnsupported(_))) => {
            let _ = write_reply(
                &mut stream,
                REPLY_ADDR_TYPE_UNSUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
            return;
        }
        Ok(Err(_)) | Err(_) => return,
    };

    match cmd {
        CMD_CONNECT => handle_connect(&mut stream, target, &state, shutdown_rx).await,
        CMD_UDP_ASSOCIATE => {
            if !state.cfg.allow_udp || state.udp_socket.is_none() {
                let _ = write_reply(
                    &mut stream,
                    REPLY_COMMAND_UNSUPPORTED,
                    SocketAddr::from(([0, 0, 0, 0], 0)),
                )
                .await;
                return;
            }
            handle_udp_associate(&mut stream, peer_addr, target, &state, shutdown_rx).await;
        }
        _ => {
            let _ = write_reply(
                &mut stream,
                REPLY_COMMAND_UNSUPPORTED,
                SocketAddr::from(([0, 0, 0, 0], 0)),
            )
            .await;
        }
    }
}

async fn handle_connect(
    client: &mut TcpStream,
    target: TargetAddr,
    state: &ServerState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let dial_result = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return,
        res = async {
            if let Some(dialer) = &state.upstream_dialer {
                dialer.connect(&target.to_string()).await
            } else {
                dial_direct(&target, state.cfg.handshake_timeout).await
            }
        } => res,
    };

    let mut upstream = match dial_result {
        Ok(stream) => stream,
        Err(err) => {
            let reply_code = match &err {
                Socks5Error::Io(io_err) if io_err.kind() == ErrorKind::ConnectionRefused => {
                    REPLY_CONNECTION_REFUSED
                }
                _ => REPLY_GENERAL_FAILURE,
            };
            let _ = write_reply(client, reply_code, SocketAddr::from(([0, 0, 0, 0], 0))).await;
            return;
        }
    };

    let _ = upstream.set_nodelay(true);
    let bind_addr = upstream
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));

    if write_reply(client, REPLY_SUCCEEDED, bind_addr)
        .await
        .is_err()
    {
        return;
    }

    let buf_size = state.cfg.tcp_buffer_size;
    tokio::select! {
        biased;
        _ = shutdown_rx.changed() => {}
        _ = tokio::io::copy_bidirectional_with_sizes(client, &mut upstream, buf_size, buf_size) => {}
    }
}

async fn dial_direct(target: &TargetAddr, timeout: Duration) -> Result<TcpStream, Socks5Error> {
    tokio::time::timeout(timeout, async {
        match target {
            TargetAddr::Ip(sa) => Ok(TcpStream::connect(canonical_socket_addr(*sa)).await?),
            TargetAddr::Domain(host, port) => Ok(TcpStream::connect((host.as_str(), *port)).await?),
        }
    })
    .await
    .map_err(|_| Socks5Error::Timeout(format!("direct connect to {target} timed out")))?
}

struct AssociationGuard {
    table: Arc<AssociationTable>,
    assoc: Arc<UdpAssociation>,
}

impl Drop for AssociationGuard {
    fn drop(&mut self) {
        self.table.remove(self.assoc.id());
    }
}

async fn handle_udp_associate(
    control: &mut TcpStream,
    peer_addr: SocketAddr,
    target: TargetAddr,
    state: &ServerState,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let tcp_peer_ip = canonical_ip(peer_addr.ip());
    let (req_ip, req_port) = match target {
        TargetAddr::Ip(sa) => {
            let sa = canonical_socket_addr(sa);
            (Some(sa.ip()), sa.port())
        }
        TargetAddr::Domain(host, port) => (host.parse::<IpAddr>().ok().map(canonical_ip), port),
    };

    let client_ip = match req_ip {
        Some(ip) if !ip.is_unspecified() && !ip.is_loopback() => ip,
        _ => tcp_peer_ip,
    };
    let initial_client_addr = SocketAddr::new(client_ip, req_port);

    let assoc = state
        .associations
        .insert(initial_client_addr, state.cfg.udp_timeout);
    let _guard = AssociationGuard {
        table: Arc::clone(&state.associations),
        assoc,
    };

    let reply_addr = SocketAddr::new(state.public_host_ip(), state.public_port());
    if write_reply(control, REPLY_SUCCEEDED, reply_addr)
        .await
        .is_err()
    {
        return;
    }

    let mut discard = [0u8; 256];
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            res = control.read(&mut discard) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{
        build_udp_request, parse_udp_request, TargetAddrRef, ATYP_IPV4, AUTH_METHOD_NONE,
        SOCKS_VERSION,
    };
    use tokio::io::AsyncWriteExt;
    use tokio::time::timeout;

    #[tokio::test]
    async fn test_udp_association_cleaned_up_on_tcp_control_close_and_domain_cache_relay() {
        let echo_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_sock.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
                let _ = echo_sock.send_to(&buf[..n], peer).await;
            }
        });

        let mut server = Server::new(
            Config::new("127.0.0.1:0")
                .with_public_host("127.0.0.1")
                .with_allow_udp(true),
        );
        // Pre-seed DNS cache so domain UDP request resolves without external DNS.
        server.dns_cache().insert(
            "cached-echo.internal",
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        server.start().await.unwrap();

        let mut control = TcpStream::connect(server.tcp_addr().unwrap())
            .await
            .unwrap();
        control
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
            .await
            .unwrap();
        let mut greeting = [0u8; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [SOCKS_VERSION, AUTH_METHOD_NONE]);

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_port = client_udp.local_addr().unwrap().port();
        let mut assoc_req = vec![
            SOCKS_VERSION,
            CMD_UDP_ASSOCIATE,
            0x00,
            ATYP_IPV4,
            0,
            0,
            0,
            0,
        ];
        assoc_req.extend_from_slice(&client_port.to_be_bytes());
        control.write_all(&assoc_req).await.unwrap();

        let mut assoc_reply = [0u8; 10];
        control.read_exact(&mut assoc_reply).await.unwrap();
        assert_eq!(assoc_reply[1], REPLY_SUCCEEDED);
        assert_eq!(server.associations().len(), 1);

        let relay_port = u16::from_be_bytes([assoc_reply[8], assoc_reply[9]]);
        let relay_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port);

        // Send ATYP_DOMAIN UDP packet hitting the pre-seeded DNS cache
        let pkt = build_udp_request(
            &TargetAddr::Domain("cached-echo.internal".to_string(), echo_addr.port()),
            b"via-domain-cache",
        )
        .unwrap();
        client_udp.send_to(&pkt, relay_addr).await.unwrap();

        let mut buf = [0u8; 1024];
        let (n, _) = timeout(Duration::from_secs(5), client_udp.recv_from(&mut buf))
            .await
            .expect("domain udp recv timeout")
            .expect("domain udp recv");
        let (src, data) = parse_udp_request(&buf[..n]).unwrap();
        assert_eq!(src, TargetAddrRef::Ip(echo_addr));
        assert_eq!(data, b"via-domain-cache");

        // Close TCP control connection -> association MUST be removed immediately (even after adoption!)
        drop(control);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !server.associations().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            server.associations().len(),
            0,
            "association should be cleaned up when TCP control closes"
        );

        server.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn test_max_connections_semaphore_enforced() {
        let mut server = Server::new(
            Config::new("127.0.0.1:0")
                .with_public_host("127.0.0.1")
                .with_max_connections(1)
                .with_handshake_timeout(Duration::from_secs(5)),
        );
        server.start().await.unwrap();
        let tcp_addr = server.tcp_addr().unwrap();

        // Hold the sole connection permit
        let mut first = TcpStream::connect(tcp_addr).await.unwrap();
        first
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
            .await
            .unwrap();
        let mut reply = [0u8; 2];
        first.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_NONE]);

        // Second concurrent connection should be rejected immediately by semaphore
        let mut second = TcpStream::connect(tcp_addr).await.unwrap();
        let mut buf = [0u8; 2];
        let res = timeout(Duration::from_secs(2), second.read(&mut buf))
            .await
            .expect("second connection should close promptly");
        assert!(matches!(res, Ok(0) | Err(_)));

        // Release first connection -> new connection succeeds
        drop(first);
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut third = TcpStream::connect(tcp_addr).await.unwrap();
        third
            .write_all(&[SOCKS_VERSION, 0x01, AUTH_METHOD_NONE])
            .await
            .unwrap();
        third.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [SOCKS_VERSION, AUTH_METHOD_NONE]);

        server.shutdown().await;
    }

    #[tokio::test]
    async fn test_dialer_supports_domain_and_ipv6_targets() {
        let echo_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_v4_port = echo_v4.local_addr().unwrap().port();
        let v4_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_v4.accept().await {
                let mut b = [0u8; 16];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            }
        });

        let mut server = Server::new(Config::new("127.0.0.1:0").with_public_host("127.0.0.1"));
        server.start().await.unwrap();
        let dialer = Dialer::new(server.tcp_addr().unwrap().to_string());

        // Domain target ("localhost:<port>")
        let mut s = dialer
            .connect(&format!("localhost:{echo_v4_port}"))
            .await
            .expect("dial localhost domain");
        s.write_all(b"dom").await.unwrap();
        let mut out = [0u8; 3];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"dom");

        // IPv6 target ("[::1]:<port>") if IPv6 loopback is enabled
        if let Ok(echo_v6) = TcpListener::bind("[::1]:0").await {
            let echo_v6_addr = echo_v6.local_addr().unwrap();
            let v6_task = tokio::spawn(async move {
                if let Ok((mut s, _)) = echo_v6.accept().await {
                    let mut b = [0u8; 16];
                    if let Ok(n) = s.read(&mut b).await {
                        let _ = s.write_all(&b[..n]).await;
                    }
                }
            });
            let mut s6 = dialer
                .connect(&echo_v6_addr.to_string())
                .await
                .expect("dial ipv6 target");
            s6.write_all(b"v6!").await.unwrap();
            let mut out6 = [0u8; 3];
            s6.read_exact(&mut out6).await.unwrap();
            assert_eq!(&out6, b"v6!");
            v6_task.abort();
        }

        server.shutdown().await;
        v4_task.abort();
    }
}
