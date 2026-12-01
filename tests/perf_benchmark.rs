#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cfwg_socks5::{Config, Dialer, Server, TargetAddr, build_udp_request, parse_udp_request};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

async fn start_raw_tcp_echo_server() -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break };
                    let _ = stream.set_nodelay(true);
                    tokio::spawn(async move {
                        let (mut reader, mut writer) = stream.split();
                        let _ = tokio::io::copy(&mut reader, &mut writer).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

#[tokio::test]
async fn perf_tcp_multistream_relay_throughput() {
    const STREAMS: usize = 4;
    const BYTES_PER_STREAM: usize = 8 * 1024 * 1024; // 8 MiB per stream (32 MiB each way = 64 MiB total)
    const CHUNK_SIZE: usize = 64 * 1024;

    let (echo_addr, echo_stop) = start_raw_tcp_echo_server().await;

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(false),
    );
    server.start().await.unwrap();
    let proxy_addr = server.tcp_addr().unwrap();

    let payload_chunk = Arc::new(vec![0xA5u8; CHUNK_SIZE]);
    let start = Instant::now();

    let mut tasks = Vec::with_capacity(STREAMS);
    for _ in 0..STREAMS {
        let proxy_str = proxy_addr.to_string();
        let target_str = echo_addr.to_string();
        let chunk = Arc::clone(&payload_chunk);
        tasks.push(tokio::spawn(async move {
            let dialer = Dialer::new(proxy_str).with_timeout(Duration::from_secs(10));
            let stream = dialer.connect(&target_str).await.unwrap();
            let (mut reader, mut writer) = stream.into_split();

            let writer_task = tokio::spawn(async move {
                let mut sent = 0usize;
                while sent < BYTES_PER_STREAM {
                    let n = (BYTES_PER_STREAM - sent).min(chunk.len());
                    writer.write_all(&chunk[..n]).await.unwrap();
                    sent += n;
                }
                writer.shutdown().await.unwrap();
            });

            let mut recv_buf = vec![0u8; CHUNK_SIZE];
            let mut received = 0usize;
            while received < BYTES_PER_STREAM {
                let n = reader.read(&mut recv_buf).await.unwrap();
                assert!(n > 0, "unexpected EOF after {received} bytes");
                assert!(recv_buf[..n].iter().all(|&b| b == 0xA5));
                received += n;
            }
            writer_task.await.unwrap();
            received
        }));
    }

    let mut total_one_way = 0usize;
    for task in tasks {
        total_one_way += task.await.unwrap();
    }
    let elapsed = start.elapsed();

    // Total bytes moved across the proxy (client->echo + echo->client).
    let total_bytes = (total_one_way * 2) as f64;
    let mib_per_sec = total_bytes / (1024.0 * 1024.0) / elapsed.as_secs_f64();
    println!(
        "[perf] TCP multi-stream relay ({STREAMS} x 8 MiB echoed, 64 MiB duplex): {:.2} MiB/s ({:.1} ms)",
        mib_per_sec,
        elapsed.as_secs_f64() * 1000.0
    );

    assert_eq!(total_one_way, STREAMS * BYTES_PER_STREAM);

    server.shutdown().await;
    let _ = echo_stop.send(true);
}

#[tokio::test]
async fn perf_socks5_handshake_latency() {
    const ITERATIONS: usize = 200;

    let (echo_addr, echo_stop) = start_raw_tcp_echo_server().await;

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(false),
    );
    server.start().await.unwrap();
    let proxy_addr = server.tcp_addr().unwrap();

    let dialer = Dialer::new(proxy_addr.to_string()).with_timeout(Duration::from_secs(5));
    let target_str = echo_addr.to_string();

    // Warmup
    let warmup = dialer.connect(&target_str).await.unwrap();
    drop(warmup);

    let mut samples_us = Vec::with_capacity(ITERATIONS);
    for _ in 0..ITERATIONS {
        let t0 = Instant::now();
        let stream = dialer.connect(&target_str).await.unwrap();
        let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        samples_us.push(elapsed_us);
        drop(stream);
    }

    samples_us.sort_by(|a, b| a.total_cmp(b));
    let avg_us: f64 = samples_us.iter().sum::<f64>() / samples_us.len() as f64;
    let p50_us = samples_us[samples_us.len() / 2];
    let p95_idx = ((samples_us.len() as f64) * 0.95).ceil() as usize - 1;
    let p95_us = samples_us[p95_idx.min(samples_us.len() - 1)];

    println!(
        "[perf] SOCKS5 TCP handshake latency ({ITERATIONS} sequential): avg={avg_us:.1} us, p50={p50_us:.1} us, p95={p95_us:.1} us"
    );

    server.shutdown().await;
    let _ = echo_stop.send(true);
}

#[tokio::test]
async fn perf_udp_associate_throughput_and_nat_port_continuity() {
    const DATAGRAMS: usize = 500;

    // Target UDP echo server that records every observed source address.
    let target_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_udp.local_addr().unwrap();
    let observed_peers = Arc::new(Mutex::new(HashSet::<SocketAddr>::new()));
    let peers_clone = Arc::clone(&observed_peers);
    let (udp_stop_tx, mut udp_stop_rx) = watch::channel(false);

    let target_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                _ = udp_stop_rx.changed() => break,
                res = target_udp.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { break };
                    peers_clone.lock().unwrap().insert(peer);
                    let _ = target_udp.send_to(&buf[..n], peer).await;
                }
            }
        }
    });

    let mut server = Server::new(
        Config::new("127.0.0.1:0")
            .with_public_host("127.0.0.1")
            .with_allow_udp(true),
    );
    server.start().await.unwrap();
    let proxy_tcp_addr = server.tcp_addr().unwrap();

    // Open TCP control connection and establish UDP ASSOCIATE.
    let mut ctrl = TcpStream::connect(proxy_tcp_addr).await.unwrap();
    ctrl.set_nodelay(true).unwrap();

    // Method greeting: VER=5, NMETHODS=1, NO_AUTH=0
    ctrl.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_reply = [0u8; 2];
    ctrl.read_exact(&mut method_reply).await.unwrap();
    assert_eq!(method_reply, [0x05, 0x00]);

    // Bind client UDP socket so we pass its exact port to UDP ASSOCIATE.
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_udp_addr = client_udp.local_addr().unwrap();
    let port_bytes = client_udp_addr.port().to_be_bytes();

    // CMD=UDP ASSOCIATE (0x03), ATYP=IPv4 (0x01), 127.0.0.1:<client_port>
    ctrl.write_all(&[
        0x05,
        0x03,
        0x00,
        0x01,
        127,
        0,
        0,
        1,
        port_bytes[0],
        port_bytes[1],
    ])
    .await
    .unwrap();

    let mut reply_head = [0u8; 10];
    ctrl.read_exact(&mut reply_head).await.unwrap();
    assert_eq!(reply_head[0], 0x05);
    assert_eq!(reply_head[1], 0x00);
    assert_eq!(reply_head[3], 0x01);
    let relay_ip =
        std::net::Ipv4Addr::new(reply_head[4], reply_head[5], reply_head[6], reply_head[7]);
    let relay_port = u16::from_be_bytes([reply_head[8], reply_head[9]]);
    let relay_addr = SocketAddr::from((relay_ip, relay_port));

    let target = TargetAddr::Ip(target_addr);
    let mut recv_buf = [0u8; 2048];

    let start = Instant::now();
    for seq in 0..DATAGRAMS {
        let payload = format!("cfwg-udp-packet-{seq:04}");
        let packet = build_udp_request(&target, payload.as_bytes()).unwrap();
        client_udp.send_to(&packet, relay_addr).await.unwrap();

        let (n, _) =
            tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut recv_buf))
                .await
                .expect("timed out waiting for UDP reply")
                .unwrap();
        let (reply_target, reply_payload) = parse_udp_request(&recv_buf[..n]).unwrap();
        assert_eq!(reply_target.to_owned_target(), target);
        assert_eq!(reply_payload, payload.as_bytes());
    }
    let elapsed = start.elapsed();

    let single_nat_peer = {
        let peers = observed_peers.lock().unwrap();
        assert_eq!(
            peers.len(),
            1,
            "expected 100% identical NAT source port across all {DATAGRAMS} datagrams, observed: {peers:?}"
        );
        *peers.iter().next().unwrap()
    };

    let pps = DATAGRAMS as f64 / elapsed.as_secs_f64();
    let avg_rtt_us = (elapsed.as_secs_f64() * 1_000_000.0) / DATAGRAMS as f64;
    println!(
        "[perf] UDP Associate stateful relay ({DATAGRAMS} datagrams): {:.0} datagrams/sec, avg RTT={avg_rtt_us:.1} us, NAT port preserved ({single_nat_peer})",
        pps
    );

    drop(ctrl);
    server.shutdown().await;
    let _ = udp_stop_tx.send(true);
    let _ = target_task.await;
}
