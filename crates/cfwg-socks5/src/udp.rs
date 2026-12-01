use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::config::{adapt_addr_for_socket, canonical_socket_addr};
use crate::dns_cache::DnsCache;
use crate::protocol::{
    encode_udp_header_right_aligned, parse_udp_request, TargetAddr, TargetAddrRef,
};
use crate::Socks5Error;

const MAX_UDP_PAYLOAD: usize = 65_535;
const MAX_SOCKS5_UDP_HEADER: usize = 22;

struct OutboundSlot {
    socket: RwLock<Option<Arc<UdpSocket>>>,
    init_lock: AsyncMutex<()>,
}

impl OutboundSlot {
    fn new() -> Self {
        Self {
            socket: RwLock::new(None),
            init_lock: AsyncMutex::new(()),
        }
    }

    fn try_get(&self) -> Option<Arc<UdpSocket>> {
        self.socket.read().clone()
    }

    fn clear(&self) {
        *self.socket.write() = None;
    }

    fn clear_if_same(&self, target: &Arc<UdpSocket>) {
        let mut guard = self.socket.write();
        if let Some(current) = guard.as_ref() {
            if Arc::ptr_eq(current, target) {
                *guard = None;
            }
        }
    }
}

/// Stateful per-client UDP association maintaining persistent outbound IPv4 and IPv6
/// UDP sockets so NAT source-port mappings stay stable across datagrams.
pub struct UdpAssociation {
    id: u64,
    client_addr: RwLock<SocketAddr>,
    v4_slot: OutboundSlot,
    v6_slot: OutboundSlot,
    epoch: Instant,
    last_activity_ms: AtomicU64,
    idle_timeout: Duration,
    cancel_tx: watch::Sender<bool>,
}

impl UdpAssociation {
    pub(crate) fn new(id: u64, client_addr: SocketAddr, idle_timeout: Duration) -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            id,
            client_addr: RwLock::new(canonical_socket_addr(client_addr)),
            v4_slot: OutboundSlot::new(),
            v6_slot: OutboundSlot::new(),
            epoch: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            idle_timeout,
            cancel_tx,
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn client_addr(&self) -> SocketAddr {
        *self.client_addr.read()
    }

    pub(crate) fn set_client_addr(&self, addr: SocketAddr) {
        *self.client_addr.write() = canonical_socket_addr(addr);
    }

    pub fn is_closed(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    pub fn close(&self) {
        let _ = self.cancel_tx.send(true);
        self.v4_slot.clear();
        self.v6_slot.clear();
    }

    pub(crate) fn touch(&self) {
        let elapsed_ms = self.epoch.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_activity_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    fn remaining_idle_duration(&self) -> Duration {
        let last_ms = self.last_activity_ms.load(Ordering::Relaxed);
        let elapsed_since_last = self
            .epoch
            .elapsed()
            .saturating_sub(Duration::from_millis(last_ms));
        self.idle_timeout.saturating_sub(elapsed_since_last)
    }

    fn slot(&self, is_v6: bool) -> &OutboundSlot {
        if is_v6 {
            &self.v6_slot
        } else {
            &self.v4_slot
        }
    }

    pub(crate) fn try_get_outbound(&self, is_v6: bool) -> Option<Arc<UdpSocket>> {
        if self.is_closed() {
            return None;
        }
        self.slot(is_v6).try_get()
    }

    pub(crate) async fn get_or_init_outbound(
        self: &Arc<Self>,
        is_v6: bool,
        server_udp: Arc<UdpSocket>,
        server_udp_is_v6: bool,
    ) -> Result<Arc<UdpSocket>, Socks5Error> {
        if self.is_closed() {
            return Err(Socks5Error::Protocol(
                "udp association is closed".to_string(),
            ));
        }

        let slot = self.slot(is_v6);
        if let Some(existing) = slot.try_get() {
            return Ok(existing);
        }

        let _init_guard = slot.init_lock.lock().await;
        if self.is_closed() {
            return Err(Socks5Error::Protocol(
                "udp association is closed".to_string(),
            ));
        }
        if let Some(existing) = slot.try_get() {
            return Ok(existing);
        }

        let sock = if is_v6 {
            bind_outbound_udp_v6()?
        } else {
            bind_outbound_udp_v4()?
        };
        let sock = Arc::new(sock);

        {
            let mut guard = slot.socket.write();
            if self.is_closed() {
                return Err(Socks5Error::Protocol(
                    "udp association is closed".to_string(),
                ));
            }
            *guard = Some(Arc::clone(&sock));
        }

        self.touch();

        let assoc_clone = Arc::clone(self);
        let outbound_clone = Arc::clone(&sock);
        tokio::spawn(async move {
            run_reverse_relay(
                assoc_clone,
                outbound_clone,
                server_udp,
                server_udp_is_v6,
                is_v6,
            )
            .await;
        });

        Ok(sock)
    }
}

fn bind_outbound_udp_v4() -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    socket.bind(&SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_udp)
}

fn bind_outbound_udp_v6() -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_only_v6(true);
    let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0);
    socket.bind(&SockAddr::from(addr))?;
    socket.set_nonblocking(true)?;
    let std_udp: std::net::UdpSocket = socket.into();
    UdpSocket::from_std(std_udp)
}

async fn run_reverse_relay(
    assoc: Arc<UdpAssociation>,
    outbound: Arc<UdpSocket>,
    server_udp: Arc<UdpSocket>,
    server_udp_is_v6: bool,
    is_v6_slot: bool,
) {
    let mut cancel_rx = assoc.cancel_tx.subscribe();
    if *cancel_rx.borrow() {
        return;
    }

    // Single reusable buffer per association outbound socket:
    // 22 bytes headroom for SOCKS5 UDP header + 65535 bytes max datagram payload.
    let mut buf = vec![0u8; MAX_SOCKS5_UDP_HEADER + MAX_UDP_PAYLOAD];

    loop {
        let remaining = assoc.remaining_idle_duration();
        if remaining.is_zero() {
            assoc.slot(is_v6_slot).clear_if_same(&outbound);
            return;
        }

        tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    return;
                }
            }
            res = outbound.recv_from(&mut buf[MAX_SOCKS5_UDP_HEADER..]) => {
                match res {
                    Ok((n, peer)) => {
                        assoc.touch();
                        let header_slot: &mut [u8; MAX_SOCKS5_UDP_HEADER] = (&mut buf[..MAX_SOCKS5_UDP_HEADER])
                            .try_into()
                            .expect("fixed 22-byte header slice");
                        let start = encode_udp_header_right_aligned(peer, header_slot);
                        let client_addr = adapt_addr_for_socket(server_udp_is_v6, assoc.client_addr());
                        let _ = server_udp
                            .send_to(&buf[start..MAX_SOCKS5_UDP_HEADER + n], client_addr)
                            .await;
                    }
                    Err(_) => {
                        assoc.slot(is_v6_slot).clear_if_same(&outbound);
                        return;
                    }
                }
            }
            _ = tokio::time::sleep(remaining) => {
                if assoc.remaining_idle_duration().is_zero() {
                    assoc.slot(is_v6_slot).clear_if_same(&outbound);
                    return;
                }
            }
        }
    }
}

#[derive(Default)]
struct TableInner {
    by_id: HashMap<u64, Arc<UdpAssociation>>,
    by_addr: HashMap<SocketAddr, u64>,
}

/// Concurrent registry of active UDP associations with exact lookup and Docker/NAT
/// source-address adoption semantics matching the legacy Go server.
#[derive(Default)]
pub struct AssociationTable {
    next_id: AtomicU64,
    inner: RwLock<TableInner>,
}

impl AssociationTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.inner.read().by_id.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().by_id.is_empty()
    }

    pub fn insert(&self, client_addr: SocketAddr, idle_timeout: Duration) -> Arc<UdpAssociation> {
        let client_addr = canonical_socket_addr(client_addr);
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let assoc = Arc::new(UdpAssociation::new(id, client_addr, idle_timeout));

        let mut inner = self.inner.write();
        inner.by_id.insert(id, Arc::clone(&assoc));
        if client_addr.port() != 0 {
            inner.by_addr.insert(client_addr, id);
        }
        assoc
    }

    pub fn remove(&self, id: u64) {
        let removed = {
            let mut inner = self.inner.write();
            if let Some(assoc) = inner.by_id.remove(&id) {
                let addr = assoc.client_addr();
                if inner.by_addr.get(&addr) == Some(&id) {
                    inner.by_addr.remove(&addr);
                }
                Some(assoc)
            } else {
                None
            }
        };
        if let Some(assoc) = removed {
            assoc.close();
        }
    }

    pub fn close_all(&self) {
        let drained: Vec<Arc<UdpAssociation>> = {
            let mut inner = self.inner.write();
            inner.by_addr.clear();
            inner.by_id.drain().map(|(_, assoc)| assoc).collect()
        };
        for assoc in drained {
            assoc.close();
        }
    }

    /// Resolve the UDP association for an observed datagram source address:
    /// 1. Exact `SocketAddr` lookup.
    /// 2. Unique match on source port when stored IP is loopback, unspecified, or equal.
    /// 3. Unique match on unspecified client port (`0`) with compatible IP.
    /// 4. Sole active association adoption (Docker/NAT port remapping).
    pub fn association_for_source(&self, observed: SocketAddr) -> Option<Arc<UdpAssociation>> {
        let observed = canonical_socket_addr(observed);

        // Fast path: exact match under shared read lock.
        {
            let inner = self.inner.read();
            if let Some(&id) = inner.by_addr.get(&observed) {
                if let Some(assoc) = inner.by_id.get(&id) {
                    return Some(Arc::clone(assoc));
                }
            }
        }

        // Slow path: adopt under exclusive write lock.
        let mut inner = self.inner.write();
        if let Some(&id) = inner.by_addr.get(&observed) {
            if let Some(assoc) = inner.by_id.get(&id) {
                return Some(Arc::clone(assoc));
            }
        }

        if let Some(adopted) = Self::adopt_matching_source_port_locked(&mut inner, observed) {
            return Some(adopted);
        }

        if let Some(adopted) = Self::adopt_unspecified_port_locked(&mut inner, observed) {
            return Some(adopted);
        }

        Self::adopt_sole_association_locked(&mut inner, observed)
    }

    fn adopt_matching_source_port_locked(
        inner: &mut TableInner,
        observed: SocketAddr,
    ) -> Option<Arc<UdpAssociation>> {
        let mut matched_id: Option<u64> = None;

        for (&id, assoc) in &inner.by_id {
            let stored = assoc.client_addr();
            if stored.port() != observed.port() {
                continue;
            }
            if !stored.ip().is_loopback()
                && !stored.ip().is_unspecified()
                && stored.ip() != observed.ip()
            {
                continue;
            }
            if matched_id.is_some() {
                return None;
            }
            matched_id = Some(id);
        }

        let id = matched_id?;
        Self::adopt_locked(inner, id, observed)
    }

    fn adopt_unspecified_port_locked(
        inner: &mut TableInner,
        observed: SocketAddr,
    ) -> Option<Arc<UdpAssociation>> {
        let mut matched_id: Option<u64> = None;

        for (&id, assoc) in &inner.by_id {
            let stored = assoc.client_addr();
            if stored.port() != 0 {
                continue;
            }
            if !stored.ip().is_loopback()
                && !stored.ip().is_unspecified()
                && stored.ip() != observed.ip()
            {
                continue;
            }
            if matched_id.is_some() {
                return None;
            }
            matched_id = Some(id);
        }

        let id = matched_id?;
        Self::adopt_locked(inner, id, observed)
    }

    fn adopt_sole_association_locked(
        inner: &mut TableInner,
        observed: SocketAddr,
    ) -> Option<Arc<UdpAssociation>> {
        if inner.by_id.len() != 1 {
            return None;
        }
        let (&id, _) = inner.by_id.iter().next()?;
        Self::adopt_locked(inner, id, observed)
    }

    fn adopt_locked(
        inner: &mut TableInner,
        id: u64,
        observed: SocketAddr,
    ) -> Option<Arc<UdpAssociation>> {
        let assoc = Arc::clone(inner.by_id.get(&id)?);
        let old_addr = assoc.client_addr();
        if inner.by_addr.get(&old_addr) == Some(&id) {
            inner.by_addr.remove(&old_addr);
        }
        assoc.set_client_addr(observed);
        inner.by_addr.insert(observed, id);
        Some(assoc)
    }
}

/// Main UDP relay receive loop. Reuses one 64 KiB buffer and forwards established
/// associations with cached/IP targets synchronously without per-packet allocation or spawning.
pub(crate) async fn run_udp_loop(
    server_udp: Arc<UdpSocket>,
    server_udp_is_v6: bool,
    associations: Arc<AssociationTable>,
    dns_cache: DnsCache,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; MAX_UDP_PAYLOAD];

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            res = server_udp.recv_from(&mut buf) => {
                let (n, raw_src) = match res {
                    Ok(pair) => pair,
                    Err(_) => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                };

                let Some(assoc) = associations.association_for_source(raw_src) else {
                    continue;
                };

                let Ok((target, payload)) = parse_udp_request(&buf[..n]) else {
                    continue;
                };

                // Zero-allocation hot path: IP or cached DNS target + already-bound outbound socket.
                let resolved_opt = match target {
                    TargetAddrRef::Ip(sa) => Some(canonical_socket_addr(sa)),
                    TargetAddrRef::Domain(host, port) => {
                        dns_cache.get_first(host).map(|ip| SocketAddr::new(ip, port))
                    }
                };

                if let Some(dst) = resolved_opt {
                    if let Some(outbound) = assoc.try_get_outbound(dst.is_ipv6()) {
                        assoc.touch();
                        match outbound.try_send_to(payload, dst) {
                            Ok(_) => continue,
                            Err(err) if err.kind() != ErrorKind::WouldBlock => continue,
                            Err(_) => {}
                        }
                    }
                }

                // Cold path: DNS resolution, initial outbound socket bind, or async backpressure.
                let target_owned = target.to_owned_target();
                let payload_owned = payload.to_vec();
                let server_udp_clone = Arc::clone(&server_udp);
                let dns_cache_clone = dns_cache.clone();

                tokio::spawn(async move {
                    forward_udp_cold(
                        assoc,
                        server_udp_clone,
                        server_udp_is_v6,
                        dns_cache_clone,
                        target_owned,
                        payload_owned,
                    )
                    .await;
                });
            }
        }
    }
}

async fn forward_udp_cold(
    assoc: Arc<UdpAssociation>,
    server_udp: Arc<UdpSocket>,
    server_udp_is_v6: bool,
    dns_cache: DnsCache,
    target: TargetAddr,
    payload: Vec<u8>,
) {
    let dst = match target {
        TargetAddr::Ip(sa) => canonical_socket_addr(sa),
        TargetAddr::Domain(host, port) => match dns_cache.resolve(&host, port).await {
            Ok(sa) => sa,
            Err(_) => return,
        },
    };

    let Ok(outbound) = assoc
        .get_or_init_outbound(dst.is_ipv6(), server_udp, server_udp_is_v6)
        .await
    else {
        return;
    };

    assoc.touch();
    let _ = outbound.send_to(&payload, dst).await;
}
