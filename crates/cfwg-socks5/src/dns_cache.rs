use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::config::canonical_ip;
use crate::Socks5Error;

pub const DEFAULT_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
pub const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Clone, Debug)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

#[derive(Debug)]
struct DnsCacheInner {
    ttl: Duration,
    max_entries: usize,
    entries: RwLock<HashMap<String, CacheEntry>>,
}

/// Thread-safe TTL DNS cache backed by `parking_lot::RwLock` with bounded capacity.
#[derive(Clone, Debug)]
pub struct DnsCache {
    inner: Arc<DnsCacheInner>,
}

impl Default for DnsCache {
    fn default() -> Self {
        Self::new(DEFAULT_DNS_CACHE_TTL, DEFAULT_DNS_CACHE_MAX_ENTRIES)
    }
}

impl DnsCache {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            inner: Arc::new(DnsCacheInner {
                ttl,
                max_entries,
                entries: RwLock::new(HashMap::new()),
            }),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.inner.ttl
    }

    pub fn max_entries(&self) -> usize {
        self.inner.max_entries
    }

    pub fn len(&self) -> usize {
        self.inner.entries.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.entries.read().is_empty()
    }

    pub fn clear(&self) {
        self.inner.entries.write().clear();
    }

    pub fn get(&self, host: &str) -> Option<Vec<IpAddr>> {
        let now = Instant::now();
        let entries = self.inner.entries.read();
        let entry = if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            entries.get(host)
        } else {
            let lower = host.to_ascii_lowercase();
            entries.get(&lower)
        }?;
        if now < entry.expires_at {
            Some(entry.ips.clone())
        } else {
            None
        }
    }

    pub fn get_first(&self, host: &str) -> Option<IpAddr> {
        let now = Instant::now();
        let entries = self.inner.entries.read();
        let entry = if host.bytes().all(|b| !b.is_ascii_uppercase()) {
            entries.get(host)
        } else {
            let lower = host.to_ascii_lowercase();
            entries.get(&lower)
        }?;
        if now < entry.expires_at {
            entry.ips.first().copied()
        } else {
            None
        }
    }

    pub fn insert(&self, host: &str, ips: Vec<IpAddr>) {
        if ips.is_empty() || self.inner.max_entries == 0 || self.inner.ttl.is_zero() {
            return;
        }
        let key = host.to_ascii_lowercase();
        let now = Instant::now();
        let expires_at = now + self.inner.ttl;

        let mut entries = self.inner.entries.write();
        if entries.len() >= self.inner.max_entries && !entries.contains_key(&key) {
            entries.retain(|_, v| now < v.expires_at);
            if entries.len() >= self.inner.max_entries {
                if let Some(oldest_key) = entries
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    entries.remove(&oldest_key);
                }
            }
        }

        let canonical_ips: Vec<IpAddr> = ips.into_iter().map(canonical_ip).collect();
        entries.insert(
            key,
            CacheEntry {
                ips: canonical_ips,
                expires_at,
            },
        );
    }

    pub async fn resolve(&self, host: &str, port: u16) -> Result<SocketAddr, Socks5Error> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(SocketAddr::new(canonical_ip(ip), port));
        }

        if let Some(ip) = self.get_first(host) {
            return Ok(SocketAddr::new(ip, port));
        }

        let resolved: Vec<IpAddr> = tokio::net::lookup_host((host, port))
            .await?
            .map(|sa| canonical_ip(sa.ip()))
            .collect();

        let Some(&first) = resolved.first() else {
            return Err(Socks5Error::InvalidAddress(format!(
                "dns lookup returned no addresses for {host}"
            )));
        };

        self.insert(host, resolved);
        Ok(SocketAddr::new(first, port))
    }
}
