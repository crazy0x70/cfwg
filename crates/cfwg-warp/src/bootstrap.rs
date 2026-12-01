use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, SecondsFormat, Utc};
use rand::TryRng;
use rand::rngs::SysRng;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::{Config, StackMode, UNSPECIFIED};
use crate::error::WarpError;
use crate::state::State;
use crate::warpapi::{Device, LicenseUpdateInput, RegistrationInput, WarpApi};

type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

pub fn generate_wireguard_keypair() -> (String, String) {
    let mut bytes = [0u8; 32];
    SysRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failed");
    bytes[0] &= 248;
    bytes[31] = (bytes[31] & 127) | 64;

    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);

    (
        STANDARD.encode(secret.to_bytes()),
        STANDARD.encode(public.as_bytes()),
    )
}

#[async_trait]
pub trait Bootstrapper: Send + Sync {
    async fn ensure_device(&self, cfg: &Config, current: State) -> Result<State, WarpError>;
}

#[async_trait]
impl<T: Bootstrapper + ?Sized> Bootstrapper for Arc<T> {
    async fn ensure_device(&self, cfg: &Config, current: State) -> Result<State, WarpError> {
        (**self).ensure_device(cfg, current).await
    }
}

pub struct LegacyBootstrapper<C> {
    client: C,
    now: ClockFn,
}

impl<C> LegacyBootstrapper<C> {
    pub fn new(client: C) -> Self {
        Self {
            client,
            now: Arc::new(Utc::now),
        }
    }

    pub fn with_clock<F>(client: C, now: F) -> Self
    where
        F: Fn() -> DateTime<Utc> + Send + Sync + 'static,
    {
        Self {
            client,
            now: Arc::new(now),
        }
    }
}

impl<C: WarpApi> LegacyBootstrapper<C> {
    pub async fn refresh(&self, current: &State) -> Result<State, WarpError> {
        if current.device_id.is_empty()
            || current.access_token.is_empty()
            || current.private_key.is_empty()
        {
            return Err(WarpError::Bootstrap(
                "state cannot be refreshed".to_string(),
            ));
        }

        self.client
            .set_warp_enabled(&current.device_id, &current.access_token, true)
            .await
            .map_err(|e| WarpError::Bootstrap(format!("enable warp device: {e}")))?;

        let device = self
            .client
            .get_source_device(&current.device_id, &current.access_token)
            .await
            .map_err(|e| WarpError::Bootstrap(format!("fetch warp device: {e}")))?;

        let next = state_from_warp_device(
            &device,
            &current.device_id,
            &current.access_token,
            &current.private_key,
            &current.public_key,
        )?;
        if next.tunnel_protocol != "wireguard" {
            return Err(WarpError::Bootstrap(format!(
                "legacy backend requires wireguard tunnel protocol, got {:?}",
                next.tunnel_protocol
            )));
        }

        Ok(next)
    }

    pub async fn register(&self, cfg: &Config) -> Result<State, WarpError> {
        let (private_key, public_key) = generate_wireguard_keypair();
        let tos = (self.now)().to_rfc3339_opts(SecondsFormat::Secs, true);

        let registration = self
            .client
            .register(RegistrationInput {
                fcm_token: String::new(),
                install_id: random_install_id(),
                key: public_key.clone(),
                locale: "en_US".to_string(),
                model: "PC".to_string(),
                tos,
                device_type: "Android".to_string(),
            })
            .await
            .map_err(|e| WarpError::Bootstrap(format!("register warp device: {e}")))?;

        let device_id = registration.id;
        let token = registration.token;
        if device_id.is_empty() || token.is_empty() {
            return Err(WarpError::Bootstrap(
                "warp registration did not return device credentials".to_string(),
            ));
        }

        self.client
            .set_warp_enabled(&device_id, &token, true)
            .await
            .map_err(|e| WarpError::Bootstrap(format!("enable warp device: {e}")))?;

        let device = self
            .client
            .get_source_device(&device_id, &token)
            .await
            .map_err(|e| WarpError::Bootstrap(format!("fetch warp device: {e}")))?;

        let mut current =
            state_from_warp_device(&device, &device_id, &token, &private_key, &public_key)?;
        if current.tunnel_protocol != "wireguard" {
            return Err(WarpError::Bootstrap(format!(
                "legacy backend requires wireguard tunnel protocol, got {:?}",
                current.tunnel_protocol
            )));
        }

        let license = normalize_license(&cfg.warp_license);
        if !license.is_empty() {
            self.client
                .update_license(LicenseUpdateInput {
                    device_id: current.device_id.clone(),
                    token: current.access_token.clone(),
                    license: license.clone(),
                })
                .await
                .map_err(|e| WarpError::Bootstrap(format!("update warp license: {e}")))?;
            current.license = license;
        }

        Ok(current)
    }

    async fn apply_license(&self, cfg: &Config, mut current: State) -> Result<State, WarpError> {
        let license = normalize_license(&cfg.warp_license);
        if license.is_empty() || license == current.license {
            return Ok(current);
        }
        if current.device_id.is_empty() || current.access_token.is_empty() {
            return Err(WarpError::Bootstrap(
                "legacy state is missing device credentials for license update".to_string(),
            ));
        }

        self.client
            .update_license(LicenseUpdateInput {
                device_id: current.device_id.clone(),
                token: current.access_token.clone(),
                license: license.clone(),
            })
            .await
            .map_err(|e| WarpError::Bootstrap(format!("update warp license: {e}")))?;

        current.license = license;
        Ok(current)
    }
}

#[async_trait]
impl<C: WarpApi> Bootstrapper for LegacyBootstrapper<C> {
    async fn ensure_device(&self, cfg: &Config, mut current: State) -> Result<State, WarpError> {
        current.schema_version = 1;

        if let Ok(refreshed) = self.refresh(&current).await {
            return self.apply_license(cfg, refreshed).await;
        }

        if is_reusable_legacy_state(&current) {
            return self.apply_license(cfg, current).await;
        }

        let created = self.register(cfg).await?;
        self.apply_license(cfg, created).await
    }
}

pub fn state_from_warp_device(
    device: &Device,
    fallback_device_id: &str,
    fallback_token: &str,
    private_key: &str,
    public_key: &str,
) -> Result<State, WarpError> {
    let device_id = if device.id.is_empty() {
        fallback_device_id
    } else {
        &device.id
    };
    let token = if device.token.is_empty() {
        fallback_token
    } else {
        &device.token
    };

    if device_id.is_empty() || token.is_empty() {
        return Err(WarpError::Bootstrap(
            "warp device response is missing credentials".to_string(),
        ));
    }
    let Some(peer) = device.config.peers.first() else {
        return Err(WarpError::Bootstrap(
            "warp device response is missing peers".to_string(),
        ));
    };

    let effective_public_key = if public_key.is_empty() {
        device.key.as_str()
    } else {
        public_key
    };

    Ok(State {
        schema_version: 1,
        device_id: device_id.to_string(),
        access_token: token.to_string(),
        private_key: private_key.to_string(),
        public_key: effective_public_key.to_string(),
        client_id: device.config.client_id.clone(),
        ipv4: device.config.interface.addresses.v4.clone(),
        ipv6: device.config.interface.addresses.v6.clone(),
        peer_public_key: peer.public_key.clone(),
        peer_endpoint: peer.endpoint.host.clone(),
        peer_endpoint_v4: join_endpoint_host_and_port(&peer.endpoint.v4, &peer.endpoint.host),
        peer_endpoint_v6: join_endpoint_host_and_port(&peer.endpoint.v6, &peer.endpoint.host),
        license: device.account.license.clone(),
        warp_enabled: device.warp_enabled,
        tunnel_protocol: effective_tunnel_protocol(device),
        created_at: device.created.clone(),
        updated_at: device.updated.clone(),
    })
}

pub fn effective_tunnel_protocol(device: &Device) -> String {
    let normalized_tunnel_type = normalize_tunnel_protocol_name(&device.tunnel_type);
    if !normalized_tunnel_type.is_empty() {
        return normalized_tunnel_type;
    }

    let normalized_policy = normalize_tunnel_protocol_name(&device.policy.tunnel_protocol);
    if normalized_policy == "wireguard" {
        return normalized_policy;
    }

    if device_looks_like_wireguard(device) {
        return "wireguard".to_string();
    }

    normalized_policy
}

pub fn is_reusable_legacy_state(current: &State) -> bool {
    current.schema_version > 0
        && !current.device_id.is_empty()
        && !current.access_token.is_empty()
        && !current.private_key.is_empty()
        && !current.peer_public_key.is_empty()
        && !current.peer_endpoint.is_empty()
        && current.tunnel_protocol == "wireguard"
}

pub fn select_peer_endpoint(current: &State, stack: StackMode) -> String {
    match stack {
        StackMode::V4 => {
            let endpoint = ensure_endpoint_port(&current.peer_endpoint_v4, &current.peer_endpoint);
            if !endpoint.is_empty() {
                endpoint
            } else {
                current.peer_endpoint.clone()
            }
        }
        StackMode::V6 => {
            let endpoint = ensure_endpoint_port(&current.peer_endpoint_v6, &current.peer_endpoint);
            if !endpoint.is_empty() {
                endpoint
            } else {
                current.peer_endpoint.clone()
            }
        }
        StackMode::Dual => {
            let endpoint_v4 =
                ensure_endpoint_port(&current.peer_endpoint_v4, &current.peer_endpoint);
            if !endpoint_v4.is_empty() {
                return endpoint_v4;
            }
            let endpoint_v6 =
                ensure_endpoint_port(&current.peer_endpoint_v6, &current.peer_endpoint);
            if !endpoint_v6.is_empty() {
                return endpoint_v6;
            }
            current.peer_endpoint.clone()
        }
    }
}

pub fn select_peer_endpoint_addr(current: &State, stack: StackMode) -> Option<IpAddr> {
    match stack {
        StackMode::V4 => parse_endpoint_addr(&current.peer_endpoint_v4),
        StackMode::V6 => parse_endpoint_addr(&current.peer_endpoint_v6),
        StackMode::Dual => parse_endpoint_addr(&current.peer_endpoint_v4)
            .or_else(|| parse_endpoint_addr(&current.peer_endpoint_v6)),
    }
}

pub fn join_endpoint_host_and_port(ip: &str, endpoint: &str) -> String {
    if ip.is_empty() {
        return String::new();
    }
    let host = endpoint_host(ip);
    if host.is_empty() {
        return String::new();
    }

    let Some((_, port)) = split_host_port(endpoint.trim()) else {
        return host;
    };

    join_host_port(&host, port)
}

pub(crate) fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn normalize_license(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == UNSPECIFIED {
        String::new()
    } else {
        trimmed.to_string()
    }
}

fn normalize_tunnel_protocol_name(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn device_looks_like_wireguard(device: &Device) -> bool {
    if device.key_type.trim().eq_ignore_ascii_case("curve25519") {
        return true;
    }

    let Some(peer) = device.config.peers.first() else {
        return false;
    };

    let endpoint = &peer.endpoint;
    if endpoint.ports.contains(&2408) {
        return true;
    }

    for candidate in [&endpoint.host, &endpoint.v4, &endpoint.v6] {
        if endpoint_port(candidate) == Some("2408") {
            return true;
        }
    }

    false
}

fn endpoint_port(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    split_host_port(trimmed).map(|(_, port)| port)
}

fn endpoint_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    if let Some((host, _)) = split_host_port(trimmed) {
        return host.trim_matches(['[', ']']).to_string();
    }

    trimmed.trim_matches(['[', ']']).to_string()
}

fn ensure_endpoint_port(raw: &str, fallback: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if split_host_port(raw).is_some() {
        return raw.to_string();
    }
    join_endpoint_host_and_port(raw, fallback)
}

fn parse_endpoint_addr(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(sock_addr) = trimmed.parse::<SocketAddr>() {
        return Some(unmap_ip(sock_addr.ip()));
    }
    if let Ok(addr) = trimmed.parse::<IpAddr>() {
        return Some(unmap_ip(addr));
    }
    if let Some((host, _)) = split_host_port(trimmed)
        && let Ok(addr) = host.parse::<IpAddr>()
    {
        return Some(unmap_ip(addr));
    }

    None
}

fn split_host_port(raw: &str) -> Option<(&str, &str)> {
    if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = after.strip_prefix(':')?;
        if port.contains(':') || port.contains('[') || port.contains(']') {
            return None;
        }
        Some((host, port))
    } else {
        let colon = raw.rfind(':')?;
        let host = &raw[..colon];
        let port = &raw[colon + 1..];
        if host.contains(':')
            || host.contains('[')
            || host.contains(']')
            || port.contains('[')
            || port.contains(']')
        {
            return None;
        }
        Some((host, port))
    }
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn random_install_id() -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = [0u8; 16];
    SysRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failed");
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    use crate::warpapi::{
        Account, DeviceConfig, Endpoint, Interface, InterfaceAddresses, Peer, Policy,
    };

    use super::*;

    #[derive(Default)]
    struct FakeLegacyWarpApi {
        register_device: Device,
        source_device: Device,
        fail_get_source: bool,
        fail_set_enabled: bool,
        license_updates: Mutex<Vec<LicenseUpdateInput>>,
        registrations: Mutex<Vec<RegistrationInput>>,
    }

    #[async_trait]
    impl WarpApi for FakeLegacyWarpApi {
        async fn register(&self, input: RegistrationInput) -> Result<Device, WarpError> {
            self.registrations.lock().expect("lock").push(input);
            Ok(self.register_device.clone())
        }

        async fn get_source_device(
            &self,
            _device_id: &str,
            _token: &str,
        ) -> Result<Device, WarpError> {
            if self.fail_get_source {
                return Err(WarpError::HttpStatus { status: 503 });
            }
            Ok(self.source_device.clone())
        }

        async fn update_license(&self, input: LicenseUpdateInput) -> Result<(), WarpError> {
            self.license_updates.lock().expect("lock").push(input);
            Ok(())
        }

        async fn set_warp_enabled(
            &self,
            _device_id: &str,
            _token: &str,
            _enabled: bool,
        ) -> Result<(), WarpError> {
            if self.fail_set_enabled {
                return Err(WarpError::HttpStatus { status: 500 });
            }
            Ok(())
        }
    }

    fn sample_wireguard_device(token: &str) -> Device {
        Device {
            id: "dev-1".to_string(),
            token: token.to_string(),
            key: "pub-1".to_string(),
            warp_enabled: true,
            policy: Policy {
                tunnel_protocol: "wireguard".to_string(),
            },
            account: Account {
                license: "LIC-1".to_string(),
            },
            config: DeviceConfig {
                client_id: "client-1".to_string(),
                interface: Interface {
                    addresses: InterfaceAddresses {
                        v4: "172.16.0.2".to_string(),
                        v6: "2606:4700:110:8765::2".to_string(),
                    },
                },
                peers: vec![Peer {
                    public_key: "peer-pub".to_string(),
                    endpoint: Endpoint {
                        host: "engage.cloudflareclient.com:2408".to_string(),
                        v4: "162.159.193.10".to_string(),
                        v6: "2606:4700:d0::a29f:c00a".to_string(),
                        ports: Vec::new(),
                    },
                }],
            },
            ..Device::default()
        }
    }

    #[test]
    fn generate_wireguard_keypair_clamps_and_encodes_valid_curve25519_keys() {
        let (priv_b64, pub_b64) = generate_wireguard_keypair();
        assert_eq!(priv_b64.len(), 44);
        assert_eq!(pub_b64.len(), 44);

        let priv_bytes = STANDARD.decode(&priv_b64).expect("decode private key");
        let pub_bytes = STANDARD.decode(&pub_b64).expect("decode public key");
        assert_eq!(priv_bytes.len(), 32);
        assert_eq!(pub_bytes.len(), 32);

        // Verify canonical WireGuard Curve25519 clamping bits
        assert_eq!(priv_bytes[0] & 7, 0);
        assert_eq!(priv_bytes[31] & 128, 0);
        assert_eq!(priv_bytes[31] & 64, 64);

        // Verify public key matches X25519 derivation from private key
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&priv_bytes);
        let derived = PublicKey::from(&StaticSecret::from(arr));
        assert_eq!(derived.as_bytes(), pub_bytes.as_slice());
    }

    #[tokio::test]
    async fn refresh_preserves_existing_access_token_when_source_device_omits_it() {
        let bootstrapper = LegacyBootstrapper::new(FakeLegacyWarpApi {
            source_device: sample_wireguard_device(""),
            ..FakeLegacyWarpApi::default()
        });

        let got = bootstrapper
            .refresh(&State {
                schema_version: 1,
                device_id: "dev-1".to_string(),
                access_token: "access-1".to_string(),
                private_key: "priv-1".to_string(),
                public_key: "pub-1".to_string(),
                ..State::default()
            })
            .await
            .expect("refresh should succeed");

        assert_eq!(got.access_token, "access-1");
        assert_eq!(got.device_id, "dev-1");
        assert_eq!(got.peer_endpoint_v4, "162.159.193.10:2408");
        assert_eq!(got.peer_endpoint_v6, "[2606:4700:d0::a29f:c00a]:2408");
    }

    #[tokio::test]
    async fn register_preserves_registration_token_when_source_device_omits_it() {
        let fixed_time = DateTime::parse_from_rfc3339("2026-04-07T08:00:00Z")
            .expect("parse time")
            .with_timezone(&Utc);
        let api = Arc::new(FakeLegacyWarpApi {
            register_device: Device {
                id: "dev-1".to_string(),
                token: "access-1".to_string(),
                ..Device::default()
            },
            source_device: sample_wireguard_device(""),
            ..FakeLegacyWarpApi::default()
        });
        let bootstrapper = LegacyBootstrapper::with_clock(Arc::clone(&api), move || fixed_time);

        let got = bootstrapper
            .ensure_device(&Config::default(), State::default())
            .await
            .expect("ensure_device should register and succeed");

        assert_eq!(got.access_token, "access-1");
        assert_eq!(got.device_id, "dev-1");
        assert_eq!(got.tunnel_protocol, "wireguard");

        let regs = api.registrations.lock().expect("lock");
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].tos, "2026-04-07T08:00:00Z");
        assert_eq!(regs[0].locale, "en_US");
        assert_eq!(regs[0].model, "PC");
        assert_eq!(regs[0].device_type, "Android");
        assert_eq!(regs[0].install_id.len(), 32);
    }

    #[test]
    fn state_from_warp_device_derives_wireguard_when_policy_still_reports_masque() {
        let device = Device {
            id: "dev-1".to_string(),
            token: "access-1".to_string(),
            key: "pub-1".to_string(),
            warp_enabled: true,
            policy: Policy {
                tunnel_protocol: "masque".to_string(),
            },
            account: Account {
                license: "LIC-1".to_string(),
            },
            config: DeviceConfig {
                client_id: "client-1".to_string(),
                interface: Interface {
                    addresses: InterfaceAddresses {
                        v4: "172.16.0.2".to_string(),
                        v6: "2606:4700:110:8765::2".to_string(),
                    },
                },
                peers: vec![Peer {
                    public_key: "peer-pub".to_string(),
                    endpoint: Endpoint {
                        host: "engage.cloudflareclient.com:2408".to_string(),
                        v4: "162.159.193.10:0".to_string(),
                        v6: "[2606:4700:d0::a29f:c00a]:0".to_string(),
                        ports: vec![2408, 500, 1701, 4500],
                    },
                }],
            },
            ..Device::default()
        };

        let got = state_from_warp_device(&device, "", "", "priv-1", "")
            .expect("state_from_warp_device should succeed");

        assert_eq!(got.tunnel_protocol, "wireguard");
        assert_eq!(got.peer_endpoint_v4, "162.159.193.10:2408");
        assert_eq!(got.peer_endpoint_v6, "[2606:4700:d0::a29f:c00a]:2408");
        assert_eq!(got.public_key, "pub-1");
    }

    #[test]
    fn effective_tunnel_protocol_detects_curve25519_key_type() {
        let device = Device {
            key_type: "Curve25519".to_string(),
            policy: Policy {
                tunnel_protocol: "masque".to_string(),
            },
            ..Device::default()
        };
        assert_eq!(effective_tunnel_protocol(&device), "wireguard");
    }

    #[tokio::test]
    async fn refresh_rejects_masque_when_device_does_not_look_like_wireguard() {
        let bootstrapper = LegacyBootstrapper::new(FakeLegacyWarpApi {
            source_device: Device {
                id: "dev-1".to_string(),
                token: "access-1".to_string(),
                warp_enabled: true,
                policy: Policy {
                    tunnel_protocol: "masque".to_string(),
                },
                account: Account {
                    license: "LIC-1".to_string(),
                },
                config: DeviceConfig {
                    client_id: "client-1".to_string(),
                    interface: Interface {
                        addresses: InterfaceAddresses {
                            v4: "172.16.0.2".to_string(),
                            v6: "2606:4700:110:8765::2".to_string(),
                        },
                    },
                    peers: vec![Peer {
                        public_key: "peer-pub".to_string(),
                        endpoint: Endpoint {
                            host: "engage.cloudflareclient.com:443".to_string(),
                            v4: "162.159.193.10:443".to_string(),
                            v6: "[2606:4700:d0::a29f:c00a]:443".to_string(),
                            ports: Vec::new(),
                        },
                    }],
                },
                ..Device::default()
            },
            ..FakeLegacyWarpApi::default()
        });

        let err = bootstrapper
            .refresh(&State {
                schema_version: 1,
                device_id: "dev-1".to_string(),
                access_token: "access-1".to_string(),
                private_key: "priv-1".to_string(),
                public_key: "pub-1".to_string(),
                ..State::default()
            })
            .await
            .expect_err("expected refresh to reject non-wireguard-looking masque device");

        assert_eq!(
            err.to_string(),
            r#"legacy backend requires wireguard tunnel protocol, got "masque""#
        );
    }

    #[tokio::test]
    async fn ensure_device_falls_back_to_reusable_state_and_applies_license() {
        let api = Arc::new(FakeLegacyWarpApi {
            fail_get_source: true,
            ..FakeLegacyWarpApi::default()
        });
        let bootstrapper = LegacyBootstrapper::new(Arc::clone(&api));

        let reusable = State {
            schema_version: 1,
            device_id: "dev-1".to_string(),
            access_token: "access-1".to_string(),
            private_key: "priv-1".to_string(),
            peer_public_key: "peer-pub".to_string(),
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            tunnel_protocol: "wireguard".to_string(),
            license: "OLD-LIC".to_string(),
            ..State::default()
        };

        let cfg = Config {
            warp_license: "NEW-LIC".to_string(),
            ..Config::default()
        };

        let got = bootstrapper
            .ensure_device(&cfg, reusable)
            .await
            .expect("should reuse valid state when refresh fails");
        assert_eq!(got.license, "NEW-LIC");
        assert_eq!(api.registrations.lock().expect("lock").len(), 0);
        let updates = api.license_updates.lock().expect("lock");
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].license, "NEW-LIC");
    }

    #[test]
    fn select_peer_endpoint_prefers_resolved_endpoint_addresses() {
        let current = State {
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            peer_endpoint_v4: "162.159.193.10:2408".to_string(),
            peer_endpoint_v6: "[2606:4700:d0::a29f:c00a]:2408".to_string(),
            ..State::default()
        };

        assert_eq!(
            select_peer_endpoint(&current, StackMode::V4),
            "162.159.193.10:2408"
        );
        assert_eq!(
            select_peer_endpoint(&current, StackMode::V6),
            "[2606:4700:d0::a29f:c00a]:2408"
        );
        assert_eq!(
            select_peer_endpoint(&current, StackMode::Dual),
            "162.159.193.10:2408"
        );

        assert_eq!(
            select_peer_endpoint_addr(&current, StackMode::V4),
            Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10)))
        );
        assert_eq!(
            select_peer_endpoint_addr(&current, StackMode::V6),
            Some(IpAddr::V6(
                "2606:4700:d0::a29f:c00a".parse::<Ipv6Addr>().expect("v6")
            ))
        );
        assert_eq!(
            select_peer_endpoint_addr(&current, StackMode::Dual),
            Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10)))
        );
    }

    #[test]
    fn join_endpoint_host_and_port_normalizes_zero_ports_and_bare_ips() {
        assert_eq!(
            join_endpoint_host_and_port("162.159.193.10:0", "engage.cloudflareclient.com:2408"),
            "162.159.193.10:2408"
        );
        assert_eq!(
            join_endpoint_host_and_port(
                "[2606:4700:d0::a29f:c00a]:0",
                "engage.cloudflareclient.com:2408"
            ),
            "[2606:4700:d0::a29f:c00a]:2408"
        );
        assert_eq!(
            join_endpoint_host_and_port(
                "2606:4700:d0::a29f:c00a",
                "engage.cloudflareclient.com:2408"
            ),
            "[2606:4700:d0::a29f:c00a]:2408"
        );
    }

    #[tokio::test]
    async fn ensure_device_registers_and_applies_license_only_once() {
        let api = Arc::new(FakeLegacyWarpApi {
            register_device: Device {
                id: "dev-new".to_string(),
                token: "tok-new".to_string(),
                ..Device::default()
            },
            source_device: sample_wireguard_device(""),
            ..FakeLegacyWarpApi::default()
        });
        let bootstrapper = LegacyBootstrapper::new(Arc::clone(&api));
        let cfg = Config {
            warp_license: "  LIC-CUSTOM  ".to_string(),
            ..Config::default()
        };

        let got = bootstrapper
            .ensure_device(&cfg, State::default())
            .await
            .expect("fresh register with license should succeed");

        assert_eq!(got.license, "LIC-CUSTOM");
        let updates = api.license_updates.lock().expect("lock");
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].license, "LIC-CUSTOM");
    }

    #[test]
    fn select_peer_endpoint_handles_bare_ips_and_fallbacks() {
        let bare = State {
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            peer_endpoint_v4: "162.159.193.10".to_string(),
            peer_endpoint_v6: "2606:4700:d0::a29f:c00a".to_string(),
            ..State::default()
        };
        assert_eq!(
            select_peer_endpoint(&bare, StackMode::V4),
            "162.159.193.10:2408"
        );
        assert_eq!(
            select_peer_endpoint(&bare, StackMode::V6),
            "[2606:4700:d0::a29f:c00a]:2408"
        );

        let v6_only = State {
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            peer_endpoint_v6: "[2606:4700:d0::a29f:c00a]:2408".to_string(),
            ..State::default()
        };
        assert_eq!(
            select_peer_endpoint(&v6_only, StackMode::Dual),
            "[2606:4700:d0::a29f:c00a]:2408"
        );
        assert_eq!(
            select_peer_endpoint(&v6_only, StackMode::V4),
            "engage.cloudflareclient.com:2408"
        );
    }
}
