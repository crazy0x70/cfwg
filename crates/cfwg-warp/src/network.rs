use std::sync::Arc;

use async_trait::async_trait;

use crate::bootstrap::{select_peer_endpoint, select_peer_endpoint_addr};
use crate::config::Config;
use crate::error::WarpError;
use crate::router::{self, RouteInput, RouteManager};
use crate::state::State;
use crate::wgdev::{DesiredConfig, WireGuardDeviceManager, DEFAULT_DEVICE_NAME};

#[async_trait]
pub trait NetworkManager: Send + Sync {
    async fn apply(&self, cfg: &Config, state: &State) -> Result<(), WarpError>;
    async fn cleanup(&self) -> Result<(), WarpError>;
}

#[async_trait]
impl<T: NetworkManager + ?Sized> NetworkManager for Arc<T> {
    async fn apply(&self, cfg: &Config, state: &State) -> Result<(), WarpError> {
        (**self).apply(cfg, state).await
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        (**self).cleanup().await
    }
}

#[derive(Clone, Debug)]
pub struct LegacyNetworkManager<W, R> {
    device_name: String,
    mtu: u16,
    wg: W,
    routes: R,
}

impl<W, R> LegacyNetworkManager<W, R>
where
    W: WireGuardDeviceManager,
    R: RouteManager,
{
    pub fn new(device_name: impl Into<String>, mtu: u16, wg: W, routes: R) -> Self {
        let raw = device_name.into();
        let device_name = if raw.is_empty() {
            DEFAULT_DEVICE_NAME.to_string()
        } else {
            raw
        };
        Self {
            device_name,
            mtu,
            wg,
            routes,
        }
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }
}

#[async_trait]
impl<W, R> NetworkManager for LegacyNetworkManager<W, R>
where
    W: WireGuardDeviceManager,
    R: RouteManager,
{
    async fn apply(&self, cfg: &Config, state: &State) -> Result<(), WarpError> {
        let device_name = if self.device_name.is_empty() {
            DEFAULT_DEVICE_NAME
        } else {
            &self.device_name
        };

        let endpoint_addr = select_peer_endpoint_addr(state, cfg.proxy_stack);
        let desired = DesiredConfig {
            name: device_name.to_string(),
            stack_mode: cfg.proxy_stack,
            private_key: state.private_key.clone(),
            address_v4: state.ipv4.clone(),
            address_v6: state.ipv6.clone(),
            peer_public_key: state.peer_public_key.clone(),
            endpoint: select_peer_endpoint(state, cfg.proxy_stack),
            mtu: self.mtu,
        };

        self.wg
            .apply(&desired)
            .await
            .map_err(|err| WarpError::Network(format!("apply wireguard device: {err}")))?;

        let plan = router::build_plan(RouteInput {
            stack_mode: cfg.proxy_stack,
            peer_endpoint: endpoint_addr,
        });

        if let Err(err) = self.routes.apply(device_name, &plan).await {
            let _ = self.routes.cleanup().await;
            let _ = self.wg.delete(device_name).await;
            return Err(WarpError::Network(format!("apply routes: {err}")));
        }

        Ok(())
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        let device_name = if self.device_name.is_empty() {
            DEFAULT_DEVICE_NAME
        } else {
            &self.device_name
        };

        let route_err = self
            .routes
            .cleanup()
            .await
            .err()
            .map(|err| format!("cleanup routes: {err}"));
        let wg_err = self
            .wg
            .delete(device_name)
            .await
            .err()
            .map(|err| format!("delete wireguard device: {err}"));

        match (route_err, wg_err) {
            (None, None) => Ok(()),
            (Some(route_err), None) => Err(WarpError::Network(route_err)),
            (None, Some(wg_err)) => Err(WarpError::Network(wg_err)),
            (Some(route_err), Some(wg_err)) => {
                Err(WarpError::Network(format!("{route_err}; {wg_err}")))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use crate::config::StackMode;
    use crate::router::{self, Plan};
    use crate::system::Runner;
    use crate::wgdev::{self, DEFAULT_MTU};

    use super::*;

    struct SharedMockRunner {
        commands: Mutex<Vec<Vec<String>>>,
        fail_default_tunnel_route: bool,
    }

    impl SharedMockRunner {
        fn new(fail_default_tunnel_route: bool) -> Self {
            Self {
                commands: Mutex::new(Vec::new()),
                fail_default_tunnel_route,
            }
        }
    }

    #[async_trait]
    impl Runner for SharedMockRunner {
        async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError> {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push(program.to_string());
            full.extend(args.iter().map(|s| (*s).to_string()));
            self.commands.lock().expect("lock").push(full);

            if program == "ip" && args == ["-j", "route", "show", "default"] {
                return Ok(br#"[{"dst":"default","gateway":"172.17.0.1","dev":"eth0"}]"#.to_vec());
            }
            if program == "ip" && args == ["-j", "-6", "route", "show", "default"] {
                return Ok(b"[]".to_vec());
            }
            if self.fail_default_tunnel_route
                && program == "ip"
                && args == ["route", "replace", "default", "dev", "wgcf"]
            {
                return Err(WarpError::Command {
                    command: "ip route replace default dev wgcf".to_string(),
                    detail: "exit status: 2: RTNETLINK answers: Network is down".to_string(),
                });
            }

            Ok(Vec::new())
        }
    }

    fn sample_state() -> State {
        State {
            schema_version: 1,
            private_key: "priv-1".to_string(),
            ipv4: "172.16.0.2".to_string(),
            ipv6: "2606:4700:110::2".to_string(),
            peer_public_key: "peer-pub".to_string(),
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            peer_endpoint_v4: "162.159.193.10:2408".to_string(),
            peer_endpoint_v6: "[2606:4700:d0::a29f:c00a]:2408".to_string(),
            ..State::default()
        }
    }

    #[tokio::test]
    async fn legacy_network_manager_applies_wg_and_routes_then_cleans_up() {
        let runner = Arc::new(SharedMockRunner::new(false));
        let wg = wgdev::Manager::new(Arc::clone(&runner));
        let routes = router::Manager::new(Arc::clone(&runner));
        let manager = LegacyNetworkManager::new("", DEFAULT_MTU, wg, routes);

        let cfg = Config {
            proxy_stack: StackMode::V4,
            ..Config::default()
        };
        manager
            .apply(&cfg, &sample_state())
            .await
            .expect("network apply should succeed");
        manager
            .cleanup()
            .await
            .expect("network cleanup should succeed");

        let cmds = runner.commands.lock().expect("lock").clone();
        // wg: del, add, setconf, addr add v4, link set mtu up (5)
        // routes apply: show v4, show v6, bypass replace, default replace (4)
        // cleanup: bypass del, restore default v4, wg del (3)
        assert_eq!(cmds.len(), 12);
        assert_eq!(cmds[0], vec!["ip", "link", "del", "dev", "wgcf"]);
        assert_eq!(
            cmds[1],
            vec!["ip", "link", "add", "dev", "wgcf", "type", "wireguard"]
        );
        assert_eq!(cmds[2][0], "wg");
        assert_eq!(cmds[2][1], "setconf");
        assert_eq!(
            cmds[3],
            vec!["ip", "address", "add", "172.16.0.2/32", "dev", "wgcf"]
        );
        assert_eq!(
            cmds[4],
            vec!["ip", "link", "set", "dev", "wgcf", "mtu", "1280", "up"]
        );
        assert_eq!(cmds[5], vec!["ip", "-j", "route", "show", "default"]);
        assert_eq!(cmds[6], vec!["ip", "-j", "-6", "route", "show", "default"]);
        assert_eq!(
            cmds[7],
            vec![
                "ip",
                "route",
                "replace",
                "162.159.193.10/32",
                "via",
                "172.17.0.1",
                "dev",
                "eth0"
            ]
        );
        assert_eq!(
            cmds[8],
            vec!["ip", "route", "replace", "default", "dev", "wgcf"]
        );
        assert_eq!(cmds[9], vec!["ip", "route", "del", "162.159.193.10/32"]);
        assert_eq!(
            cmds[10],
            vec![
                "ip",
                "route",
                "replace",
                "default",
                "via",
                "172.17.0.1",
                "dev",
                "eth0"
            ]
        );
        assert_eq!(cmds[11], vec!["ip", "link", "del", "dev", "wgcf"]);
    }

    #[tokio::test]
    async fn legacy_network_manager_rolls_back_on_route_apply_failure() {
        let runner = Arc::new(SharedMockRunner::new(true));
        let wg = wgdev::Manager::new(Arc::clone(&runner));
        let routes = router::Manager::new(Arc::clone(&runner));
        let manager = LegacyNetworkManager::new("wgcf", DEFAULT_MTU, wg, routes);

        let cfg = Config {
            proxy_stack: StackMode::V4,
            ..Config::default()
        };
        let err = manager
            .apply(&cfg, &sample_state())
            .await
            .expect_err("expected route apply failure");
        assert!(err.to_string().contains("apply routes"));
        assert!(err.to_string().contains("Network is down"));

        let cmds = runner.commands.lock().expect("lock").clone();
        // After failing on cmds[8], rollback must delete bypass route, restore original default, and delete wgcf
        assert_eq!(cmds[9], vec!["ip", "route", "del", "162.159.193.10/32"]);
        assert_eq!(
            cmds[10],
            vec![
                "ip",
                "route",
                "replace",
                "default",
                "via",
                "172.17.0.1",
                "dev",
                "eth0"
            ]
        );
        assert_eq!(cmds[11], vec!["ip", "link", "del", "dev", "wgcf"]);
    }

    struct FailingWg;
    #[async_trait]
    impl WireGuardDeviceManager for FailingWg {
        async fn apply(&self, _cfg: &DesiredConfig) -> Result<(), WarpError> {
            Ok(())
        }
        async fn delete(&self, _name: &str) -> Result<(), WarpError> {
            Err(WarpError::WireGuard("wg delete failed".to_string()))
        }
    }

    struct FailingRoutes;
    #[async_trait]
    impl RouteManager for FailingRoutes {
        async fn apply(&self, _iface: &str, _plan: &Plan) -> Result<(), WarpError> {
            Ok(())
        }
        async fn cleanup(&self) -> Result<(), WarpError> {
            Err(WarpError::Router("route cleanup failed".to_string()))
        }
    }

    #[tokio::test]
    async fn legacy_network_manager_cleanup_joins_route_and_wg_errors() {
        let manager = LegacyNetworkManager::new("wgcf", DEFAULT_MTU, FailingWg, FailingRoutes);
        let err = manager
            .cleanup()
            .await
            .expect_err("expected joined cleanup errors");
        let msg = err.to_string();
        assert!(
            msg.contains("cleanup routes: route cleanup failed"),
            "missing route error in {msg}"
        );
        assert!(
            msg.contains("delete wireguard device: wg delete failed"),
            "missing wg error in {msg}"
        );
    }
}
