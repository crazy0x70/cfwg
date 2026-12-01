use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use rand::TryRng;
use rand::rngs::SysRng;

use crate::config::StackMode;
use crate::error::WarpError;
use crate::system::Runner;

pub const DEFAULT_DEVICE_NAME: &str = "wgcf";
pub const DEFAULT_MTU: u16 = 1280;

const DEFAULT_ROUTE_V4: &str = "0.0.0.0/0";
const DEFAULT_ROUTE_V6: &str = "::/0";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DesiredConfig {
    pub name: String,
    pub stack_mode: StackMode,
    pub private_key: String,
    pub address_v4: String,
    pub address_v6: String,
    pub peer_public_key: String,
    pub endpoint: String,
    pub mtu: u16,
}

impl DesiredConfig {
    pub fn allowed_ips(&self) -> Vec<String> {
        match self.stack_mode {
            StackMode::V4 => vec![DEFAULT_ROUTE_V4.to_string()],
            StackMode::V6 => vec![DEFAULT_ROUTE_V6.to_string()],
            StackMode::Dual => vec![DEFAULT_ROUTE_V4.to_string(), DEFAULT_ROUTE_V6.to_string()],
        }
    }

    pub fn interface_addresses(&self) -> Vec<String> {
        match self.stack_mode {
            StackMode::V4 => {
                if self.address_v4.is_empty() {
                    Vec::new()
                } else {
                    vec![format!("{}/32", self.address_v4)]
                }
            }
            StackMode::V6 => {
                if self.address_v6.is_empty() {
                    Vec::new()
                } else {
                    vec![format!("{}/128", self.address_v6)]
                }
            }
            StackMode::Dual => {
                let mut addresses = Vec::new();
                if !self.address_v4.is_empty() {
                    addresses.push(format!("{}/32", self.address_v4));
                }
                if !self.address_v6.is_empty() {
                    addresses.push(format!("{}/128", self.address_v6));
                }
                addresses
            }
        }
    }
}

#[async_trait]
pub trait WireGuardDeviceManager: Send + Sync {
    async fn apply(&self, cfg: &DesiredConfig) -> Result<(), WarpError>;
    async fn delete(&self, name: &str) -> Result<(), WarpError>;
}

#[async_trait]
impl<T: WireGuardDeviceManager + ?Sized> WireGuardDeviceManager for Arc<T> {
    async fn apply(&self, cfg: &DesiredConfig) -> Result<(), WarpError> {
        (**self).apply(cfg).await
    }

    async fn delete(&self, name: &str) -> Result<(), WarpError> {
        (**self).delete(name).await
    }
}

#[derive(Clone, Debug)]
pub struct Manager<R> {
    runner: R,
}

impl<R> Manager<R> {
    pub fn new(runner: R) -> Self {
        Self { runner }
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }
}

#[async_trait]
impl<R: Runner> WireGuardDeviceManager for Manager<R> {
    async fn apply(&self, cfg: &DesiredConfig) -> Result<(), WarpError> {
        validate_desired_config(cfg)?;

        self.delete(&cfg.name).await?;

        self.runner
            .run(
                "ip",
                &["link", "add", "dev", &cfg.name, "type", "wireguard"],
            )
            .await?;

        let conf_guard = write_setconf(cfg)?;
        let conf_path = conf_guard.path().to_string_lossy().into_owned();
        let setconf_result = self
            .runner
            .run("wg", &["setconf", &cfg.name, &conf_path])
            .await;
        drop(conf_guard);
        setconf_result?;

        for address in cfg.interface_addresses() {
            if address.contains(':') {
                self.runner
                    .run("ip", &["-6", "address", "add", &address, "dev", &cfg.name])
                    .await?;
            } else {
                self.runner
                    .run("ip", &["address", "add", &address, "dev", &cfg.name])
                    .await?;
            }
        }

        let mtu = if cfg.mtu == 0 { DEFAULT_MTU } else { cfg.mtu };
        let mtu_str = mtu.to_string();
        self.runner
            .run(
                "ip",
                &["link", "set", "dev", &cfg.name, "mtu", &mtu_str, "up"],
            )
            .await?;

        Ok(())
    }

    async fn delete(&self, name: &str) -> Result<(), WarpError> {
        if name.is_empty() {
            return Err(WarpError::WireGuard(
                "interface name is required".to_string(),
            ));
        }

        if let Err(err) = self.runner.run("ip", &["link", "del", "dev", name]).await {
            let msg = err.to_string();
            if msg.contains("Cannot find device") || msg.contains("does not exist") {
                return Ok(());
            }
            return Err(err);
        }

        Ok(())
    }
}

fn validate_desired_config(cfg: &DesiredConfig) -> Result<(), WarpError> {
    if cfg.name.is_empty() {
        return Err(WarpError::WireGuard(
            "interface name is required".to_string(),
        ));
    }
    if cfg.private_key.is_empty() {
        return Err(WarpError::WireGuard("private key is required".to_string()));
    }
    if cfg.peer_public_key.is_empty() {
        return Err(WarpError::WireGuard(
            "peer public key is required".to_string(),
        ));
    }
    if cfg.endpoint.is_empty() {
        return Err(WarpError::WireGuard(
            "peer endpoint is required".to_string(),
        ));
    }
    if cfg.interface_addresses().is_empty() {
        return Err(WarpError::WireGuard(
            "at least one interface address is required".to_string(),
        ));
    }
    Ok(())
}

struct TempConfFile {
    path: PathBuf,
}

impl TempConfFile {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempConfFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_setconf(cfg: &DesiredConfig) -> Result<TempConfFile, WarpError> {
    let allowed_ips = cfg.allowed_ips().join(", ");
    let content = format!(
        "[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\n",
        cfg.private_key, cfg.peer_public_key, allowed_ips, cfg.endpoint
    );

    let prefix = Path::new(&cfg.name)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("wg");

    let temp_dir = std::env::temp_dir();
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let (mut file, path) = loop {
        let mut rand_bytes = [0u8; 8];
        SysRng
            .try_fill_bytes(&mut rand_bytes)
            .expect("OS CSPRNG failed");
        let candidate = temp_dir.join(format!("{prefix}-{}.conf", encode_hex(&rand_bytes)));
        match options.open(&candidate) {
            Ok(file) => break (file, candidate),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(WarpError::Io {
                    context: "create wireguard config".to_string(),
                    source,
                });
            }
        }
    };

    let guard = TempConfFile { path };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(guard.path(), fs::Permissions::from_mode(0o600)).map_err(|source| {
            WarpError::Io {
                context: "chmod wireguard config".to_string(),
                source,
            }
        })?;
    }

    file.write_all(content.as_bytes())
        .map_err(|source| WarpError::Io {
            context: "write wireguard config".to_string(),
            source,
        })?;
    file.flush().map_err(|source| WarpError::Io {
        context: "write wireguard config".to_string(),
        source,
    })?;
    drop(file);

    Ok(guard)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct MockRunner {
        commands: Mutex<Vec<(String, Vec<String>)>>,
        captured_conf_content: Mutex<Option<String>>,
        captured_conf_path: Mutex<Option<PathBuf>>,
        captured_conf_mode: Mutex<Option<u32>>,
        del_error: Option<String>,
        fail_setconf: bool,
    }

    #[async_trait]
    impl Runner for MockRunner {
        async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError> {
            let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            self.commands
                .lock()
                .expect("lock")
                .push((program.to_string(), owned_args.clone()));

            if program == "ip"
                && args.first() == Some(&"link")
                && args.get(1) == Some(&"del")
                && let Some(ref detail) = self.del_error
            {
                return Err(WarpError::Command {
                    command: format!("{program} {}", args.join(" ")),
                    detail: detail.clone(),
                });
            }

            if program == "wg" && args.first() == Some(&"setconf") {
                let conf_path = PathBuf::from(&owned_args[2]);
                let content = fs::read_to_string(&conf_path).expect("read temp wg conf");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = fs::metadata(&conf_path)
                        .expect("stat temp wg conf")
                        .permissions()
                        .mode()
                        & 0o777;
                    *self.captured_conf_mode.lock().expect("lock") = Some(mode);
                }
                *self.captured_conf_content.lock().expect("lock") = Some(content);
                *self.captured_conf_path.lock().expect("lock") = Some(conf_path);

                if self.fail_setconf {
                    return Err(WarpError::Command {
                        command: format!("{program} {}", args.join(" ")),
                        detail: "exit status: 1: invalid key".to_string(),
                    });
                }
            }

            Ok(Vec::new())
        }
    }

    #[test]
    fn desired_config_allowed_ips_defaults_to_dual_stack() {
        assert_eq!(
            DesiredConfig::default().allowed_ips(),
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
        );
    }

    #[test]
    fn desired_config_allowed_ips_ipv4_only() {
        let cfg = DesiredConfig {
            stack_mode: StackMode::V4,
            ..DesiredConfig::default()
        };
        assert_eq!(cfg.allowed_ips(), vec!["0.0.0.0/0".to_string()]);
    }

    #[test]
    fn desired_config_allowed_ips_ipv6_only() {
        let cfg = DesiredConfig {
            stack_mode: StackMode::V6,
            ..DesiredConfig::default()
        };
        assert_eq!(cfg.allowed_ips(), vec!["::/0".to_string()]);
    }

    #[test]
    fn desired_config_interface_addresses_match_stack_mode() {
        let base = DesiredConfig {
            address_v4: "172.16.0.2".to_string(),
            address_v6: "2606:4700:110::2".to_string(),
            ..DesiredConfig::default()
        };
        assert_eq!(
            base.interface_addresses(),
            vec![
                "172.16.0.2/32".to_string(),
                "2606:4700:110::2/128".to_string()
            ]
        );

        let v4 = DesiredConfig {
            stack_mode: StackMode::V4,
            ..base.clone()
        };
        assert_eq!(v4.interface_addresses(), vec!["172.16.0.2/32".to_string()]);

        let v6 = DesiredConfig {
            stack_mode: StackMode::V6,
            ..base
        };
        assert_eq!(
            v6.interface_addresses(),
            vec!["2606:4700:110::2/128".to_string()]
        );
    }

    #[tokio::test]
    async fn manager_apply_executes_expected_sequence_and_cleans_up_temp_conf() {
        let runner = Arc::new(MockRunner {
            del_error: Some(r#"exit status: 1: Cannot find device "wgcf""#.to_string()),
            ..MockRunner::default()
        });
        let manager = Manager::new(Arc::clone(&runner));

        let cfg = DesiredConfig {
            name: DEFAULT_DEVICE_NAME.to_string(),
            stack_mode: StackMode::Dual,
            private_key: "priv-key".to_string(),
            address_v4: "172.16.0.2".to_string(),
            address_v6: "2606:4700:110::2".to_string(),
            peer_public_key: "peer-pub".to_string(),
            endpoint: "162.159.193.10:2408".to_string(),
            mtu: 0,
        };

        manager.apply(&cfg).await.expect("apply should succeed");

        let conf_path = runner
            .captured_conf_path
            .lock()
            .expect("lock")
            .clone()
            .expect("conf path recorded");
        assert!(
            !conf_path.exists(),
            "temp wireguard conf file must be removed after apply"
        );

        #[cfg(unix)]
        assert_eq!(
            *runner.captured_conf_mode.lock().expect("lock"),
            Some(0o600)
        );

        let conf_content = runner
            .captured_conf_content
            .lock()
            .expect("lock")
            .clone()
            .expect("conf content recorded");
        assert_eq!(
            conf_content,
            "[Interface]\nPrivateKey = priv-key\n[Peer]\nPublicKey = peer-pub\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 162.159.193.10:2408\n"
        );

        let commands = runner.commands.lock().expect("lock").clone();
        assert_eq!(commands.len(), 6);
        assert_eq!(
            commands[0],
            (
                "ip".into(),
                vec!["link", "del", "dev", "wgcf"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
        assert_eq!(
            commands[1],
            (
                "ip".into(),
                vec!["link", "add", "dev", "wgcf", "type", "wireguard"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
        assert_eq!(commands[2].0, "wg");
        assert_eq!(commands[2].1[0], "setconf");
        assert_eq!(commands[2].1[1], "wgcf");
        assert_eq!(
            commands[3],
            (
                "ip".into(),
                vec!["address", "add", "172.16.0.2/32", "dev", "wgcf"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
        assert_eq!(
            commands[4],
            (
                "ip".into(),
                vec![
                    "-6",
                    "address",
                    "add",
                    "2606:4700:110::2/128",
                    "dev",
                    "wgcf"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            )
        );
        assert_eq!(
            commands[5],
            (
                "ip".into(),
                vec!["link", "set", "dev", "wgcf", "mtu", "1280", "up"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            )
        );
    }

    #[tokio::test]
    async fn manager_apply_removes_temp_conf_even_when_setconf_fails() {
        let runner = Arc::new(MockRunner {
            fail_setconf: true,
            ..MockRunner::default()
        });
        let manager = Manager::new(Arc::clone(&runner));

        let cfg = DesiredConfig {
            name: DEFAULT_DEVICE_NAME.to_string(),
            stack_mode: StackMode::V4,
            private_key: "priv-key".to_string(),
            address_v4: "172.16.0.2".to_string(),
            peer_public_key: "peer-pub".to_string(),
            endpoint: "162.159.193.10:2408".to_string(),
            mtu: 1420,
            ..DesiredConfig::default()
        };

        let err = manager
            .apply(&cfg)
            .await
            .expect_err("expected setconf failure to propagate");
        assert!(err.to_string().contains("invalid key"));

        let conf_path = runner
            .captured_conf_path
            .lock()
            .expect("lock")
            .clone()
            .expect("conf path recorded");
        assert!(
            !conf_path.exists(),
            "RAII guard must delete temp wireguard conf on error"
        );
    }

    #[tokio::test]
    async fn manager_delete_ignores_missing_device_errors_and_propagates_others() {
        let runner_does_not_exist = MockRunner {
            del_error: Some("RTNETLINK answers: Device does not exist".to_string()),
            ..MockRunner::default()
        };
        Manager::new(runner_does_not_exist)
            .delete("wgcf")
            .await
            .expect("does not exist should be ignored");

        let runner_perm = MockRunner {
            del_error: Some("RTNETLINK answers: Operation not permitted".to_string()),
            ..MockRunner::default()
        };
        let err = Manager::new(runner_perm)
            .delete("wgcf")
            .await
            .expect_err("permission error must propagate");
        assert!(err.to_string().contains("Operation not permitted"));
    }

    #[tokio::test]
    async fn manager_apply_validates_required_fields() {
        let manager = Manager::new(MockRunner::default());

        let base = DesiredConfig {
            name: "wgcf".to_string(),
            stack_mode: StackMode::V4,
            private_key: "priv".to_string(),
            address_v4: "172.16.0.2".to_string(),
            address_v6: String::new(),
            peer_public_key: "pub".to_string(),
            endpoint: "162.159.193.10:2408".to_string(),
            mtu: DEFAULT_MTU,
        };

        assert_eq!(
            manager
                .apply(&DesiredConfig {
                    name: String::new(),
                    ..base.clone()
                })
                .await
                .unwrap_err()
                .to_string(),
            "interface name is required"
        );
        assert_eq!(
            manager
                .apply(&DesiredConfig {
                    private_key: String::new(),
                    ..base.clone()
                })
                .await
                .unwrap_err()
                .to_string(),
            "private key is required"
        );
        assert_eq!(
            manager
                .apply(&DesiredConfig {
                    peer_public_key: String::new(),
                    ..base.clone()
                })
                .await
                .unwrap_err()
                .to_string(),
            "peer public key is required"
        );
        assert_eq!(
            manager
                .apply(&DesiredConfig {
                    endpoint: String::new(),
                    ..base.clone()
                })
                .await
                .unwrap_err()
                .to_string(),
            "peer endpoint is required"
        );
        assert_eq!(
            manager
                .apply(&DesiredConfig {
                    stack_mode: StackMode::V6,
                    ..base
                })
                .await
                .unwrap_err()
                .to_string(),
            "at least one interface address is required"
        );
    }
}
