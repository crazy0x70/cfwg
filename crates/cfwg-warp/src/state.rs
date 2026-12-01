use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::TryRng;
use rand::rngs::SysRng;
use serde::{Deserialize, Serialize};

use crate::error::WarpError;

const STATE_FILE_NAME: &str = "state.json";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_id: String,
    #[serde(rename = "v4", default, skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(rename = "v6", default, skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_endpoint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_endpoint_v4: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_endpoint_v6: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub warp_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tunnel_protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub created_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(STATE_FILE_NAME)
    }

    pub fn load(&self) -> Result<State, WarpError> {
        let path = self.path();
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
            Err(source) => {
                return Err(WarpError::Io {
                    context: "read state file".to_string(),
                    source,
                });
            }
        };

        serde_json::from_slice(&data).map_err(|source| WarpError::Json {
            context: "decode state file".to_string(),
            source,
        })
    }

    pub fn save(&self, state: &State) -> Result<(), WarpError> {
        create_state_dir(&self.dir)?;

        let mut data = serde_json::to_vec(state).map_err(|source| WarpError::Json {
            context: "marshal state".to_string(),
            source,
        })?;
        data.push(b'\n');

        let (mut tmp_file, tmp_path) = create_temp_state_file(&self.dir)?;
        let mut guard = TempFileGuard::new(tmp_path.clone());

        set_file_mode_0600(&tmp_path, "chmod temp state file")?;

        tmp_file.write_all(&data).map_err(|source| WarpError::Io {
            context: "write temp state file".to_string(),
            source,
        })?;

        tmp_file.sync_all().map_err(|source| WarpError::Io {
            context: "sync temp state file".to_string(),
            source,
        })?;

        drop(tmp_file);

        let path = self.path();
        fs::rename(&tmp_path, &path).map_err(|source| WarpError::Io {
            context: "replace state file".to_string(),
            source,
        })?;
        guard.disarm();

        set_file_mode_0600(&path, "chmod state file")?;

        Ok(())
    }
}

fn create_state_dir(dir: &Path) -> Result<(), WarpError> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    builder.create(dir).map_err(|source| WarpError::Io {
        context: "create state dir".to_string(),
        source,
    })
}

fn create_temp_state_file(dir: &Path) -> Result<(fs::File, PathBuf), WarpError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    for _ in 0..32 {
        let mut suffix_bytes = [0u8; 8];
        SysRng
            .try_fill_bytes(&mut suffix_bytes)
            .expect("OS CSPRNG failed");
        let suffix = encode_hex(&suffix_bytes);
        let candidate = dir.join(format!("state-{suffix}.json"));
        match options.open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(WarpError::Io {
                    context: "create temp state file".to_string(),
                    source,
                });
            }
        }
    }

    Err(WarpError::Io {
        context: "create temp state file".to_string(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temp state file",
        ),
    })
}

fn set_file_mode_0600(path: &Path, context: &str) -> Result<(), WarpError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            WarpError::Io {
                context: context.to_string(),
                source,
            }
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, context);
    }

    Ok(())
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

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestTempDir {
        path: PathBuf,
    }

    impl TestTempDir {
        fn new(prefix: &str) -> Self {
            let mut bytes = [0u8; 8];
            SysRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failed");
            let path = std::env::temp_dir().join(format!(
                "cfwg-warp-{prefix}-{}-{}",
                std::process::id(),
                encode_hex(&bytes)
            ));
            fs::create_dir_all(&path).expect("create test temp dir");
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

    #[test]
    fn store_load_returns_empty_state_when_file_is_missing() {
        let dir = TestTempDir::new("state-missing");
        let store = Store::new(dir.path());

        let got = store.load().expect("missing state file should be allowed");
        assert_eq!(got, State::default());
    }

    #[test]
    fn store_load_decodes_saved_state() {
        let dir = TestTempDir::new("state-roundtrip");
        let store = Store::new(dir.path());
        let want = State {
            schema_version: 1,
            device_id: "device-1".to_string(),
            access_token: "access-1".to_string(),
            private_key: "priv-1".to_string(),
            public_key: "pub-1".to_string(),
            client_id: "client-1".to_string(),
            ipv4: "172.16.0.2".to_string(),
            ipv6: "2606:4700:110:8765::2".to_string(),
            peer_public_key: "peer-pub".to_string(),
            peer_endpoint: "engage.cloudflareclient.com:2408".to_string(),
            peer_endpoint_v4: "162.159.193.10".to_string(),
            peer_endpoint_v6: "2606:4700:d0::a29f:c00a".to_string(),
            license: "LIC-1".to_string(),
            warp_enabled: true,
            tunnel_protocol: "wireguard".to_string(),
            created_at: "2026-04-07T08:00:00Z".to_string(),
            updated_at: "2026-04-07T08:01:00Z".to_string(),
        };

        store.save(&want).expect("save state");
        let got = store.load().expect("load saved state");
        assert_eq!(got, want);
    }

    #[test]
    fn store_save_uses_exact_go_json_fields_and_omitempty() {
        let dir = TestTempDir::new("state-json");
        let store = Store::new(dir.path());

        store
            .save(&State {
                schema_version: 1,
                ..State::default()
            })
            .expect("save minimal state");

        let raw = fs::read_to_string(dir.path().join("state.json")).expect("read saved file");
        assert_eq!(raw, "{\"schema_version\":1}\n");

        store
            .save(&State {
                schema_version: 1,
                ipv4: "172.16.0.2".to_string(),
                ipv6: "2606:4700:110::2".to_string(),
                warp_enabled: true,
                ..State::default()
            })
            .expect("save state with addresses");

        let raw = fs::read_to_string(dir.path().join("state.json")).expect("read saved file");
        assert!(raw.ends_with('\n'));
        assert!(raw.contains("\"v4\":\"172.16.0.2\""));
        assert!(raw.contains("\"v6\":\"2606:4700:110::2\""));
        assert!(raw.contains("\"warp_enabled\":true"));
        assert!(!raw.contains("\"device_id\""));
    }

    #[cfg(unix)]
    #[test]
    fn store_save_creates_secure_state_file() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestTempDir::new("state-perm");
        let nested = dir.path().join("nested");
        let store = Store::new(&nested);
        store
            .save(&State {
                schema_version: 1,
                ..State::default()
            })
            .expect("save state");

        let dir_meta = fs::metadata(&nested).expect("stat state dir");
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

        let file_meta = fs::metadata(nested.join("state.json")).expect("stat state.json");
        assert_eq!(file_meta.permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn store_save_tightens_existing_state_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestTempDir::new("state-tighten");
        let path = dir.path().join("state.json");
        fs::write(&path, r#"{"schema_version":1}"#).expect("seed state file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("set permissive mode");

        let store = Store::new(dir.path());
        store
            .save(&State {
                schema_version: 2,
                device_id: "device-1".to_string(),
                ..State::default()
            })
            .expect("save tightened state");

        let meta = fs::metadata(&path).expect("stat state.json");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn store_load_errors_on_malformed_json() {
        let dir = TestTempDir::new("state-invalid-json");
        fs::write(dir.path().join("state.json"), b"{not valid json").expect("write bad json");

        let store = Store::new(dir.path());
        let err = store
            .load()
            .expect_err("expected malformed state.json to fail");
        assert!(err.to_string().contains("decode state file"));
    }
}
