use std::fmt;

use crate::error::WarpError;

pub const UNSPECIFIED: &str = "unspecified";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StackMode {
    #[default]
    Dual,
    V4,
    V6,
}

impl fmt::Display for StackMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dual => f.write_str("dual"),
            Self::V4 => f.write_str("4"),
            Self::V6 => f.write_str("6"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthConfig {
    pub enabled: bool,
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub proxy_stack: StackMode,
    pub warp_license: String,
    pub auth: AuthConfig,
}

pub fn load_from_env<F>(getenv: F) -> Result<Config, WarpError>
where
    F: Fn(&str) -> Option<String>,
{
    let proxy_stack = load_stack_mode(getenv("proxy-stack"))?;
    let warp_license = normalize_optional(getenv("warp-license"));

    let username = normalize_optional(getenv("uname"));
    let password = normalize_optional(getenv("upwd"));

    let auth = match (username == UNSPECIFIED, password == UNSPECIFIED) {
        (true, true) => AuthConfig {
            enabled: false,
            username,
            password,
        },
        (true, false) | (false, true) => {
            return Err(WarpError::Config(
                "uname and upwd must be configured together".to_string(),
            ));
        }
        (false, false) => AuthConfig {
            enabled: true,
            username,
            password,
        },
    };

    Ok(Config {
        proxy_stack,
        warp_license,
        auth,
    })
}

pub fn load_from_process_env() -> Result<Config, WarpError> {
    load_from_env(|key| std::env::var(key).ok())
}

fn load_stack_mode(value: Option<String>) -> Result<StackMode, WarpError> {
    match normalize_optional(value).as_str() {
        UNSPECIFIED => Ok(StackMode::Dual),
        "4" => Ok(StackMode::V4),
        "6" => Ok(StackMode::V6),
        _ => Err(WarpError::Config(
            "proxy-stack must be 4, 6, or unspecified".to_string(),
        )),
    }
}

fn normalize_optional(value: Option<String>) -> String {
    match value {
        Some(v) if !v.is_empty() => v,
        _ => UNSPECIFIED.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_normalizes_missing_optional_variables() {
        let cfg = load_from_env(|_| None).expect("expected missing optional vars to load");

        assert_eq!(cfg.proxy_stack, StackMode::Dual);
        assert_eq!(cfg.proxy_stack.to_string(), "dual");
        assert_eq!(cfg.warp_license, UNSPECIFIED);
        assert!(!cfg.auth.enabled);
        assert_eq!(cfg.auth.username, UNSPECIFIED);
        assert_eq!(cfg.auth.password, UNSPECIFIED);
    }

    #[test]
    fn load_normalizes_empty_and_unspecified_variables() {
        let cfg = load_from_env(|k| match k {
            "proxy-stack" => Some(UNSPECIFIED.to_string()),
            "warp-license" => Some(String::new()),
            "uname" => Some(UNSPECIFIED.to_string()),
            "upwd" => Some(String::new()),
            _ => None,
        })
        .expect("expected empty/unspecified vars to load");

        assert_eq!(cfg.proxy_stack, StackMode::Dual);
        assert_eq!(cfg.warp_license, UNSPECIFIED);
        assert!(!cfg.auth.enabled);
    }

    #[test]
    fn load_parses_stack_modes_and_rejects_invalid_values() {
        let v4 = load_from_env(|k| (k == "proxy-stack").then(|| "4".to_string()))
            .expect("expected stack 4 to load");
        assert_eq!(v4.proxy_stack, StackMode::V4);
        assert_eq!(v4.proxy_stack.to_string(), "4");

        let v6 = load_from_env(|k| (k == "proxy-stack").then(|| "6".to_string()))
            .expect("expected stack 6 to load");
        assert_eq!(v6.proxy_stack, StackMode::V6);
        assert_eq!(v6.proxy_stack.to_string(), "6");

        for invalid in ["dual", "ipv4", "ipv6", "46", "auto"] {
            let err = load_from_env(|k| (k == "proxy-stack").then(|| invalid.to_string()))
                .expect_err("expected invalid stack mode to fail");
            assert_eq!(err.to_string(), "proxy-stack must be 4, 6, or unspecified");
        }
    }

    #[test]
    fn load_rejects_half_configured_auth() {
        let err = load_from_env(|k| (k == "uname").then(|| "demo".to_string()))
            .expect_err("expected auth validation error for uname only");
        assert_eq!(
            err.to_string(),
            "uname and upwd must be configured together"
        );

        let err = load_from_env(|k| (k == "upwd").then(|| "secret".to_string()))
            .expect_err("expected auth validation error for upwd only");
        assert_eq!(
            err.to_string(),
            "uname and upwd must be configured together"
        );
    }

    #[test]
    fn load_accepts_full_auth_and_license() {
        let cfg = load_from_env(|k| match k {
            "proxy-stack" => Some("4".to_string()),
            "warp-license" => Some("LIC-123".to_string()),
            "uname" => Some("alice".to_string()),
            "upwd" => Some("s3cr3t".to_string()),
            _ => None,
        })
        .expect("expected full config to load");

        assert_eq!(cfg.proxy_stack, StackMode::V4);
        assert_eq!(cfg.warp_license, "LIC-123");
        assert!(cfg.auth.enabled);
        assert_eq!(cfg.auth.username, "alice");
        assert_eq!(cfg.auth.password, "s3cr3t");
    }
}
