use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::bootstrap::unmap_ip;
use crate::config::StackMode;
use crate::error::WarpError;
use crate::system::Runner;

const DEFAULT_ROUTE_V4: &str = "0.0.0.0/0";
const DEFAULT_ROUTE_V6: &str = "::/0";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RouteInput {
    pub stack_mode: StackMode,
    pub peer_endpoint: Option<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub tunnel_routes: Vec<String>,
    pub bypass_routes: Vec<String>,
}

pub fn build_plan(input: RouteInput) -> Plan {
    let tunnel_routes = match input.stack_mode {
        StackMode::V4 => vec![DEFAULT_ROUTE_V4.to_string()],
        StackMode::V6 => vec![DEFAULT_ROUTE_V6.to_string()],
        StackMode::Dual => vec![DEFAULT_ROUTE_V4.to_string(), DEFAULT_ROUTE_V6.to_string()],
    };

    let bypass_routes = match input.peer_endpoint.map(unmap_ip) {
        Some(IpAddr::V4(v4)) => vec![format!("{v4}/32")],
        Some(IpAddr::V6(v6)) => vec![format!("{v6}/128")],
        None => Vec::new(),
    };

    Plan {
        tunnel_routes,
        bypass_routes,
    }
}

#[async_trait]
pub trait RouteManager: Send + Sync {
    async fn apply(&self, interface_name: &str, plan: &Plan) -> Result<(), WarpError>;
    async fn cleanup(&self) -> Result<(), WarpError>;
}

#[async_trait]
impl<T: RouteManager + ?Sized> RouteManager for Arc<T> {
    async fn apply(&self, interface_name: &str, plan: &Plan) -> Result<(), WarpError> {
        (**self).apply(interface_name, plan).await
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        (**self).cleanup().await
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
struct DefaultRoute {
    #[serde(default)]
    #[allow(dead_code)]
    dst: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dev: String,
}

#[derive(Debug, Default)]
struct SavedRoutes {
    original_v4: Option<DefaultRoute>,
    original_v6: Option<DefaultRoute>,
    bypass_routes: Vec<String>,
}

pub struct Manager<R> {
    runner: R,
    saved: Mutex<SavedRoutes>,
}

impl<R> Manager<R> {
    pub fn new(runner: R) -> Self {
        Self {
            runner,
            saved: Mutex::new(SavedRoutes::default()),
        }
    }

    pub fn runner(&self) -> &R {
        &self.runner
    }
}

#[async_trait]
impl<R: Runner> RouteManager for Manager<R> {
    async fn apply(&self, interface_name: &str, plan: &Plan) -> Result<(), WarpError> {
        if interface_name.is_empty() {
            return Err(WarpError::Router("interface name is required".to_string()));
        }

        let mut saved = self.saved.lock().await;

        if saved.original_v4.is_none() {
            saved.original_v4 = discover_default_route(&self.runner, false).await?;
        }
        if saved.original_v6.is_none() {
            saved.original_v6 = discover_default_route(&self.runner, true).await?;
        }

        saved.bypass_routes.clear();
        for bypass in &plan.bypass_routes {
            let original = selected_original_route(
                bypass,
                saved.original_v4.as_ref(),
                saved.original_v6.as_ref(),
            );
            apply_route(&self.runner, "replace", bypass, original).await?;
            saved.bypass_routes.push(bypass.clone());
        }

        for tunnel_route in &plan.tunnel_routes {
            if is_ipv6_route(tunnel_route) {
                self.runner
                    .run(
                        "ip",
                        &["-6", "route", "replace", "default", "dev", interface_name],
                    )
                    .await?;
            } else {
                self.runner
                    .run(
                        "ip",
                        &["route", "replace", "default", "dev", interface_name],
                    )
                    .await?;
            }
        }

        Ok(())
    }

    async fn cleanup(&self) -> Result<(), WarpError> {
        let mut saved = self.saved.lock().await;

        for bypass in &saved.bypass_routes {
            delete_route(&self.runner, bypass).await?;
        }
        saved.bypass_routes.clear();

        if let Some(ref original_v4) = saved.original_v4 {
            restore_default_route(&self.runner, false, original_v4).await?;
        }
        if let Some(ref original_v6) = saved.original_v6 {
            restore_default_route(&self.runner, true, original_v6).await?;
        }

        Ok(())
    }
}

async fn discover_default_route<R: Runner>(
    runner: &R,
    ipv6: bool,
) -> Result<Option<DefaultRoute>, WarpError> {
    let args: &[&str] = if ipv6 {
        &["-j", "-6", "route", "show", "default"]
    } else {
        &["-j", "route", "show", "default"]
    };

    let output = match runner.run("ip", args).await {
        Ok(output) => output,
        Err(err) => {
            if ipv6 && err.to_string().to_ascii_lowercase().contains("ipv6") {
                return Ok(None);
            }
            return Err(err);
        }
    };

    let routes: Vec<DefaultRoute> =
        serde_json::from_slice(&output).map_err(|source| WarpError::Json {
            context: "decode default routes".to_string(),
            source,
        })?;

    Ok(routes.into_iter().next())
}

async fn apply_route<R: Runner>(
    runner: &R,
    action: &str,
    prefix: &str,
    original: Option<&DefaultRoute>,
) -> Result<(), WarpError> {
    let Some(original) = original else {
        return Err(WarpError::Router(format!(
            "missing original route for {prefix}"
        )));
    };

    let mut args = Vec::with_capacity(8);
    if is_ipv6_route(prefix) {
        args.push("-6");
    }
    args.push("route");
    args.push(action);
    args.push(prefix);
    if !original.gateway.is_empty() {
        args.push("via");
        args.push(&original.gateway);
    }
    if !original.dev.is_empty() {
        args.push("dev");
        args.push(&original.dev);
    }

    runner.run("ip", &args).await?;
    Ok(())
}

async fn delete_route<R: Runner>(runner: &R, prefix: &str) -> Result<(), WarpError> {
    let args: &[&str] = if is_ipv6_route(prefix) {
        &["-6", "route", "del", prefix]
    } else {
        &["route", "del", prefix]
    };

    if let Err(err) = runner.run("ip", args).await {
        if err.to_string().contains("No such process") {
            return Ok(());
        }
        return Err(err);
    }

    Ok(())
}

async fn restore_default_route<R: Runner>(
    runner: &R,
    ipv6: bool,
    route: &DefaultRoute,
) -> Result<(), WarpError> {
    let mut args = Vec::with_capacity(8);
    if ipv6 {
        args.push("-6");
    }
    args.push("route");
    args.push("replace");
    args.push("default");
    if !route.gateway.is_empty() {
        args.push("via");
        args.push(&route.gateway);
    }
    if !route.dev.is_empty() {
        args.push("dev");
        args.push(&route.dev);
    }

    runner.run("ip", &args).await?;
    Ok(())
}

fn selected_original_route<'a>(
    prefix: &str,
    v4: Option<&'a DefaultRoute>,
    v6: Option<&'a DefaultRoute>,
) -> Option<&'a DefaultRoute> {
    if is_ipv6_route(prefix) {
        v6
    } else {
        v4
    }
}

fn is_ipv6_route(prefix: &str) -> bool {
    prefix.contains(':')
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex as StdMutex;

    use super::*;

    struct ScriptedRunner {
        commands: StdMutex<Vec<Vec<String>>>,
        v4_default_json: String,
        v6_default_result: Result<String, String>,
        del_no_such_process: bool,
    }

    impl ScriptedRunner {
        fn new(v4_json: &str, v6_result: Result<&str, &str>) -> Self {
            Self {
                commands: StdMutex::new(Vec::new()),
                v4_default_json: v4_json.to_string(),
                v6_default_result: v6_result.map(String::from).map_err(String::from),
                del_no_such_process: false,
            }
        }
    }

    #[async_trait]
    impl Runner for ScriptedRunner {
        async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError> {
            let mut full = Vec::with_capacity(args.len() + 1);
            full.push(program.to_string());
            full.extend(args.iter().map(|s| (*s).to_string()));
            self.commands.lock().expect("lock").push(full);

            if program == "ip" && args == ["-j", "route", "show", "default"] {
                return Ok(self.v4_default_json.as_bytes().to_vec());
            }
            if program == "ip" && args == ["-j", "-6", "route", "show", "default"] {
                return match &self.v6_default_result {
                    Ok(json) => Ok(json.as_bytes().to_vec()),
                    Err(detail) => Err(WarpError::Command {
                        command: format!("{program} {}", args.join(" ")),
                        detail: detail.clone(),
                    }),
                };
            }
            if program == "ip" && self.del_no_such_process && args.contains(&"del") {
                return Err(WarpError::Command {
                    command: format!("{program} {}", args.join(" ")),
                    detail: "exit status: 2: RTNETLINK answers: No such process".to_string(),
                });
            }

            Ok(Vec::new())
        }
    }

    #[test]
    fn build_plan_defaults_to_dual_stack_tunnel_routes() {
        let got = build_plan(RouteInput::default());
        assert_eq!(
            got.tunnel_routes,
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
        );
        assert!(got.bypass_routes.is_empty());
    }

    #[test]
    fn build_plan_ipv4_only_tunnel_routes() {
        let got = build_plan(RouteInput {
            stack_mode: StackMode::V4,
            peer_endpoint: None,
        });
        assert_eq!(got.tunnel_routes, vec!["0.0.0.0/0".to_string()]);
    }

    #[test]
    fn build_plan_ipv6_only_tunnel_routes() {
        let got = build_plan(RouteInput {
            stack_mode: StackMode::V6,
            peer_endpoint: None,
        });
        assert_eq!(got.tunnel_routes, vec!["::/0".to_string()]);
    }

    #[test]
    fn build_plan_adds_bypass_route_for_peer_endpoint() {
        let got = build_plan(RouteInput {
            stack_mode: StackMode::V4,
            peer_endpoint: Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10))),
        });
        assert_eq!(got.bypass_routes, vec!["162.159.193.10/32".to_string()]);

        let got_v6 = build_plan(RouteInput {
            stack_mode: StackMode::V6,
            peer_endpoint: Some(IpAddr::V6(
                "2606:4700:d0::a29f:c00a".parse::<Ipv6Addr>().expect("v6"),
            )),
        });
        assert_eq!(
            got_v6.bypass_routes,
            vec!["2606:4700:d0::a29f:c00a/128".to_string()]
        );

        let mapped = build_plan(RouteInput {
            stack_mode: StackMode::Dual,
            peer_endpoint: Some(IpAddr::V6(
                "::ffff:162.159.193.10".parse::<Ipv6Addr>().expect("mapped"),
            )),
        });
        assert_eq!(mapped.bypass_routes, vec!["162.159.193.10/32".to_string()]);
    }

    #[tokio::test]
    async fn manager_apply_and_cleanup_run_expected_commands() {
        let runner = Arc::new(ScriptedRunner::new(
            r#"[{"dst":"default","gateway":"172.17.0.1","dev":"eth0"}]"#,
            Err("exit status: 2: ipv6 disabled on interface"),
        ));
        let manager = Manager::new(Arc::clone(&runner));
        let plan = build_plan(RouteInput {
            stack_mode: StackMode::V4,
            peer_endpoint: Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10))),
        });

        manager
            .apply("wgcf", &plan)
            .await
            .expect("apply routes should succeed");
        manager
            .cleanup()
            .await
            .expect("cleanup routes should succeed");

        let commands = runner.commands.lock().expect("lock").clone();
        let expected: Vec<Vec<&str>> = vec![
            vec!["ip", "-j", "route", "show", "default"],
            vec!["ip", "-j", "-6", "route", "show", "default"],
            vec![
                "ip",
                "route",
                "replace",
                "162.159.193.10/32",
                "via",
                "172.17.0.1",
                "dev",
                "eth0",
            ],
            vec!["ip", "route", "replace", "default", "dev", "wgcf"],
            vec!["ip", "route", "del", "162.159.193.10/32"],
            vec![
                "ip",
                "route",
                "replace",
                "default",
                "via",
                "172.17.0.1",
                "dev",
                "eth0",
            ],
        ];
        assert_eq!(
            commands,
            expected
                .into_iter()
                .map(|cmd| cmd.into_iter().map(String::from).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn manager_cleanup_ignores_no_such_process_on_bypass_delete() {
        let mut scripted = ScriptedRunner::new(
            r#"[{"dst":"default","gateway":"172.17.0.1","dev":"eth0"}]"#,
            Ok(r#"[{"dst":"default","gateway":"fe80::1","dev":"eth0"}]"#),
        );
        scripted.del_no_such_process = true;
        let runner = Arc::new(scripted);
        let manager = Manager::new(Arc::clone(&runner));
        let plan = build_plan(RouteInput {
            stack_mode: StackMode::Dual,
            peer_endpoint: Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10))),
        });

        manager.apply("wgcf", &plan).await.expect("apply dual");
        manager
            .cleanup()
            .await
            .expect("No such process should be ignored during cleanup");
    }

    #[tokio::test]
    async fn manager_apply_fails_when_missing_original_route_for_bypass() {
        let runner = Arc::new(ScriptedRunner::new("[]", Ok("[]")));
        let manager = Manager::new(runner);
        let plan = build_plan(RouteInput {
            stack_mode: StackMode::V4,
            peer_endpoint: Some(IpAddr::V4(Ipv4Addr::new(162, 159, 193, 10))),
        });

        let err = manager
            .apply("wgcf", &plan)
            .await
            .expect_err("expected missing original route error");
        assert_eq!(
            err.to_string(),
            "missing original route for 162.159.193.10/32"
        );
    }

    #[tokio::test]
    async fn manager_apply_and_cleanup_dual_stack_with_ipv6_bypass() {
        let runner = Arc::new(ScriptedRunner::new(
            r#"[{"dst":"default","gateway":"172.17.0.1","dev":"eth0"}]"#,
            Ok(r#"[{"dst":"default","gateway":"fe80::1","dev":"eth0"}]"#),
        ));
        let manager = Manager::new(Arc::clone(&runner));
        let plan = build_plan(RouteInput {
            stack_mode: StackMode::Dual,
            peer_endpoint: Some(IpAddr::V6(
                "2606:4700:d0::a29f:c00a".parse::<Ipv6Addr>().expect("v6"),
            )),
        });

        manager
            .apply("wgcf", &plan)
            .await
            .expect("apply dual stack with v6 bypass");
        manager
            .cleanup()
            .await
            .expect("cleanup dual stack with v6 bypass");

        let commands = runner.commands.lock().expect("lock").clone();
        let expected: Vec<Vec<&str>> = vec![
            vec!["ip", "-j", "route", "show", "default"],
            vec!["ip", "-j", "-6", "route", "show", "default"],
            vec![
                "ip",
                "-6",
                "route",
                "replace",
                "2606:4700:d0::a29f:c00a/128",
                "via",
                "fe80::1",
                "dev",
                "eth0",
            ],
            vec!["ip", "route", "replace", "default", "dev", "wgcf"],
            vec!["ip", "-6", "route", "replace", "default", "dev", "wgcf"],
            vec!["ip", "-6", "route", "del", "2606:4700:d0::a29f:c00a/128"],
            vec![
                "ip",
                "route",
                "replace",
                "default",
                "via",
                "172.17.0.1",
                "dev",
                "eth0",
            ],
            vec![
                "ip", "-6", "route", "replace", "default", "via", "fe80::1", "dev", "eth0",
            ],
        ];
        assert_eq!(
            commands,
            expected
                .into_iter()
                .map(|cmd| cmd.into_iter().map(String::from).collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
    }
}
