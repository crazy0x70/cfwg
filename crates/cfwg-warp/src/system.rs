use std::sync::Arc;

use async_trait::async_trait;
use tokio::process::Command;

use crate::error::WarpError;

#[async_trait]
pub trait Runner: Send + Sync {
    async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError>;
}

#[async_trait]
impl<T: Runner + ?Sized> Runner for Arc<T> {
    async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError> {
        (**self).run(program, args).await
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ExecRunner;

#[async_trait]
impl Runner for ExecRunner {
    async fn run(&self, program: &str, args: &[&str]) -> Result<Vec<u8>, WarpError> {
        let command = format_command(program, args);
        let output = Command::new(program)
            .args(args)
            .output()
            .await
            .map_err(|err| WarpError::Command {
                command: command.clone(),
                detail: err.to_string(),
            })?;

        if !output.status.success() {
            let mut combined = output.stdout;
            if !output.stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with(b"\n") {
                    combined.push(b'\n');
                }
                combined.extend_from_slice(&output.stderr);
            }
            let trimmed = String::from_utf8_lossy(&combined).trim().to_string();
            let detail = if trimmed.is_empty() {
                output.status.to_string()
            } else {
                format!("{}: {trimmed}", output.status)
            };
            return Err(WarpError::Command { command, detail });
        }

        Ok(output.stdout)
    }
}

fn format_command(program: &str, args: &[&str]) -> String {
    if args.is_empty() {
        program.to_string()
    } else {
        format!("{program} {}", args.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exec_runner_runs_command_and_captures_output() {
        let runner = ExecRunner;
        let out = runner
            .run("sh", &["-c", "printf 'hello-cfwg'"])
            .await
            .expect("sh should succeed");
        assert_eq!(out, b"hello-cfwg");
    }

    #[tokio::test]
    async fn exec_runner_captures_combined_output_on_failure() {
        let runner = ExecRunner;
        let err = runner
            .run("sh", &["-c", "echo out-msg; echo err-msg >&2; exit 2"])
            .await
            .expect_err("failing command should return error");
        let msg = err.to_string();
        assert!(msg.contains("out-msg"), "expected stdout in error: {msg}");
        assert!(msg.contains("err-msg"), "expected stderr in error: {msg}");
    }
}
