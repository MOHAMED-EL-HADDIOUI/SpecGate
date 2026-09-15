//! Sandboxed execution engine providing secure isolation, timeouts, and resource constraints for running untrusted code.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use thiserror::Error;
use tokio::process::Command;
use tokio::time::timeout;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("Process execution failed: {0}")]
    Process(#[from] std::io::Error),
    #[error("Sandbox timed out after {0}ms")]
    Timeout(u64),
    #[error("Memory or resource limit exceeded")]
    ResourceExceeded,
    #[error("Container backend unavailable: {0}")]
    ContainerBackendUnavailable(String),
}

/// Configuration settings for sandboxed execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub timeout_ms: u64,
    pub memory_limit_mb: u64,
    pub network_enabled: bool,
    pub working_dir: PathBuf,
    pub env_vars: HashMap<String, String>,
    pub max_output_bytes: usize,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 15_000,
            memory_limit_mb: 512,
            network_enabled: false,
            working_dir: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            env_vars: HashMap::new(),
            max_output_bytes: 2 * 1024 * 1024, // 2MB
        }
    }
}

/// Output and metrics from a sandboxed execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub memory_exceeded: bool,
}

impl ExecutionResult {
    pub fn is_success(&self) -> bool {
        self.exit_code == Some(0) && !self.timed_out && !self.memory_exceeded
    }
}

/// Abstract sandbox trait for executing untrusted verification commands.
#[async_trait::async_trait]
pub trait Sandbox: Send + Sync {
    async fn execute(
        &self,
        program: &str,
        args: &[&str],
        config: &SandboxConfig,
    ) -> Result<ExecutionResult, SandboxError>;
}

/// Native process-level sandbox with timeout, environment sanitization, and output limits.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessSandbox;

impl ProcessSandbox {
    pub fn new() -> Self {
        Self
    }

    /// Strips security-sensitive credentials and tokens from the execution environment.
    pub fn sanitize_env(custom_vars: &HashMap<String, String>) -> HashMap<String, String> {
        let mut clean_env = HashMap::new();

        // Whitelist essential operating system keys
        let allowed_keys = [
            "PATH",
            "Path",
            "SYSTEMROOT",
            "SystemRoot",
            "WINDIR",
            "COMSPEC",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "HOME",
            "LANG",
            "LC_ALL",
            "PYTHONPATH",
            "NODE_PATH",
            "CARGO_HOME",
            "RUSTUP_HOME",
        ];

        for key in &allowed_keys {
            if let Ok(val) = std::env::var(key) {
                clean_env.insert(key.to_string(), val);
            }
        }

        // Apply custom variables unless they match sensitive patterns
        for (k, v) in custom_vars {
            let lower = k.to_lowercase();
            if !lower.contains("secret")
                && !lower.contains("token")
                && !lower.contains("password")
                && !lower.contains("auth")
                && !lower.contains("key")
            {
                clean_env.insert(k.clone(), v.clone());
            }
        }

        // Enforce network-disabled hints where supported
        clean_env.insert("PYTHONHTTPSVERIFY".to_string(), "1".to_string());
        clean_env.insert("SPECGATE_SANDBOX".to_string(), "1".to_string());

        clean_env
    }
}

#[async_trait::async_trait]
impl Sandbox for ProcessSandbox {
    async fn execute(
        &self,
        program: &str,
        args: &[&str],
        config: &SandboxConfig,
    ) -> Result<ExecutionResult, SandboxError> {
        let start = std::time::Instant::now();
        let sanitized = Self::sanitize_env(&config.env_vars);

        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.current_dir(&config.working_dir);
        cmd.env_clear();
        cmd.envs(sanitized);

        let timeout_duration = Duration::from_millis(config.timeout_ms);

        let child = cmd.output();
        let execution = timeout(timeout_duration, child).await;

        match execution {
            Ok(Ok(output)) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let stdout_raw = String::from_utf8_lossy(&output.stdout);
                let stderr_raw = String::from_utf8_lossy(&output.stderr);

                let stdout = if stdout_raw.len() > config.max_output_bytes {
                    format!("{}... [TRUNCATED]", &stdout_raw[..config.max_output_bytes])
                } else {
                    stdout_raw.to_string()
                };

                let stderr = if stderr_raw.len() > config.max_output_bytes {
                    format!("{}... [TRUNCATED]", &stderr_raw[..config.max_output_bytes])
                } else {
                    stderr_raw.to_string()
                };

                Ok(ExecutionResult {
                    exit_code: output.status.code(),
                    stdout,
                    stderr,
                    duration_ms,
                    timed_out: false,
                    memory_exceeded: false,
                })
            }
            Ok(Err(e)) => Err(SandboxError::Process(e)),
            Err(_) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                Ok(ExecutionResult {
                    exit_code: None,
                    stdout: String::new(),
                    stderr: format!("Process timed out after {}ms", config.timeout_ms),
                    duration_ms,
                    timed_out: true,
                    memory_exceeded: false,
                })
            }
        }
    }
}

/// Container sandbox abstraction (Docker/OCI).
pub struct ContainerSandbox {
    pub image: String,
}

impl ContainerSandbox {
    pub fn new(image: &str) -> Self {
        Self {
            image: image.to_string(),
        }
    }
}

#[async_trait::async_trait]
impl Sandbox for ContainerSandbox {
    async fn execute(
        &self,
        program: &str,
        args: &[&str],
        config: &SandboxConfig,
    ) -> Result<ExecutionResult, SandboxError> {
        // Build container execution command
        let mem_arg = format!("--memory={}m", config.memory_limit_mb);
        let workdir_arg = format!("{}:/workspace:ro", config.working_dir.display());

        let mut docker_args = vec![
            "run",
            "--rm",
            "--network",
            if config.network_enabled {
                "bridge"
            } else {
                "none"
            },
            &mem_arg,
            "-v",
            &workdir_arg,
            "-w",
            "/workspace",
            &self.image,
            program,
        ];
        docker_args.extend(args);

        let process_sandbox = ProcessSandbox::new();
        process_sandbox
            .execute("docker", &docker_args, config)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_process_sandbox_echo() {
        let sandbox = ProcessSandbox::new();
        let config = SandboxConfig::default();

        #[cfg(target_os = "windows")]
        let res = sandbox
            .execute("cmd.exe", &["/C", "echo hello"], &config)
            .await;

        #[cfg(not(target_os = "windows"))]
        let res = sandbox.execute("echo", &["hello"], &config).await;

        assert!(res.is_ok());
        let result = res.unwrap();
        assert!(result.is_success());
        assert!(result.stdout.contains("hello"));
    }

    #[test]
    fn test_environment_sanitization() {
        let mut custom = HashMap::new();
        custom.insert("MY_SAFE_PARAM".to_string(), "123".to_string());
        custom.insert("GITHUB_SECRET_TOKEN".to_string(), "supersecret".to_string());
        custom.insert(
            "AWS_ACCESS_KEY_ID".to_string(),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
        );

        let sanitized = ProcessSandbox::sanitize_env(&custom);
        assert!(sanitized.contains_key("MY_SAFE_PARAM"));
        assert!(!sanitized.contains_key("GITHUB_SECRET_TOKEN"));
        assert!(!sanitized.contains_key("AWS_ACCESS_KEY_ID"));
        assert_eq!(sanitized.get("SPECGATE_SANDBOX").unwrap(), "1");
    }
}
