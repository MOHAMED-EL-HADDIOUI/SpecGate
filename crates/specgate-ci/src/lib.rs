//! CI/CD provider abstractions and report generators for GitHub Actions, GitLab CI, and CLI environments.

use async_trait::async_trait;
use serde_json::json;
use specgate_core::{EvidenceBundle, FailureCategory, VerificationStatus};
use std::io::Write;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CIError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("CI environment variable missing: {0}")]
    Env(String),
}

/// Abstract CI platform provider for reporting verification results, PR comments, and step summaries.
#[async_trait]
pub trait CIProvider: Send + Sync {
    fn name(&self) -> &'static str;
    async fn report_status(&self, bundle: &EvidenceBundle) -> Result<(), CIError>;
    async fn publish_annotations(&self, bundle: &EvidenceBundle) -> Result<(), CIError>;
    fn generate_pr_summary(&self, bundle: &EvidenceBundle) -> String;
}

/// GitHub Actions CI integration.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitHubActionsProvider;

impl GitHubActionsProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CIProvider for GitHubActionsProvider {
    fn name(&self) -> &'static str {
        "GitHub Actions"
    }

    async fn report_status(&self, bundle: &EvidenceBundle) -> Result<(), CIError> {
        // Output workflow step summary if $GITHUB_STEP_SUMMARY is set
        if let Ok(summary_path) = std::env::var("GITHUB_STEP_SUMMARY") {
            let summary = self.generate_pr_summary(bundle);
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(summary_path)?;
            writeln!(file, "{}", summary)?;
        }

        // Set action output parameters if $GITHUB_OUTPUT is set
        if let Ok(output_path) = std::env::var("GITHUB_OUTPUT") {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(output_path)?;
            writeln!(file, "gate_status={}", bundle.status)?;
            writeln!(file, "run_id={}", bundle.run_id)?;
            writeln!(
                file,
                "counterexamples_count={}",
                bundle.counterexamples.len()
            )?;
            writeln!(file, "properties_passed={}", bundle.properties_passed)?;
            writeln!(file, "properties_failed={}", bundle.properties_failed)?;
            writeln!(file, "chain_hash={}", bundle.chain_hash)?;
        }

        Ok(())
    }

    async fn publish_annotations(&self, bundle: &EvidenceBundle) -> Result<(), CIError> {
        // Emit GitHub Actions workflow commands: ::error file=...,title=...::...
        for failure in &bundle.failures {
            println!(
                "::error title={:?}::[SpecGate] Requirement '{}': {}",
                failure.category, failure.requirement_id, failure.message
            );
        }

        for cex in &bundle.counterexamples {
            println!(
                "::notice title=Counterexample Discovered::Requirement '{}' violated with input: {}",
                cex.requirement_id, cex.input
            );
        }

        Ok(())
    }

    fn generate_pr_summary(&self, bundle: &EvidenceBundle) -> String {
        let (icon, title, merge_msg) = match bundle.status {
            VerificationStatus::Pass => ("✅", "PASS", "✅ **Merge permitted.** All specification requirements satisfied."),
            VerificationStatus::Fail => ("❌", "FAIL", "⛔ **Merge blocked.** Deterministic counterexample proves specification violation."),
            _ => ("⚠️", "INCONCLUSIVE", "⚠️ **Verification inconclusive.** Human review required before merging."),
        };

        let mut md = format!("## {} SPEC GATE — {}\n\n", icon, title);

        md.push_str(&format!(
            "**Specification:** `{}` (v{})\n",
            bundle.spec_id, bundle.spec_version
        ));
        md.push_str(&format!("**Commit:** `{}`\n", bundle.commit));
        md.push_str(&format!("**Run ID:** `{}`\n", bundle.run_id));
        md.push_str(&format!("**Result:** {} {}\n\n", icon, bundle.status));

        md.push_str("### 📊 Verification Evidence\n\n");
        md.push_str("| Metric | Passed | Total | Status |\n");
        md.push_str("| :--- | :---: | :---: | :---: |\n");
        md.push_str(&format!(
            "| **Properties** | {} | {} | {} |\n",
            bundle.properties_passed,
            bundle.properties_total,
            if bundle.properties_failed == 0 {
                "✅ PASS"
            } else {
                "❌ FAIL"
            }
        ));
        md.push_str(&format!(
            "| **Invariants** | {} | {} | {} |\n",
            bundle.invariants_passed,
            bundle.invariants_total,
            if bundle.invariants_failed == 0 {
                "✅ PASS"
            } else {
                "❌ FAIL"
            }
        ));
        md.push_str(&format!(
            "| **Contracts** | {} | {} | {} |\n",
            bundle.contracts_passed,
            bundle.contracts_total,
            if bundle.contracts_failed == 0 {
                "✅ PASS"
            } else {
                "❌ FAIL"
            }
        ));
        md.push_str(&format!(
            "| **Counterexamples** | **{}** | - | {} |\n\n",
            bundle.counterexamples.len(),
            if bundle.counterexamples.is_empty() {
                "None"
            } else {
                "🚨 Found"
            }
        ));

        if !bundle.failures.is_empty() {
            md.push_str("### ❌ Violations Discovered\n\n");
            for fail in &bundle.failures {
                md.push_str(&format!(
                    "- ❌ **`{}`** ({:?}): {}\n",
                    fail.requirement_id, fail.category, fail.message
                ));
                if let Some(ref cex) = fail.counterexample {
                    md.push_str(&format!("  - **Input:** `{}`\n", cex.input));
                    md.push_str(&format!("  - **Expected:** `{}`\n", cex.expected));
                    md.push_str(&format!("  - **Observed:** `{}`\n", cex.observed));
                    if cex.minimized {
                        md.push_str(&format!(
                            "  - *(Shrunk to minimal failing case in {} steps)*\n",
                            cex.shrunk_steps
                        ));
                    }
                }
            }
            md.push('\n');
        }

        md.push_str(&format!("{}\n\n", merge_msg));
        md.push_str(&format!(
            "🔒 **Tamper-Evident Chain Hash:** `{}`\n",
            bundle.chain_hash
        ));
        md.push_str(&format!(
            "🔁 **Reproduce Locally:** `specgate replay {}`\n",
            bundle.run_id
        ));

        md
    }
}

/// GitLab CI integration generating Code Quality reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitLabCIProvider;

impl GitLabCIProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CIProvider for GitLabCIProvider {
    fn name(&self) -> &'static str {
        "GitLab CI"
    }

    async fn report_status(&self, bundle: &EvidenceBundle) -> Result<(), CIError> {
        // Emit gl-code-quality-report.json
        let mut gl_reports = Vec::new();
        for fail in &bundle.failures {
            gl_reports.push(json!({
                "description": format!("[SpecGate] {}: {}", fail.requirement_id, fail.message),
                "check_name": format!("{:?}", fail.category),
                "fingerprint": format!("{}-{}", bundle.run_id, fail.requirement_id),
                "severity": if fail.category == FailureCategory::SecurityViolation { "critical" } else { "major" },
                "location": {
                    "path": "specgate.yaml",
                    "lines": { "begin": 1 }
                }
            }));
        }

        let json_str = serde_json::to_string_pretty(&gl_reports)?;
        std::fs::write("gl-code-quality-report.json", json_str)?;
        Ok(())
    }

    async fn publish_annotations(&self, _bundle: &EvidenceBundle) -> Result<(), CIError> {
        Ok(())
    }

    fn generate_pr_summary(&self, bundle: &EvidenceBundle) -> String {
        GitHubActionsProvider.generate_pr_summary(bundle)
    }
}

/// Local CLI environment provider.
pub struct CliProvider;

#[async_trait]
impl CIProvider for CliProvider {
    fn name(&self) -> &'static str {
        "CLI"
    }

    async fn report_status(&self, bundle: &EvidenceBundle) -> Result<(), CIError> {
        println!("{}", self.generate_pr_summary(bundle));
        Ok(())
    }

    async fn publish_annotations(&self, _bundle: &EvidenceBundle) -> Result<(), CIError> {
        Ok(())
    }

    fn generate_pr_summary(&self, bundle: &EvidenceBundle) -> String {
        GitHubActionsProvider.generate_pr_summary(bundle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use specgate_core::{HashManifest, SpecCoverage, ToolchainInfo};

    #[test]
    fn test_github_pr_summary_generation() {
        let bundle = EvidenceBundle {
            run_id: "RUN-999".to_string(),
            spec_id: "auth-reset".to_string(),
            spec_version: "3".to_string(),
            commit: "abc1234".to_string(),
            status: VerificationStatus::Fail,
            properties_total: 41,
            properties_passed: 38,
            properties_failed: 3,
            invariants_total: 8,
            invariants_passed: 8,
            invariants_failed: 0,
            contracts_total: 0,
            contracts_passed: 0,
            contracts_failed: 0,
            adversarial_total: 0,
            adversarial_failed: 0,
            tasks_skipped: 0,
            counterexamples: vec![],
            failures: vec![],
            task_results: vec![],
            hashes: HashManifest::default(),
            previous_chain_hash: None,
            chain_hash: "hash12345".to_string(),
            toolchain: ToolchainInfo::default(),
            seed: 42,
            environment: Default::default(),
            coverage: SpecCoverage::default(),
            mutation_score: Some(92.0),
            duration_ms: 300,
            timestamp: Utc::now(),
        };

        let provider = GitHubActionsProvider::new();
        let summary = provider.generate_pr_summary(&bundle);
        assert!(summary.contains("SPEC GATE — FAIL"));
        assert!(summary.contains("38"));
        assert!(summary.contains("Merge blocked"));
        assert!(summary.contains("specgate replay RUN-999"));
    }
}
