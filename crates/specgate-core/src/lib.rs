//! Core data structures, contracts, failure taxonomy, and evidence types for SpecGate.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Invalid hash calculation: {0}")]
    InvalidHash(String),
    #[error("Missing requirement: {0}")]
    MissingRequirement(String),
    #[error("Unknown error: {0}")]
    Unknown(String),
}

/// Verification status as defined in SpecGate engineering principles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    Pass,
    Fail,
    Inconclusive,
    Error,
    Skipped,
}

impl std::fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pass => write!(f, "PASS"),
            Self::Fail => write!(f, "FAIL"),
            Self::Inconclusive => write!(f, "VERIFICATION_INCONCLUSIVE"),
            Self::Error => write!(f, "ERROR"),
            Self::Skipped => write!(f, "SKIPPED"),
        }
    }
}

/// Normalized failure taxonomy categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureCategory {
    SpecInvalid,
    SpecConflict,
    BuildFailed,
    TestFailed,
    PropertyFailed,
    InvariantFailed,
    SecurityViolation,
    PerformanceViolation,
    FormalProofFailed,
    NonReproducible,
    VerificationInconclusive,
    SandboxError,
}

impl std::fmt::Display for FailureCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// Requirement severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    #[default]
    High,
    Critical,
}

/// Types of executable requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequirementType {
    Invariant,
    Property,
    Precondition,
    Postcondition,
    Example,
    Contract,
    SecurityConstraint,
    PerformanceConstraint,
}

impl std::fmt::Display for RequirementType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invariant => write!(f, "invariant"),
            Self::Property => write!(f, "property"),
            Self::Precondition => write!(f, "precondition"),
            Self::Postcondition => write!(f, "postcondition"),
            Self::Example => write!(f, "example"),
            Self::Contract => write!(f, "contract"),
            Self::SecurityConstraint => write!(f, "security_constraint"),
            Self::PerformanceConstraint => write!(f, "performance_constraint"),
        }
    }
}

/// Single requirement in a specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Requirement {
    pub id: String,
    #[serde(rename = "type")]
    pub req_type: RequirementType,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub expression: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub input: Option<serde_json::Value>,
    #[serde(default)]
    pub expected: Option<serde_json::Value>,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub dependencies: Vec<String>,
}

/// Target code repository configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TargetConfig {
    #[serde(default = "default_repository")]
    pub repository: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub entrypoint: Option<String>,
}

fn default_repository() -> String {
    ".".to_string()
}

/// Specification metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SpecMetadata {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
}

/// API/Database Contract Specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ContractSpec {
    pub id: String,
    pub endpoint: String,
    #[serde(default)]
    pub request: serde_json::Value,
    #[serde(default)]
    pub response: serde_json::Value,
    #[serde(default)]
    pub invariants: Vec<String>,
}

/// State machine verification specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StateMachineSpec {
    #[serde(default)]
    pub states: Vec<String>,
    #[serde(default)]
    pub transitions: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub invariants: Vec<String>,
}

/// Root specification artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Specification {
    pub version: String,
    pub spec: SpecMetadata,
    #[serde(default)]
    pub target: TargetConfig,
    #[serde(default)]
    pub requirements: Vec<Requirement>,
    #[serde(default)]
    pub contracts: Vec<ContractSpec>,
    #[serde(default)]
    pub state_machine: Option<StateMachineSpec>,
}

impl Specification {
    /// Calculate deterministic cryptographic hash of the specification contents.
    pub fn content_hash(&self) -> String {
        let serialized = serde_json::to_string(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

/// Shrunk minimal counterexample proving a specification violation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Counterexample {
    pub id: String,
    pub requirement_id: String,
    pub input: serde_json::Value,
    pub expected: serde_json::Value,
    pub observed: serde_json::Value,
    pub shrunk_steps: u32,
    pub seed: u64,
    pub minimized: bool,
    #[serde(default)]
    pub call_trace: Vec<String>,
}

/// Detailed description of a verification failure.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FailureDetail {
    pub category: FailureCategory,
    pub severity: Severity,
    pub requirement_id: String,
    pub message: String,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default)]
    pub counterexample: Option<Counterexample>,
}

/// Verification task execution types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskType {
    PropertyCheck,
    InvariantCheck,
    ContractCheck,
    StateMachineCheck,
    AdversarialFuzz,
    MutationCheck,
    StaticCheck,
    FormalProof,
}

/// Single executable unit of verification compiled from requirements.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationTask {
    pub id: String,
    pub requirement_id: String,
    pub task_type: TaskType,
    pub target: String,
    pub timeout_ms: u64,
    pub parameters: serde_json::Value,
}

/// Result of executing a single verification task.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TaskResult {
    pub task_id: String,
    pub requirement_id: String,
    pub status: VerificationStatus,
    pub duration_ms: u64,
    pub cases_tested: u32,
    #[serde(default)]
    pub failure: Option<FailureDetail>,
    #[serde(default)]
    pub counterexample: Option<Counterexample>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
}

/// Executable verification plan emitted by the Spec Compiler.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationPlan {
    pub plan_id: String,
    pub spec_id: String,
    pub spec_version: String,
    pub target_language: String,
    pub tasks: Vec<VerificationTask>,
    pub created_at: DateTime<Utc>,
}

impl VerificationPlan {
    pub fn plan_hash(&self) -> String {
        let serialized = serde_json::to_string(self).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

/// Toolchain and compiler information for deterministic replay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ToolchainInfo {
    pub rustc_version: Option<String>,
    pub cargo_version: Option<String>,
    pub python_version: Option<String>,
    pub node_version: Option<String>,
    pub os: String,
    pub arch: String,
}

/// Environment settings recorded for reproducibility.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct EnvironmentInfo {
    pub hostname: String,
    pub cpus: usize,
    /// Total system memory in MB, when the platform exposes it without extra dependencies.
    #[serde(default)]
    pub total_memory_mb: Option<u64>,
    pub ci_env: Option<String>,
}

/// Specification coverage metrics distinguishing requirements, properties, and invariants.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SpecCoverage {
    pub total_requirements: u32,
    pub executable_requirements: u32,
    pub unverified_requirements: u32,
    pub coverage_percentage: f64,
    pub property_coverage: f64,
    pub invariant_coverage: f64,
    pub contract_coverage: f64,
}

/// Tamper-evident cryptographic hashes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct HashManifest {
    pub spec_hash: String,
    pub source_hash: String,
    pub dependency_hash: String,
    pub test_plan_hash: String,
    pub result_hash: String,
}

/// Complete verifiable evidence bundle produced by a SpecGate run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EvidenceBundle {
    pub run_id: String,
    pub spec_id: String,
    pub spec_version: String,
    pub commit: String,
    pub status: VerificationStatus,
    pub properties_total: u32,
    pub properties_passed: u32,
    pub properties_failed: u32,
    pub invariants_total: u32,
    pub invariants_passed: u32,
    pub invariants_failed: u32,
    pub contracts_total: u32,
    pub contracts_passed: u32,
    pub contracts_failed: u32,
    /// Adversarial attacks are tallied separately from requirement checks so they
    /// can never inflate the properties passed/total counts.
    #[serde(default)]
    pub adversarial_total: u32,
    #[serde(default)]
    pub adversarial_failed: u32,
    /// Checks that could not execute (no adapter, no live service, ...) are counted
    /// here instead of being reported as passed.
    #[serde(default)]
    pub tasks_skipped: u32,
    pub counterexamples: Vec<Counterexample>,
    pub failures: Vec<FailureDetail>,
    pub task_results: Vec<TaskResult>,
    pub hashes: HashManifest,
    pub previous_chain_hash: Option<String>,
    pub chain_hash: String,
    pub toolchain: ToolchainInfo,
    pub seed: u64,
    pub environment: EnvironmentInfo,
    pub coverage: SpecCoverage,
    pub mutation_score: Option<f64>,
    pub duration_ms: u64,
    pub timestamp: DateTime<Utc>,
}

impl EvidenceBundle {
    /// Compute cryptographic verification block chain hash.
    pub fn compute_chain_hash(&self, previous_hash: Option<&str>) -> String {
        let mut hasher = Sha256::new();
        if let Some(prev) = previous_hash {
            hasher.update(prev.as_bytes());
        } else {
            hasher.update(b"GENESIS_BLOCK");
        }
        hasher.update(self.run_id.as_bytes());
        hasher.update(self.commit.as_bytes());
        hasher.update(self.hashes.spec_hash.as_bytes());
        hasher.update(self.hashes.source_hash.as_bytes());
        hasher.update(self.hashes.result_hash.as_bytes());
        hasher.update(self.seed.to_le_bytes());
        format!("{:x}", hasher.finalize())
    }
}

/// Formal verification obligation interface.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProofObligation {
    pub id: String,
    pub requirement_id: String,
    pub smt_formula: String,
    pub logic: String,
    pub timeout_seconds: u32,
}

/// Formal proof result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProofResult {
    pub obligation_id: String,
    pub proved: bool,
    pub model: Option<serde_json::Value>,
    pub solver_output: String,
    pub duration_ms: u64,
}

/// Formal verifier abstraction trait.
pub trait FormalVerifier: Send + Sync {
    fn verify(&self, obligation: &ProofObligation) -> Result<ProofResult, CoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_specification_hashing() {
        let spec = Specification {
            version: "1".to_string(),
            spec: SpecMetadata {
                id: "auth-reset".to_string(),
                version: "3".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let hash1 = spec.content_hash();
        let hash2 = spec.content_hash();
        assert_eq!(hash1, hash2);
        assert_eq!(hash1.len(), 64);
    }

    #[test]
    fn test_evidence_bundle_chaining() {
        let mut bundle = EvidenceBundle {
            run_id: "RUN-1".to_string(),
            spec_id: "test-spec".to_string(),
            spec_version: "1".to_string(),
            commit: "abc1234".to_string(),
            status: VerificationStatus::Pass,
            properties_total: 10,
            properties_passed: 10,
            properties_failed: 0,
            invariants_total: 2,
            invariants_passed: 2,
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
            hashes: HashManifest {
                spec_hash: "111".to_string(),
                source_hash: "222".to_string(),
                dependency_hash: "333".to_string(),
                test_plan_hash: "444".to_string(),
                result_hash: "555".to_string(),
            },
            previous_chain_hash: None,
            chain_hash: String::new(),
            toolchain: ToolchainInfo::default(),
            seed: 42,
            environment: EnvironmentInfo::default(),
            coverage: SpecCoverage::default(),
            mutation_score: Some(95.0),
            duration_ms: 250,
            timestamp: Utc::now(),
        };

        let chain1 = bundle.compute_chain_hash(None);
        bundle.chain_hash = chain1.clone();
        assert!(!chain1.is_empty());

        let chain2 = bundle.compute_chain_hash(Some(&chain1));
        assert_ne!(chain1, chain2);
    }
}
