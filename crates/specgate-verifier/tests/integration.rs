use specgate_core::VerificationStatus;
use specgate_verifier::{VerificationEngine, VerificationOptions};
use std::path::PathBuf;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn options_for(spec: &str, repo: &str) -> VerificationOptions {
    let root = workspace_root();
    VerificationOptions {
        spec_path: root.join(spec),
        repo_path: root.join(repo),
        seed: 42,
        run_mutation_testing: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn secure_demo_passes_end_to_end() {
    let options = options_for(
        "examples/demo-password-reset/specgate.yaml",
        "examples/demo-password-reset",
    );
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    assert_eq!(
        bundle.status,
        VerificationStatus::Pass,
        "secure demo failures: {:?}",
        bundle.failures
    );
    assert!(bundle.properties_passed > 0);
    assert!(bundle.counterexamples.is_empty());
}

#[tokio::test]
async fn vulnerable_demo_fails_with_counterexample() {
    let options = options_for(
        "examples/demo-password-reset/vulnerable.specgate.yaml",
        "examples/demo-password-reset",
    );
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    assert_eq!(bundle.status, VerificationStatus::Fail);
    assert!(
        !bundle.counterexamples.is_empty() || !bundle.failures.is_empty(),
        "expected evidence for vulnerable fixture"
    );
}

#[tokio::test]
async fn transfer_invariant_catches_negative_amount() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("transfer.py"),
        "def transfer(source, destination, amount):\n    source['b'] -= amount\n    destination['b'] += amount\n",
    )
    .unwrap();
    let spec = r#"version: "1"
spec:
  id: transfer
  version: "1"
target:
  repository: .
  paths:
    - transfer.py
  language: python
requirements:
  - id: positive-amount
    type: invariant
    expression: "amount > 0"
    severity: critical
"#;
    let spec_path = dir.path().join("spec.yaml");
    std::fs::write(&spec_path, spec).unwrap();
    let options = VerificationOptions {
        spec_path,
        repo_path: dir.path().to_path_buf(),
        seed: 42,
        run_mutation_testing: false,
        ..Default::default()
    };
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    assert_eq!(bundle.status, VerificationStatus::Fail);
    assert!(!bundle.counterexamples.is_empty());
}
