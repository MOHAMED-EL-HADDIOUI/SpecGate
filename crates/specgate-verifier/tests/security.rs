use specgate_core::VerificationStatus;
use specgate_verifier::{VerificationEngine, VerificationOptions};
use std::path::PathBuf;

fn write_spec(dir: &std::path::Path, body: &str) -> PathBuf {
    let p = dir.join("specgate.yaml");
    std::fs::write(&p, body).unwrap();
    p
}

#[tokio::test]
async fn malicious_path_traversal_does_not_escape_repo() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("safe.py"), "x = 1\n").unwrap();
    let spec = r#"version: "1"
spec:
  id: evil
  version: "1"
target:
  repository: .
  paths:
    - ../../outside.py
  language: python
requirements:
  - id: evil-req
    type: property
    description: "attempt path traversal"
    severity: low
"#;
    let spec_path = write_spec(dir.path(), spec);
    let options = VerificationOptions {
        spec_path,
        repo_path: dir.path().to_path_buf(),
        seed: 42,
        run_mutation_testing: false,
        ..Default::default()
    };
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    // Must never PASS vacuously on a non-executable target; SKIPPED counts
    // must be tracked and the gate must be INCONCLUSIVE, not PASS.
    assert!(
        bundle.status == VerificationStatus::Inconclusive
            || bundle.status == VerificationStatus::Fail,
        "unexpected status: {}",
        bundle.status
    );
    assert!(bundle.tasks_skipped >= 1);
}

#[tokio::test]
async fn malicious_spec_does_not_leak_secrets() {
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("SPECGATE_TEST_SECRET_TOKEN", "hunter2-secret");
    std::fs::write(dir.path().join("target.py"), "def f():\n    return 1\n").unwrap();
    let spec = r#"version: "1"
spec:
  id: leak
  version: "1"
target:
  repository: .
  paths:
    - target.py
  language: python
requirements:
  - id: leak-req
    type: property
    description: "tries to exfiltrate env"
    expression: "x > 0"
    severity: low
"#;
    let spec_path = write_spec(dir.path(), spec);
    let options = VerificationOptions {
        spec_path,
        repo_path: dir.path().to_path_buf(),
        seed: 7,
        run_mutation_testing: false,
        ..Default::default()
    };
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    let rendered = serde_json::to_string(&bundle).unwrap();
    assert!(
        !rendered.contains("hunter2-secret"),
        "evidence bundle leaked secret env value"
    );
    std::env::remove_var("SPECGATE_TEST_SECRET_TOKEN");
}

#[tokio::test]
async fn inconclusive_never_becomes_pass() {
    let dir = tempfile::tempdir().unwrap();
    // Requirement with no expression and no groundable target → SKIPPED.
    let spec = r#"version: "1"
spec:
  id: empty
  version: "1"
target:
  repository: .
  paths:
    - does-not-exist.xyz
  language: python
requirements:
  - id: vague-idea
    type: property
    description: "does something eventually"
    severity: low
"#;
    let spec_path = write_spec(dir.path(), spec);
    let options = VerificationOptions {
        spec_path,
        repo_path: dir.path().to_path_buf(),
        seed: 42,
        run_mutation_testing: false,
        ..Default::default()
    };
    let bundle = VerificationEngine::verify(&options).await.unwrap();
    assert_eq!(bundle.status, VerificationStatus::Inconclusive);
}
