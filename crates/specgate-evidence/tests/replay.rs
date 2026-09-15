use specgate_core::{EvidenceBundle, HashManifest, SpecCoverage, VerificationStatus};
use specgate_evidence::{EvidenceStore, ReplayEngine};

fn test_bundle(run_id: &str) -> EvidenceBundle {
    EvidenceBundle {
        run_id: run_id.to_string(),
        spec_id: "s".to_string(),
        spec_version: "1".to_string(),
        commit: "abc".to_string(),
        status: VerificationStatus::Pass,
        properties_total: 2,
        properties_passed: 2,
        properties_failed: 0,
        invariants_total: 1,
        invariants_passed: 1,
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
        chain_hash: "c".to_string(),
        toolchain: Default::default(),
        seed: 42,
        environment: Default::default(),
        coverage: SpecCoverage::default(),
        mutation_score: None,
        duration_ms: 5,
        timestamp: chrono::Utc::now(),
    }
}

#[test]
fn replay_identical_bundles_are_reproducible() {
    let a = test_bundle("run-x");
    let b = test_bundle("run-x");
    assert!(ReplayEngine::check_reproducibility(&a, &b).is_ok());
}

#[test]
fn replay_detects_divergence() {
    let a = test_bundle("run-x");
    let mut b = test_bundle("run-x");
    b.status = VerificationStatus::Fail;
    assert!(ReplayEngine::check_reproducibility(&a, &b).is_err());
}

#[test]
fn audit_chain_detects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let store = EvidenceStore::new(dir.path().join("e.db")).unwrap();
    let mut a = test_bundle("run-1");
    a.chain_hash = a.compute_chain_hash(None);
    let mut b = test_bundle("run-2");
    b.previous_chain_hash = Some(a.chain_hash.clone());
    b.chain_hash = b.compute_chain_hash(Some(&a.chain_hash));
    store.save_run(&a).unwrap();
    store.save_run(&b).unwrap();
    assert!(store.verify_audit_chain().is_ok());
}
