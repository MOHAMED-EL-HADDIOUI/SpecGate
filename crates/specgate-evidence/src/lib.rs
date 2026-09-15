//! SQLite and JSON tamper-evident evidence store, cryptographic hash chaining, and replay engine.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use specgate_core::{Counterexample, EvidenceBundle, VerificationStatus};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("Database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Integrity error: {0}")]
    Integrity(String),
    #[error("Run '{0}' not found")]
    NotFound(String),
}

/// Lightweight summary of a verification run for listings and dashboards.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RunSummary {
    pub run_id: String,
    pub spec_id: String,
    pub spec_version: String,
    pub commit: String,
    pub status: VerificationStatus,
    pub properties_passed: u32,
    pub properties_total: u32,
    pub invariants_passed: u32,
    pub invariants_total: u32,
    pub counterexamples_count: u32,
    pub duration_ms: u64,
    pub timestamp: String,
    pub chain_hash: String,
}

pub struct EvidenceStore {
    db_path: PathBuf,
}

impl EvidenceStore {
    /// Opens or initializes a SQLite evidence store database.
    pub fn new<P: AsRef<Path>>(db_path: P) -> Result<Self, EvidenceError> {
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let conn = Connection::open(&path)?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                spec_id TEXT NOT NULL,
                spec_version TEXT NOT NULL,
                commit_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                properties_passed INTEGER NOT NULL,
                properties_total INTEGER NOT NULL,
                invariants_passed INTEGER NOT NULL,
                invariants_total INTEGER NOT NULL,
                duration_ms INTEGER NOT NULL,
                seed INTEGER NOT NULL,
                chain_hash TEXT NOT NULL,
                previous_chain_hash TEXT,
                timestamp TEXT NOT NULL,
                raw_bundle TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS counterexamples (
                id TEXT PRIMARY KEY,
                run_id TEXT NOT NULL,
                requirement_id TEXT NOT NULL,
                input_json TEXT NOT NULL,
                expected_json TEXT NOT NULL,
                observed_json TEXT NOT NULL,
                shrunk_steps INTEGER NOT NULL,
                seed INTEGER NOT NULL,
                FOREIGN KEY(run_id) REFERENCES runs(run_id)
            );
            "#,
        )?;

        Ok(Self { db_path: path })
    }

    pub fn save_run(&self, bundle: &EvidenceBundle) -> Result<(), EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let raw_bundle = serde_json::to_string(bundle)?;

        conn.execute(
            r#"
            INSERT INTO runs (
                run_id, spec_id, spec_version, commit_hash, status,
                properties_passed, properties_total, invariants_passed, invariants_total,
                duration_ms, seed, chain_hash, previous_chain_hash, timestamp, raw_bundle
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            "#,
            params![
                bundle.run_id,
                bundle.spec_id,
                bundle.spec_version,
                bundle.commit,
                bundle.status.to_string(),
                bundle.properties_passed,
                bundle.properties_total,
                bundle.invariants_passed,
                bundle.invariants_total,
                bundle.duration_ms,
                bundle.seed as i64,
                bundle.chain_hash,
                bundle.previous_chain_hash,
                bundle.timestamp.to_rfc3339(),
                raw_bundle,
            ],
        )?;

        for cex in &bundle.counterexamples {
            let input_json = serde_json::to_string(&cex.input)?;
            let exp_json = serde_json::to_string(&cex.expected)?;
            let obs_json = serde_json::to_string(&cex.observed)?;

            conn.execute(
                r#"
                INSERT INTO counterexamples (
                    id, run_id, requirement_id, input_json, expected_json, observed_json, shrunk_steps, seed
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                "#,
                params![
                    cex.id,
                    bundle.run_id,
                    cex.requirement_id,
                    input_json,
                    exp_json,
                    obs_json,
                    cex.shrunk_steps,
                    cex.seed as i64,
                ],
            )?;
        }

        Ok(())
    }

    pub fn get_run(&self, run_id: &str) -> Result<Option<EvidenceBundle>, EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let mut stmt = conn.prepare("SELECT raw_bundle FROM runs WHERE run_id = ?1")?;
        let mut rows = stmt.query(params![run_id])?;

        if let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            let bundle = serde_json::from_str(&raw)?;
            Ok(Some(bundle))
        } else {
            Ok(None)
        }
    }

    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunSummary>, EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT
                r.run_id, r.spec_id, r.spec_version, r.commit_hash, r.status,
                r.properties_passed, r.properties_total, r.invariants_passed, r.invariants_total,
                r.duration_ms, r.timestamp, r.chain_hash,
                (SELECT COUNT(*) FROM counterexamples c WHERE c.run_id = r.run_id) as cex_count
            FROM runs r
            ORDER BY r.timestamp DESC
            LIMIT ?1
            "#,
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let status_str: String = row.get(4)?;
            let status = match status_str.as_str() {
                "PASS" => VerificationStatus::Pass,
                "FAIL" => VerificationStatus::Fail,
                "VERIFICATION_INCONCLUSIVE" => VerificationStatus::Inconclusive,
                "ERROR" => VerificationStatus::Error,
                _ => VerificationStatus::Skipped,
            };

            Ok(RunSummary {
                run_id: row.get(0)?,
                spec_id: row.get(1)?,
                spec_version: row.get(2)?,
                commit: row.get(3)?,
                status,
                properties_passed: row.get(5)?,
                properties_total: row.get(6)?,
                invariants_passed: row.get(7)?,
                invariants_total: row.get(8)?,
                duration_ms: row.get(9)?,
                timestamp: row.get(10)?,
                chain_hash: row.get(11)?,
                counterexamples_count: row.get(12)?,
            })
        })?;

        let mut summaries = Vec::new();
        for r in rows {
            summaries.push(r?);
        }
        Ok(summaries)
    }

    pub fn get_latest_chain_hash(&self) -> Result<Option<String>, EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let mut stmt =
            conn.prepare("SELECT chain_hash FROM runs ORDER BY timestamp DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;

        if let Some(row) = rows.next()? {
            let hash: String = row.get(0)?;
            Ok(Some(hash))
        } else {
            Ok(None)
        }
    }

    pub fn get_counterexamples(&self, limit: usize) -> Result<Vec<Counterexample>, EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, requirement_id, input_json, expected_json, observed_json, shrunk_steps, seed
            FROM counterexamples
            ORDER BY rowid DESC
            LIMIT ?1
            "#,
        )?;

        let rows = stmt.query_map(params![limit as i64], |row| {
            let id: String = row.get(0)?;
            let req_id: String = row.get(1)?;
            let in_raw: String = row.get(2)?;
            let exp_raw: String = row.get(3)?;
            let obs_raw: String = row.get(4)?;
            let shrunk_steps: u32 = row.get(5)?;
            let seed: i64 = row.get(6)?;

            let input = serde_json::from_str(&in_raw).unwrap_or_default();
            let expected = serde_json::from_str(&exp_raw).unwrap_or_default();
            let observed = serde_json::from_str(&obs_raw).unwrap_or_default();

            Ok(Counterexample {
                id,
                requirement_id: req_id,
                input,
                expected,
                observed,
                shrunk_steps,
                seed: seed as u64,
                minimized: shrunk_steps > 0,
                call_trace: vec![],
            })
        })?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item?);
        }
        Ok(list)
    }

    /// Verifies the cryptographic integrity of the entire audit chain.
    pub fn verify_audit_chain(&self) -> Result<bool, EvidenceError> {
        let conn = Connection::open(&self.db_path)?;
        let mut stmt = conn.prepare(
            "SELECT raw_bundle, previous_chain_hash, chain_hash FROM runs ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let raw: String = row.get(0)?;
            let prev: Option<String> = row.get(1)?;
            let recorded_chain: String = row.get(2)?;
            Ok((raw, prev, recorded_chain))
        })?;

        for item in rows {
            let (raw, prev, recorded_chain) = item?;
            let bundle: EvidenceBundle = serde_json::from_str(&raw)?;
            let calculated = bundle.compute_chain_hash(prev.as_deref());
            if calculated != recorded_chain {
                return Ok(false);
            }
        }

        Ok(true)
    }
}

/// Replay engine checking for deterministic reproducibility of a verification run.
pub struct ReplayEngine;

impl ReplayEngine {
    /// Compares an original evidence bundle against a replayed run.
    pub fn check_reproducibility(
        original: &EvidenceBundle,
        replayed: &EvidenceBundle,
    ) -> Result<(), EvidenceError> {
        if original.status != replayed.status {
            return Err(EvidenceError::Integrity(format!(
                "NON_REPRODUCIBLE: Original status was {:?}, replayed run resulted in {:?}",
                original.status, replayed.status
            )));
        }

        if original.counterexamples.len() != replayed.counterexamples.len() {
            return Err(EvidenceError::Integrity(format!(
                "NON_REPRODUCIBLE: Original counterexamples count ({}) differed from replayed count ({})",
                original.counterexamples.len(),
                replayed.counterexamples.len()
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use specgate_core::{HashManifest, SpecCoverage, ToolchainInfo};

    #[test]
    fn test_evidence_store_sqlite() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let db_path = tmp_dir.path().join("evidence.db");
        let store = EvidenceStore::new(&db_path).expect("Failed to initialize store");

        let mut bundle = EvidenceBundle {
            run_id: "RUN-TEST-001".to_string(),
            spec_id: "auth-reset".to_string(),
            spec_version: "1".to_string(),
            commit: "abc1234".to_string(),
            status: VerificationStatus::Pass,
            properties_total: 5,
            properties_passed: 5,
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
            hashes: HashManifest::default(),
            previous_chain_hash: None,
            chain_hash: String::new(),
            toolchain: ToolchainInfo::default(),
            seed: 42,
            environment: Default::default(),
            coverage: SpecCoverage::default(),
            mutation_score: Some(100.0),
            duration_ms: 120,
            timestamp: Utc::now(),
        };

        bundle.chain_hash = bundle.compute_chain_hash(None);
        store.save_run(&bundle).expect("Failed to save run");

        let loaded = store.get_run("RUN-TEST-001").expect("Query failed");
        assert!(loaded.is_some());
        let l = loaded.unwrap();
        assert_eq!(l.run_id, "RUN-TEST-001");
        assert_eq!(l.status, VerificationStatus::Pass);

        let valid_chain = store.verify_audit_chain().expect("Chain verify failed");
        assert!(valid_chain);
    }
}
