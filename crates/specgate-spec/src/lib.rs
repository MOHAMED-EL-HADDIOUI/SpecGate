//! Specification validator, quality analyzer, contradiction detector, and semantic diff engine.

use serde::{Deserialize, Serialize};
use specgate_core::{Requirement, Specification};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SpecError {
    #[error("Specification validation failed with {0} errors")]
    ValidationErrors(usize),
    #[error("Specification contradiction detected: {0}")]
    Contradiction(String),
}

/// Quality warning codes and diagnostic messages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QualityDiagnostic {
    pub code: String,
    pub requirement_id: String,
    pub message: String,
    pub suggestion: Option<String>,
    pub is_error: bool,
}

/// Complete report of specification validation and quality assessment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct ValidationReport {
    pub is_valid: bool,
    pub diagnostics: Vec<QualityDiagnostic>,
    pub executable_count: u32,
    pub unverified_count: u32,
}

impl ValidationReport {
    pub fn has_errors(&self) -> bool {
        self.diagnostics.iter().any(|d| d.is_error)
    }

    pub fn errors(&self) -> Vec<&QualityDiagnostic> {
        self.diagnostics.iter().filter(|d| d.is_error).collect()
    }

    pub fn warnings(&self) -> Vec<&QualityDiagnostic> {
        self.diagnostics.iter().filter(|d| !d.is_error).collect()
    }
}

/// Validates schema correctness, uniqueness, and structural integrity.
pub struct SpecValidator;

impl SpecValidator {
    pub fn validate(spec: &Specification) -> ValidationReport {
        let mut report = ValidationReport {
            is_valid: true,
            diagnostics: Vec::new(),
            executable_count: 0,
            unverified_count: 0,
        };

        if spec.spec.id.trim().is_empty() {
            report.diagnostics.push(QualityDiagnostic {
                code: "SG-SPEC-001".to_string(),
                requirement_id: "spec.id".to_string(),
                message: "Specification ID must not be empty".to_string(),
                suggestion: Some("Provide a unique identifier like 'auth-reset'".to_string()),
                is_error: true,
            });
        }

        let mut seen_ids = HashSet::new();
        for req in &spec.requirements {
            if !seen_ids.insert(&req.id) {
                report.diagnostics.push(QualityDiagnostic {
                    code: "SG-SPEC-002".to_string(),
                    requirement_id: req.id.clone(),
                    message: format!("Duplicate requirement ID: '{}'", req.id),
                    suggestion: Some("Ensure every requirement has a globally unique ID within this specification".to_string()),
                    is_error: true,
                });
            }

            // Check if executable
            let is_executable =
                req.expression.is_some() || req.input.is_some() || req.expected.is_some();
            if is_executable {
                report.executable_count += 1;
            } else {
                report.unverified_count += 1;
            }

            // Quality & tautology linting
            QualityAnalyzer::analyze_requirement(req, &mut report.diagnostics);
        }

        // Check contracts
        for contract in &spec.contracts {
            if contract.endpoint.trim().is_empty() {
                report.diagnostics.push(QualityDiagnostic {
                    code: "SG-SPEC-003".to_string(),
                    requirement_id: contract.id.clone(),
                    message: format!("Contract '{}' missing valid endpoint", contract.id),
                    suggestion: Some("Specify an endpoint like 'POST /v1/reset'".to_string()),
                    is_error: true,
                });
            }
        }

        // Run contradiction detector
        let contradictions = ContradictionDetector::detect(spec);
        for c in contradictions {
            report.diagnostics.push(c);
        }

        report.is_valid = !report.has_errors();
        report
    }
}

/// Analyzes requirement quality and flags tautologies or vague text.
pub struct QualityAnalyzer;

impl QualityAnalyzer {
    pub fn analyze_requirement(req: &Requirement, diagnostics: &mut Vec<QualityDiagnostic>) {
        if let Some(ref expr) = req.expression {
            let trimmed = expr.trim();
            // Detect tautologies like x == x, foo() == foo(), result == result, true == true
            if let Some(diag) = Self::detect_tautology(&req.id, trimmed) {
                diagnostics.push(diag);
            }
        }

        // Detect vague descriptions
        let desc_lower = req.description.to_lowercase();
        let vague_terms = [
            ("fast", "Define concrete latency metrics, e.g., p95 latency < 200ms under 500 req/s"),
            ("secure", "Define exact security properties, e.g., token expiration, constant-time comparison"),
            ("robust", "Define explicit error handling or recovery behaviors"),
            ("scalable", "Define throughput, concurrency, or resource consumption limits"),
            ("should work", "Formulate an exact input-output contract or mathematical invariant"),
        ];

        for (term, suggestion) in &vague_terms {
            if desc_lower.contains(term) && req.expression.is_none() && req.expected.is_none() {
                diagnostics.push(QualityDiagnostic {
                    code: "SG-SPEC-004".to_string(),
                    requirement_id: req.id.clone(),
                    message: format!("Requirement description contains vague subjective term '{}' without an executable specification", term),
                    suggestion: Some(suggestion.to_string()),
                    is_error: false, // quality warning, not blocker
                });
            }
        }
    }

    fn detect_tautology(req_id: &str, expr: &str) -> Option<QualityDiagnostic> {
        let parts: Vec<&str> = expr.split("==").map(|s| s.trim()).collect();
        if parts.len() == 2 && parts[0] == parts[1] {
            return Some(QualityDiagnostic {
                code: "SG-SPEC-005".to_string(),
                requirement_id: req_id.to_string(),
                message: format!("Tautological property detected: '{} == {}'", parts[0], parts[1]),
                suggestion: Some("Properties must assert meaningful relationships across states or against an invariant, never self-equality".to_string()),
                is_error: true,
            });
        }

        // Detect simple constant tautologies
        if expr.trim() == "true == true" || expr.trim() == "1 == 1" {
            return Some(QualityDiagnostic {
                code: "SG-SPEC-005".to_string(),
                requirement_id: req_id.to_string(),
                message: format!("Tautological property detected in expression: '{}'", expr),
                suggestion: Some(
                    "Replace tautology with an assertion that can fail under invalid inputs"
                        .to_string(),
                ),
                is_error: true,
            });
        }

        None
    }
}

/// Identifies conflicting requirements within the same specification.
pub struct ContradictionDetector;

impl ContradictionDetector {
    pub fn detect(spec: &Specification) -> Vec<QualityDiagnostic> {
        let mut diags = Vec::new();

        // Detect account enumeration vs status code conflicts
        // e.g. one requirement says "reveal no info" (all 202) while another expects 404 for missing account
        let mut has_no_enumeration = false;
        let mut has_missing_404 = false;

        for req in &spec.requirements {
            let lower_desc = req.description.to_lowercase();
            let lower_id = req.id.to_lowercase();

            if lower_id.contains("no-enumeration")
                || lower_desc.contains("never reveal")
                || lower_desc.contains("no information about account existence")
            {
                has_no_enumeration = true;
            }

            if lower_id.contains("not-found-404")
                || lower_desc.contains("return 404")
                || lower_desc.contains("unknown email -> 404")
            {
                has_missing_404 = true;
            }

            if let Some(ref exp) = req.expected {
                if let Some(status) = exp.get("status").and_then(|s| s.as_i64()) {
                    if status == 404 && has_no_enumeration {
                        has_missing_404 = true;
                    }
                }
            }
        }

        if has_no_enumeration && has_missing_404 {
            diags.push(QualityDiagnostic {
                code: "SG-SPEC-006".to_string(),
                requirement_id: "spec".to_string(),
                message: "SPEC CONFLICT: 'no-enumeration' requirement is incompatible with returning 404 for non-existent accounts".to_string(),
                suggestion: Some("Align all account lookup endpoints to return uniform 202 status regardless of user existence to avoid account enumeration".to_string()),
                is_error: true,
            });
        }

        diags
    }
}

/// Semantic specification diff representation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RequirementDiff {
    pub id: String,
    pub change_type: String, // "added", "removed", "modified"
    pub old_description: Option<String>,
    pub new_description: Option<String>,
    pub old_expression: Option<String>,
    pub new_expression: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SpecDiff {
    pub old_version: String,
    pub new_version: String,
    pub added: Vec<Requirement>,
    pub removed: Vec<Requirement>,
    pub modified: Vec<RequirementDiff>,
}

impl SpecDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.modified.is_empty()
    }
}

/// Diffs two specifications semantically.
pub struct SpecDiffEngine;

impl SpecDiffEngine {
    pub fn diff(old_spec: &Specification, new_spec: &Specification) -> SpecDiff {
        let mut diff = SpecDiff {
            old_version: old_spec.spec.version.clone(),
            new_version: new_spec.spec.version.clone(),
            added: Vec::new(),
            removed: Vec::new(),
            modified: Vec::new(),
        };

        let old_reqs: HashMap<String, &Requirement> = old_spec
            .requirements
            .iter()
            .map(|r| (r.id.clone(), r))
            .collect();
        let new_reqs: HashMap<String, &Requirement> = new_spec
            .requirements
            .iter()
            .map(|r| (r.id.clone(), r))
            .collect();

        for (id, req) in &new_reqs {
            match old_reqs.get(id) {
                None => diff.added.push((*req).clone()),
                Some(old) => {
                    if *old != *req {
                        diff.modified.push(RequirementDiff {
                            id: id.clone(),
                            change_type: "modified".to_string(),
                            old_description: Some(old.description.clone()),
                            new_description: Some(req.description.clone()),
                            old_expression: old.expression.clone(),
                            new_expression: req.expression.clone(),
                        });
                    }
                }
            }
        }

        for (id, req) in &old_reqs {
            if !new_reqs.contains_key(id) {
                diff.removed.push((*req).clone());
            }
        }

        diff
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use specgate_core::{RequirementType, Severity, SpecMetadata};

    #[test]
    fn test_tautology_detection() {
        let req = Requirement {
            id: "bad-idempotency".to_string(),
            req_type: RequirementType::Property,
            description: "A is equal to A".to_string(),
            expression: Some("x == x".to_string()),
            target: None,
            input: None,
            expected: None,
            severity: Severity::High,
            dependencies: vec![],
        };

        let mut diags = Vec::new();
        QualityAnalyzer::analyze_requirement(&req, &mut diags);
        assert!(diags.iter().any(|d| d.code == "SG-SPEC-005"));
    }

    #[test]
    fn test_vague_requirement_warning() {
        let req = Requirement {
            id: "perf-check".to_string(),
            req_type: RequirementType::PerformanceConstraint,
            description: "System should be fast and scalable".to_string(),
            expression: None,
            target: None,
            input: None,
            expected: None,
            severity: Severity::Medium,
            dependencies: vec![],
        };

        let mut diags = Vec::new();
        QualityAnalyzer::analyze_requirement(&req, &mut diags);
        assert!(diags.iter().any(|d| d.code == "SG-SPEC-004"));
    }

    #[test]
    fn test_spec_diff() {
        let mut spec1 = Specification {
            spec: SpecMetadata {
                id: "p".to_string(),
                version: "1".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        spec1.requirements.push(Requirement {
            id: "r1".to_string(),
            req_type: RequirementType::Invariant,
            description: "req 1".to_string(),
            expression: Some("x > 0".to_string()),
            target: None,
            input: None,
            expected: None,
            severity: Severity::High,
            dependencies: vec![],
        });

        let mut spec2 = spec1.clone();
        spec2.spec.version = "2".to_string();
        spec2.requirements[0].expression = Some("x >= 0".to_string());
        spec2.requirements.push(Requirement {
            id: "r2".to_string(),
            req_type: RequirementType::Property,
            description: "req 2".to_string(),
            expression: Some("y == 1".to_string()),
            target: None,
            input: None,
            expected: None,
            severity: Severity::Medium,
            dependencies: vec![],
        });

        let diff = SpecDiffEngine::diff(&spec1, &spec2);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.removed.len(), 0);
    }
}
