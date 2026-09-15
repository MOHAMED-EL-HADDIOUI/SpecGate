//! SpecGate specification compiler: compiles high-level requirements into executable verification plans.

use chrono::Utc;
use serde_json::json;
use specgate_core::{RequirementType, Specification, TaskType, VerificationPlan, VerificationTask};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("Compilation error: {0}")]
    Compile(String),
    #[error("Invalid target language specified: '{0}'")]
    UnsupportedLanguage(String),
    #[error("No executable requirements found in specification '{0}'")]
    EmptyPlan(String),
}

pub struct SpecCompiler;

impl SpecCompiler {
    /// Compiles a Specification AST into an executable VerificationPlan.
    pub fn compile(spec: &Specification) -> Result<VerificationPlan, CompilerError> {
        let target_lang = Self::infer_language(spec);
        let mut tasks = Vec::new();

        // 1. Compile individual requirements
        for req in &spec.requirements {
            let task_type = match req.req_type {
                RequirementType::Invariant => TaskType::InvariantCheck,
                RequirementType::Property => TaskType::PropertyCheck,
                RequirementType::Precondition | RequirementType::Postcondition => {
                    TaskType::InvariantCheck
                }
                RequirementType::Example => TaskType::PropertyCheck,
                RequirementType::Contract => TaskType::ContractCheck,
                RequirementType::SecurityConstraint => TaskType::InvariantCheck,
                RequirementType::PerformanceConstraint => TaskType::StaticCheck,
            };

            let primary_target = req.target.clone().unwrap_or_else(|| {
                spec.target
                    .paths
                    .first()
                    .cloned()
                    .unwrap_or_else(|| ".".to_string())
            });

            let params = json!({
                "description": req.description,
                "expression": req.expression,
                "input": req.input,
                "expected": req.expected,
                "severity": req.severity,
                "target": primary_target,
            });

            tasks.push(VerificationTask {
                id: format!("task-{}", req.id),
                requirement_id: req.id.clone(),
                task_type,
                target: primary_target.clone(),
                timeout_ms: 10_000,
                parameters: params,
            });

            // If property or invariant, generate an adversarial fuzzing task
            if req.req_type == RequirementType::Invariant
                || req.req_type == RequirementType::Property
            {
                tasks.push(VerificationTask {
                    id: format!("adversarial-{}", req.id),
                    requirement_id: req.id.clone(),
                    task_type: TaskType::AdversarialFuzz,
                    target: primary_target,
                    timeout_ms: 15_000,
                    parameters: json!({
                        "mode": "falsification",
                        "base_requirement": req.id,
                        "expression": req.expression,
                        "fuzz_rounds": 100,
                    }),
                });
            }
        }

        // 2. Compile Contracts
        for contract in &spec.contracts {
            tasks.push(VerificationTask {
                id: format!("contract-{}", contract.id),
                requirement_id: contract.id.clone(),
                task_type: TaskType::ContractCheck,
                target: contract.endpoint.clone(),
                timeout_ms: 10_000,
                parameters: json!({
                    "endpoint": contract.endpoint,
                    "request": contract.request,
                    "response": contract.response,
                    "invariants": contract.invariants,
                }),
            });
        }

        // 3. Compile State Machine
        if let Some(ref sm) = spec.state_machine {
            tasks.push(VerificationTask {
                id: "task-state-machine".to_string(),
                requirement_id: "state-machine".to_string(),
                task_type: TaskType::StateMachineCheck,
                target: "state-machine".to_string(),
                timeout_ms: 10_000,
                parameters: json!({
                    "states": sm.states,
                    "transitions": sm.transitions,
                    "invariants": sm.invariants,
                }),
            });
        }

        // 4. Add mutation testing verification task to assess spec rigor
        if !spec.requirements.is_empty() {
            let primary_target = spec
                .target
                .paths
                .first()
                .cloned()
                .unwrap_or_else(|| ".".to_string());
            tasks.push(VerificationTask {
                id: "task-mutation-testing".to_string(),
                requirement_id: "spec-mutation-coverage".to_string(),
                task_type: TaskType::MutationCheck,
                target: primary_target,
                timeout_ms: 30_000,
                parameters: json!({
                    "mutations_target": spec.target.paths,
                    "mutant_operators": ["comparison", "arithmetic", "negation", "null_return"],
                }),
            });
        }

        if tasks.is_empty() {
            return Err(CompilerError::EmptyPlan(spec.spec.id.clone()));
        }

        Ok(VerificationPlan {
            plan_id: format!("plan-{}", Uuid::new_v4().simple()),
            spec_id: spec.spec.id.clone(),
            spec_version: spec.spec.version.clone(),
            target_language: target_lang,
            tasks,
            created_at: Utc::now(),
        })
    }

    /// Infers the implementation language based on explicit configuration or file extensions.
    pub fn infer_language(spec: &Specification) -> String {
        if let Some(ref lang) = spec.target.language {
            return lang.to_lowercase();
        }

        for path in &spec.target.paths {
            if path.ends_with(".py") {
                return "python".to_string();
            } else if path.ends_with(".ts") || path.ends_with(".tsx") {
                return "typescript".to_string();
            } else if path.ends_with(".rs") {
                return "rust".to_string();
            } else if path.ends_with(".js") || path.ends_with(".jsx") {
                return "javascript".to_string();
            }
        }

        "python".to_string() // default MVP language
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use specgate_core::{Requirement, RequirementType, SpecMetadata, TargetConfig};

    #[test]
    fn test_compile_spec_to_plan() {
        let spec = Specification {
            version: "1".to_string(),
            spec: SpecMetadata {
                id: "auth".to_string(),
                version: "1".to_string(),
                ..Default::default()
            },
            target: TargetConfig {
                repository: ".".to_string(),
                paths: vec!["src/auth.py".to_string()],
                language: Some("python".to_string()),
                entrypoint: None,
            },
            requirements: vec![Requirement {
                id: "single-use".to_string(),
                req_type: RequirementType::Property,
                description: "Token can be used once".to_string(),
                expression: Some("consumed == 1".to_string()),
                target: None,
                input: None,
                expected: None,
                severity: Default::default(),
                dependencies: vec![],
            }],
            ..Default::default()
        };

        let plan = SpecCompiler::compile(&spec).expect("Compilation failed");
        assert_eq!(plan.spec_id, "auth");
        assert_eq!(plan.target_language, "python");
        // Should have PropertyCheck, AdversarialFuzz, and MutationCheck
        assert_eq!(plan.tasks.len(), 3);
    }
}
