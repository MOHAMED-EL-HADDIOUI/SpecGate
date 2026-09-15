//! Adversarial verification engine designed to aggressively attack specifications and uncover counterexamples.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use specgate_core::{Specification, StateMachineSpec};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AdversarialError {
    #[error("Adversarial generator error: {0}")]
    Generation(String),
}

/// Category of adversarial attack vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttackVector {
    AccountEnumeration,
    TokenReplay,
    TokenExpirationBoundary,
    IllegalStateTransition,
    BoundaryFuzz,
    InjectionPayload,
    RateLimitStress,
}

/// Executable adversarial attack scenario.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdversarialAttack {
    pub id: String,
    pub target_requirement: String,
    pub vector: AttackVector,
    pub description: String,
    pub steps: Vec<AttackStep>,
}

/// Single step within an adversarial attack sequence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttackStep {
    pub action: String,
    pub payload: serde_json::Value,
    pub expected_assertion: String,
}

pub struct AdversarialEngine;

impl AdversarialEngine {
    /// Generates targeted adversarial scenarios targeting requirements, state machines, and contracts.
    pub fn generate_attacks(spec: &Specification, seed: u64) -> Vec<AdversarialAttack> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut attacks = Vec::new();

        for req in &spec.requirements {
            let id_lower = req.id.to_lowercase();
            let desc_lower = req.description.to_lowercase();

            // 1. Account enumeration protection attack
            if id_lower.contains("enumeration")
                || desc_lower.contains("enumeration")
                || desc_lower.contains("never reveal")
            {
                attacks.push(AdversarialAttack {
                    id: format!("adv-enum-{}", req.id),
                    target_requirement: req.id.clone(),
                    vector: AttackVector::AccountEnumeration,
                    description: "Differential probe contrasting existing email response with non-existent email response".to_string(),
                    steps: vec![
                        AttackStep {
                            action: "POST /reset".to_string(),
                            payload: json!({ "email": "alice@existing-user.com" }),
                            expected_assertion: "status == 202".to_string(),
                        },
                        AttackStep {
                            action: "POST /reset".to_string(),
                            payload: json!({ "email": "ghost_unknown_user_9999@nowhere.org" }),
                            expected_assertion: "status == 202".to_string(),
                        },
                    ],
                });
            }

            // 2. Token single-use replay attack
            if id_lower.contains("single-use")
                || id_lower.contains("replay")
                || desc_lower.contains("consumed once")
                || desc_lower.contains("only once")
            {
                attacks.push(AdversarialAttack {
                    id: format!("adv-replay-{}", req.id),
                    target_requirement: req.id.clone(),
                    vector: AttackVector::TokenReplay,
                    description: "Replay attack attempting multiple concurrent or sequential consumptions of the same reset token".to_string(),
                    steps: vec![
                        AttackStep {
                            action: "POST /reset/confirm".to_string(),
                            payload: json!({ "token": "tok_valid_test_token_123", "new_password": "ValidP@ssword123!" }),
                            expected_assertion: "status == 200".to_string(),
                        },
                        AttackStep {
                            action: "POST /reset/confirm".to_string(),
                            payload: json!({ "token": "tok_valid_test_token_123", "new_password": "ValidP@ssword123!" }),
                            expected_assertion: "status == 400 || status == 401".to_string(),
                        },
                    ],
                });
            }

            // 3. Token expiration boundary attack
            if id_lower.contains("expiration")
                || id_lower.contains("expire")
                || desc_lower.contains("expire")
            {
                attacks.push(AdversarialAttack {
                    id: format!("adv-expire-{}", req.id),
                    target_requirement: req.id.clone(),
                    vector: AttackVector::TokenExpirationBoundary,
                    description: "Boundary attack verifying token fails immediately at expiration boundary (T = 15m + 1s)".to_string(),
                    steps: vec![
                        AttackStep {
                            action: "POST /reset/confirm".to_string(),
                            payload: json!({ "token": "tok_expired_boundary_901s", "age_seconds": 901 }),
                            expected_assertion: "status == 400 || status == 401".to_string(),
                        },
                    ],
                });
            }

            // 4. Rate limiting stress attack
            if id_lower.contains("rate-limit") || desc_lower.contains("rate limit") {
                attacks.push(AdversarialAttack {
                    id: format!("adv-ratelimit-{}", req.id),
                    target_requirement: req.id.clone(),
                    vector: AttackVector::RateLimitStress,
                    description:
                        "Rapid burst attack exceeding request limits to verify HTTP 429 response"
                            .to_string(),
                    steps: vec![AttackStep {
                        action: "BURST POST /reset 10x".to_string(),
                        payload: json!({ "ip": "192.168.1.50", "count": 10 }),
                        expected_assertion: "status == 429".to_string(),
                    }],
                });
            }

            // 5. Illegal state-transition attack from requirement text
            if id_lower.contains("transition")
                || id_lower.contains("state")
                || id_lower.contains("cancel")
                || desc_lower.contains("transition")
                || desc_lower.contains("state machine")
                || desc_lower.contains("illegal")
                || (desc_lower.contains("cancel") && desc_lower.contains("paid"))
                || desc_lower.contains("refund")
            {
                attacks.push(AdversarialAttack {
                    id: format!("adv-statemachine-{}", req.id),
                    target_requirement: req.id.clone(),
                    vector: AttackVector::IllegalStateTransition,
                    description: "Attempt forbidden state transition guarded by the requirement"
                        .to_string(),
                    steps: vec![AttackStep {
                        action: "TRANSITION paid -> cancelled".to_string(),
                        payload: json!({ "from": "paid", "to": "cancelled" }),
                        expected_assertion: "TRANSITION_REJECTED".to_string(),
                    }],
                });
            }

            // 6. Numerical / boundary fuzzing
            if let Some(ref expr) = req.expression {
                if expr.contains('>')
                    || expr.contains('<')
                    || expr.contains("==")
                    || expr.contains("!=")
                    || expr.contains('!')
                {
                    let boundary_candidates = [
                        json!(0),
                        json!(-1),
                        json!(i64::MAX),
                        json!(i64::MIN),
                        json!(-100),
                    ];
                    let chosen =
                        boundary_candidates[rng.gen_range(0..boundary_candidates.len())].clone();
                    attacks.push(AdversarialAttack {
                        id: format!("adv-bound-{}-{}", req.id, rng.gen::<u16>()),
                        target_requirement: req.id.clone(),
                        vector: AttackVector::BoundaryFuzz,
                        description: format!(
                            "Boundary attack targeting invariant expression '{}'",
                            expr
                        ),
                        steps: vec![AttackStep {
                            action: "EVALUATE_BOUNDARY".to_string(),
                            payload: chosen,
                            expected_assertion: expr.clone(),
                        }],
                    });
                }
            }
        }

        // 7. State Machine Illegal Transition Attacks
        if let Some(ref sm) = spec.state_machine {
            attacks.extend(Self::generate_state_machine_attacks(sm));
        }

        attacks
    }

    fn generate_state_machine_attacks(sm: &StateMachineSpec) -> Vec<AdversarialAttack> {
        let mut sm_attacks = Vec::new();

        // For each pair of states (S1, S2), check if S1 -> S2 is NOT allowed.
        for from_state in &sm.states {
            let allowed_transitions = sm.transitions.get(from_state).cloned().unwrap_or_default();
            for to_state in &sm.states {
                if from_state == to_state {
                    continue;
                }
                let is_allowed = allowed_transitions.iter().any(|t| t.contains(to_state));
                if !is_allowed {
                    sm_attacks.push(AdversarialAttack {
                        id: format!("adv-sm-{}-to-{}", from_state, to_state),
                        target_requirement: "state-machine".to_string(),
                        vector: AttackVector::IllegalStateTransition,
                        description: format!(
                            "Attempt illegal state transition: '{}' -> '{}'",
                            from_state, to_state
                        ),
                        steps: vec![AttackStep {
                            action: format!("TRANSITION {} -> {}", from_state, to_state),
                            payload: json!({ "from": from_state, "to": to_state }),
                            expected_assertion: "TRANSITION_REJECTED".to_string(),
                        }],
                    });
                }
            }
        }

        sm_attacks
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use specgate_core::{Requirement, RequirementType, SpecMetadata};

    #[test]
    fn test_generate_account_enumeration_attack() {
        let spec = Specification {
            version: "1".to_string(),
            spec: SpecMetadata {
                id: "auth".to_string(),
                version: "1".to_string(),
                ..Default::default()
            },
            requirements: vec![Requirement {
                id: "no-enumeration".to_string(),
                req_type: RequirementType::Invariant,
                description: "Reset requests reveal no information about account existence"
                    .to_string(),
                expression: None,
                target: None,
                input: None,
                expected: None,
                severity: Default::default(),
                dependencies: vec![],
            }],
            ..Default::default()
        };

        let attacks = AdversarialEngine::generate_attacks(&spec, 12345);
        assert!(!attacks.is_empty());
        assert_eq!(attacks[0].vector, AttackVector::AccountEnumeration);
        assert_eq!(attacks[0].steps.len(), 2);
    }
}
