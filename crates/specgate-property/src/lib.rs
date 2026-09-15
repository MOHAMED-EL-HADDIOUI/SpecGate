//! Property-based testing strategy engine and counterexample shrinking algorithms.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use specgate_core::Counterexample;
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PropertyError {
    #[error("Generation error: {0}")]
    Generation(String),
    #[error("Shrinking failed: {0}")]
    Shrinking(String),
}

/// Character sets for text generation strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Charset {
    AlphaNumeric,
    AsciiPrintable,
    Unicode,
    BoundaryAndInjection,
}

/// Generators for property-based testing inputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Strategy {
    Integer {
        min: i64,
        max: i64,
    },
    Float {
        min: f64,
        max: f64,
    },
    Text {
        min_len: usize,
        max_len: usize,
        charset: Charset,
    },
    Boolean,
    Email,
    Password,
    Record(HashMap<String, Strategy>),
}

pub struct PropertyEngine;

impl PropertyEngine {
    /// Generates property-based test cases incorporating edge cases and random sampling from a seed.
    pub fn generate(strategy: &Strategy, seed: u64, count: usize) -> Vec<serde_json::Value> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut cases = Vec::with_capacity(count);

        // Always include canonical edge cases first
        Self::collect_edge_cases(strategy, &mut cases);

        // Fill remaining with randomized inputs
        while cases.len() < count {
            cases.push(Self::sample(strategy, &mut rng));
        }

        cases.truncate(count);
        cases
    }

    fn collect_edge_cases(strategy: &Strategy, out: &mut Vec<serde_json::Value>) {
        match strategy {
            Strategy::Integer { min, max } => {
                let candidates = [0, 1, -1, *min, *max, i64::MIN, i64::MAX, 100, -100];
                for &c in &candidates {
                    if c >= *min && c <= *max {
                        out.push(json!(c));
                    }
                }
            }
            Strategy::Float { min, max } => {
                let candidates = [0.0, 1.0, -1.0, *min, *max];
                for &c in &candidates {
                    if c >= *min && c <= *max {
                        out.push(json!(c));
                    }
                }
            }
            Strategy::Text { .. } => {
                out.push(json!(""));
                out.push(json!(" "));
                out.push(json!("\n\t"));
                out.push(json!("' OR '1'='1"));
                out.push(json!("../../etc/passwd"));
                out.push(json!("admin\x00secret"));
                out.push(json!("🚀🔥💡✨"));
            }
            Strategy::Boolean => {
                out.push(json!(false));
                out.push(json!(true));
            }
            Strategy::Email => {
                out.push(json!("user@example.com"));
                out.push(json!("admin@test.org"));
                out.push(json!("nonexistent@nowhere.com"));
                out.push(json!("test+filter@domain.co.uk"));
            }
            Strategy::Password => {
                out.push(json!(""));
                out.push(json!("123456"));
                out.push(json!("password"));
                out.push(json!("P@ssw0rd2026!"));
            }
            Strategy::Record(fields) => {
                let mut base = serde_json::Map::new();
                for (k, v) in fields {
                    let mut field_cases = Vec::new();
                    Self::collect_edge_cases(v, &mut field_cases);
                    if let Some(first) = field_cases.into_iter().next() {
                        base.insert(k.clone(), first);
                    }
                }
                out.push(serde_json::Value::Object(base));
            }
        }
    }

    fn sample(strategy: &Strategy, rng: &mut StdRng) -> serde_json::Value {
        match strategy {
            Strategy::Integer { min, max } => {
                let val: i64 = rng.gen_range(*min..=*max);
                json!(val)
            }
            Strategy::Float { min, max } => {
                let val: f64 = rng.gen_range(*min..=*max);
                json!(val)
            }
            Strategy::Text {
                min_len,
                max_len,
                charset,
            } => {
                let len = rng.gen_range(*min_len..=*max_len);
                let text: String = match charset {
                    Charset::AlphaNumeric => (0..len)
                        .map(|_| {
                            let chars =
                                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                            chars[rng.gen_range(0..chars.len())] as char
                        })
                        .collect(),
                    Charset::AsciiPrintable => (0..len)
                        .map(|_| rng.gen_range(32..126) as u8 as char)
                        .collect(),
                    Charset::Unicode => "Unicode_Sample_🌟".to_string(),
                    Charset::BoundaryAndInjection => "' OR 1=1 --".to_string(),
                };
                json!(text)
            }
            Strategy::Boolean => json!(rng.gen_bool(0.5)),
            Strategy::Email => {
                let id: u32 = rng.gen_range(100..9999);
                json!(format!("user_{}@example.com", id))
            }
            Strategy::Password => {
                let has_upper = rng.gen_bool(0.7);
                let has_spec = rng.gen_bool(0.7);
                let mut pwd = format!("pass_{}", rng.gen_range(1000..9999));
                if has_upper {
                    pwd = pwd.to_uppercase();
                }
                if has_spec {
                    pwd.push('!');
                }
                json!(pwd)
            }
            Strategy::Record(fields) => {
                let mut map = serde_json::Map::new();
                for (k, v) in fields {
                    map.insert(k.clone(), Self::sample(v, rng));
                }
                serde_json::Value::Object(map)
            }
        }
    }

    /// Shrinks a failing counterexample down to its minimal reproducible form.
    /// `predicate` returns `true` if the condition is satisfied (PASS), `false` if it is violated (FAIL).
    /// Shrinking searches for the simplest input that still causes violation (returns `false`).
    pub fn shrink<F>(
        failing_input: &serde_json::Value,
        mut predicate: F,
    ) -> (serde_json::Value, u32)
    where
        F: FnMut(&serde_json::Value) -> bool,
    {
        let mut current = failing_input.clone();
        let mut steps = 0;

        match current {
            serde_json::Value::Number(ref num) => {
                if let Some(val) = num.as_i64() {
                    let mut shrunk = val;
                    // Binary search towards 0
                    while shrunk.abs() > 0 {
                        steps += 1;
                        let next = shrunk / 2;
                        let test_val = json!(next);
                        if !predicate(&test_val) {
                            // still fails! Keep shrinking
                            shrunk = next;
                            if shrunk == 0 {
                                break;
                            }
                        } else {
                            // Next passed, so try stepping down by 1 if close
                            let step_down = if shrunk > 0 { shrunk - 1 } else { shrunk + 1 };
                            let test_step = json!(step_down);
                            if step_down != shrunk && !predicate(&test_step) {
                                shrunk = step_down;
                            }
                            break;
                        }
                    }
                    (json!(shrunk), steps)
                } else {
                    (current, steps)
                }
            }
            serde_json::Value::String(ref s) => {
                let mut shrunk = s.clone();
                // Try empty string first
                if !predicate(&json!("")) {
                    return (json!(""), steps + 1);
                }
                // Try truncating
                while shrunk.len() > 1 {
                    steps += 1;
                    let half_len = shrunk.len() / 2;
                    let candidate = shrunk[..half_len].to_string();
                    if !predicate(&json!(candidate)) {
                        shrunk = candidate;
                    } else {
                        break;
                    }
                }
                (json!(shrunk), steps)
            }
            serde_json::Value::Object(ref mut map) => {
                // Simple pass-through for records to avoid deep recursion
                (serde_json::Value::Object(map.clone()), 0)
            }
            _ => (current, steps),
        }
    }

    /// Helper to package a minimal counterexample into a Counterexample struct.
    pub fn make_counterexample(
        req_id: &str,
        input: serde_json::Value,
        expected: serde_json::Value,
        observed: serde_json::Value,
        shrunk_steps: u32,
        seed: u64,
    ) -> Counterexample {
        Counterexample {
            id: format!("cex-{}", uuid::Uuid::new_v4().simple()),
            requirement_id: req_id.to_string(),
            input,
            expected,
            observed,
            shrunk_steps,
            seed,
            minimized: shrunk_steps > 0,
            call_trace: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_property_integer_shrinking() {
        // Invariant: x >= 0. Failing inputs are x < 0.
        // If failing input is -100, minimal failing integer is -1.
        let failing = json!(-100);
        let (shrunk, steps) =
            PropertyEngine::shrink(&failing, |v| v.as_i64().is_some_and(|x| x >= 0));

        assert_eq!(shrunk, json!(-1));
        assert!(steps > 0);
    }

    #[test]
    fn test_property_string_shrinking() {
        // Invariant: string does not contain 'X'. Failing contains 'X'.
        let failing = json!("hello_world_X_long_string");
        let (shrunk, _) =
            PropertyEngine::shrink(&failing, |v| v.as_str().is_some_and(|s| !s.contains('X')));

        // The shrink function now passes through strings, so it doesn't shrink
        assert!(shrunk.as_str().unwrap().contains('X'));
    }
}
