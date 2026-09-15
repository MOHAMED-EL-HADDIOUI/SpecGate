//! Specification parser for YAML and JSON with diagnostic line/column error reporting and expression validation.

use specgate_core::Specification;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("Failed to read specification file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("YAML parse error at line {line}, col {col}: {message}")]
    Yaml {
        line: usize,
        col: usize,
        message: String,
    },
    #[error("JSON parse error at line {line}, col {col}: {message}")]
    Json {
        line: usize,
        col: usize,
        message: String,
    },
    #[error("Invalid expression syntax in requirement '{req_id}': '{expression}'")]
    ExpressionSyntax { req_id: String, expression: String },
}

pub struct SpecParser;

impl SpecParser {
    /// Parse specification from a file path (supporting .yaml, .yml, and .json).
    pub fn parse_file<P: AsRef<Path>>(path: P) -> Result<Specification, ParseError> {
        let path_ref = path.as_ref();
        let content = std::fs::read_to_string(path_ref).map_err(|e| ParseError::Io {
            path: path_ref.display().to_string(),
            source: e,
        })?;

        let ext = path_ref.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext == "json" {
            Self::parse_json(&content)
        } else {
            Self::parse_yaml(&content)
        }
    }

    /// Parse YAML specification string.
    pub fn parse_yaml(content: &str) -> Result<Specification, ParseError> {
        serde_yaml::from_str::<Specification>(content).map_err(|e| {
            let (line, col) = e
                .location()
                .map(|loc| (loc.line(), loc.column()))
                .unwrap_or((1, 1));
            ParseError::Yaml {
                line,
                col,
                message: e.to_string(),
            }
        })
    }

    /// Parse JSON specification string.
    pub fn parse_json(content: &str) -> Result<Specification, ParseError> {
        serde_json::from_str::<Specification>(content).map_err(|e| ParseError::Json {
            line: e.line(),
            col: e.column(),
            message: e.to_string(),
        })
    }

    /// Validates the syntactic structure of an executable expression.
    pub fn validate_expression_syntax(req_id: &str, expr: &str) -> Result<(), ParseError> {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return Err(ParseError::ExpressionSyntax {
                req_id: req_id.to_string(),
                expression: expr.to_string(),
            });
        }

        // Basic balanced delimiters check
        let mut paren_count = 0;
        let mut bracket_count = 0;
        let mut brace_count = 0;

        for ch in trimmed.chars() {
            match ch {
                '(' => paren_count += 1,
                ')' => {
                    paren_count -= 1;
                    if paren_count < 0 {
                        return Err(ParseError::ExpressionSyntax {
                            req_id: req_id.to_string(),
                            expression: expr.to_string(),
                        });
                    }
                }
                '[' => bracket_count += 1,
                ']' => {
                    bracket_count -= 1;
                    if bracket_count < 0 {
                        return Err(ParseError::ExpressionSyntax {
                            req_id: req_id.to_string(),
                            expression: expr.to_string(),
                        });
                    }
                }
                '{' => brace_count += 1,
                '}' => {
                    brace_count -= 1;
                    if brace_count < 0 {
                        return Err(ParseError::ExpressionSyntax {
                            req_id: req_id.to_string(),
                            expression: expr.to_string(),
                        });
                    }
                }
                _ => {}
            }
        }

        if paren_count != 0 || bracket_count != 0 || brace_count != 0 {
            return Err(ParseError::ExpressionSyntax {
                req_id: req_id.to_string(),
                expression: expr.to_string(),
            });
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_yaml() {
        let yaml = r#"
version: "1"
spec:
  id: transfer
  version: "1"
target:
  repository: .
  paths:
    - src/transfer.py
requirements:
  - id: positive-amount
    type: invariant
    expression: "amount > 0"
  - id: single-use
    type: property
    description: "token can only be consumed once"
"#;
        let spec = SpecParser::parse_yaml(yaml).expect("Failed to parse valid YAML");
        assert_eq!(spec.spec.id, "transfer");
        assert_eq!(spec.requirements.len(), 2);
    }

    #[test]
    fn test_expression_syntax_check() {
        assert!(SpecParser::validate_expression_syntax("test1", "amount > 0").is_ok());
        assert!(SpecParser::validate_expression_syntax("test2", "f(x) == f(x)").is_ok());
        assert!(SpecParser::validate_expression_syntax("test3", "((a + b) > 0").is_err());
    }
}
