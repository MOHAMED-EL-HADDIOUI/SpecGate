//! Git diff parser, AST change analysis, and requirement-to-code traceability mapper.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use specgate_core::Specification;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GitError {
    #[error("Failed to execute git command: {0}")]
    Command(String),
    #[error("Failed to parse diff: {0}")]
    DiffParse(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

/// A parsed hunk from a unified diff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffHunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<String>,
}

/// Information about a modified file in the diff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChangedFile {
    pub path: String,
    pub additions: usize,
    pub deletions: usize,
    pub modified_functions: Vec<String>,
    pub is_security_sensitive: bool,
    pub hunks: Vec<DiffHunk>,
}

/// Analysis report of git changes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct DiffReport {
    pub base_commit: Option<String>,
    pub head_commit: Option<String>,
    pub files: Vec<ChangedFile>,
    pub total_additions: usize,
    pub total_deletions: usize,
    pub is_security_sensitive: bool,
}

impl DiffReport {
    pub fn affected_paths(&self) -> Vec<String> {
        self.files.iter().map(|f| f.path.clone()).collect()
    }
}

/// Traceability link between a specification requirement and source code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RequirementTrace {
    pub requirement_id: String,
    pub target_paths: Vec<String>,
    pub changed_functions: Vec<String>,
    pub directly_affected: bool,
}

/// Full specification-to-code traceability matrix.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct TraceabilityMatrix {
    pub links: Vec<RequirementTrace>,
}

pub struct GitDiffAnalyzer;

impl GitDiffAnalyzer {
    /// Parse standard unified diff text into a structured DiffReport.
    pub fn parse_unified_diff(diff_text: &str) -> Result<DiffReport, GitError> {
        let mut report = DiffReport::default();
        let mut current_file: Option<ChangedFile> = None;

        let hunk_header_re =
            Regex::new(r"^@@\s*-(\d+)(?:,(\d+))?\s*\+(\d+)(?:,(\d+))?\s*@@(.*)$").unwrap();
        let func_decl_re = Regex::new(r"^\s*(?:def|async\s+def|function|async\s+function|fn|pub\s+fn|class)\s+([a-zA-Z0-9_]+)").unwrap();

        for line in diff_text.lines() {
            if line.starts_with("diff --git") {
                if let Some(file) = current_file.take() {
                    report.total_additions += file.additions;
                    report.total_deletions += file.deletions;
                    if file.is_security_sensitive {
                        report.is_security_sensitive = true;
                    }
                    report.files.push(file);
                }

                // diff --git a/src/auth.py b/src/auth.py
                let parts: Vec<&str> = line.split_whitespace().collect();
                let path = if parts.len() >= 4 {
                    parts[3].trim_start_matches("b/").to_string()
                } else {
                    "unknown".to_string()
                };

                let is_sec = Self::is_security_sensitive_path(&path);
                current_file = Some(ChangedFile {
                    path,
                    additions: 0,
                    deletions: 0,
                    modified_functions: Vec::new(),
                    is_security_sensitive: is_sec,
                    hunks: Vec::new(),
                });
            } else if let Some(ref mut file) = current_file {
                if line.starts_with("+++") || line.starts_with("---") {
                    continue;
                } else if let Some(caps) = hunk_header_re.captures(line) {
                    let old_start = caps.get(1).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                    let old_lines = caps.get(2).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                    let new_start = caps.get(3).map_or(1, |m| m.as_str().parse().unwrap_or(1));
                    let new_lines = caps.get(4).map_or(1, |m| m.as_str().parse().unwrap_or(1));

                    // Check for trailing function name in @@ hunk header
                    if let Some(trailing) = caps.get(5) {
                        let header_fn = trailing.as_str().trim();
                        if !header_fn.is_empty() {
                            file.modified_functions.push(header_fn.to_string());
                        }
                    }

                    file.hunks.push(DiffHunk {
                        old_start,
                        old_lines,
                        new_start,
                        new_lines,
                        lines: Vec::new(),
                    });
                } else if line.starts_with('+') && !line.starts_with("+++") {
                    file.additions += 1;
                    let code_line = &line[1..];
                    if let Some(caps) = func_decl_re.captures(code_line) {
                        if let Some(fn_name) = caps.get(1) {
                            file.modified_functions.push(fn_name.as_str().to_string());
                        }
                    }
                    if Self::is_security_sensitive_content(code_line) {
                        file.is_security_sensitive = true;
                    }
                    if let Some(hunk) = file.hunks.last_mut() {
                        hunk.lines.push(line.to_string());
                    }
                } else if line.starts_with('-') && !line.starts_with("---") {
                    file.deletions += 1;
                    if let Some(hunk) = file.hunks.last_mut() {
                        hunk.lines.push(line.to_string());
                    }
                }
            }
        }

        if let Some(file) = current_file {
            report.total_additions += file.additions;
            report.total_deletions += file.deletions;
            if file.is_security_sensitive {
                report.is_security_sensitive = true;
            }
            report.files.push(file);
        }

        Ok(report)
    }

    fn is_security_sensitive_path(path: &str) -> bool {
        let p = path.to_lowercase();
        p.contains("auth")
            || p.contains("token")
            || p.contains("crypto")
            || p.contains("secret")
            || p.contains("password")
            || p.contains("security")
            || p.contains("session")
            || p.contains("permission")
            || p.contains("rbac")
    }

    fn is_security_sensitive_content(content: &str) -> bool {
        let c = content.to_lowercase();
        c.contains("jwt")
            || c.contains("hash")
            || c.contains("bcrypt")
            || c.contains("salt")
            || c.contains("secret")
            || c.contains("token")
            || c.contains("authorization")
            || c.contains("authenticate")
            || c.contains("rate_limit")
            || c.contains("sanitize")
            || c.contains("cursor.execute")
    }
}

pub struct TraceabilityEngine;

impl TraceabilityEngine {
    /// Builds traceability between spec requirements and modified code diffs.
    pub fn correlate(spec: &Specification, diff: &DiffReport) -> TraceabilityMatrix {
        let mut links = Vec::new();
        let changed_paths = diff.affected_paths();

        for req in &spec.requirements {
            let req_target = req
                .target
                .as_ref()
                .cloned()
                .or_else(|| spec.target.paths.first().cloned());
            let mut matched_paths = Vec::new();
            let mut matched_funcs = Vec::new();
            let mut directly_affected = false;

            if let Some(ref target) = req_target {
                for file in &diff.files {
                    if file.path.contains(target) || target.contains(&file.path) {
                        directly_affected = true;
                        matched_paths.push(file.path.clone());
                        matched_funcs.extend(file.modified_functions.clone());
                    }
                }
            } else if !changed_paths.is_empty() {
                // If spec has no explicit target, link all changed files in target directory
                directly_affected = true;
                matched_paths = changed_paths.clone();
            }

            links.push(RequirementTrace {
                requirement_id: req.id.clone(),
                target_paths: matched_paths,
                changed_functions: matched_funcs,
                directly_affected,
            });
        }

        TraceabilityMatrix { links }
    }
}

/// Helper to compute hash of directory tree.
pub fn compute_source_hash<P: AsRef<Path>>(root: P) -> Result<String, GitError> {
    let mut hasher = Sha256::new();
    let root_path = root.as_ref();
    if !root_path.exists() {
        return Ok("0000000000000000000000000000000000000000000000000000000000000000".to_string());
    }

    fn walk_dir(dir: &Path, hasher: &mut Sha256) -> std::io::Result<()> {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut sorted_entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            sorted_entries.sort_by_key(|e| e.path());

            for entry in sorted_entries {
                let path = entry.path();
                let file_name = entry.file_name().to_string_lossy().to_string();

                if file_name.starts_with('.')
                    || file_name == "target"
                    || file_name == "node_modules"
                    || file_name == "__pycache__"
                {
                    continue;
                }

                if path.is_dir() {
                    walk_dir(&path, hasher)?;
                } else if path.is_file() {
                    hasher.update(file_name.as_bytes());
                    if let Ok(content) = std::fs::read(&path) {
                        hasher.update(&content);
                    }
                }
            }
        }
        Ok(())
    }

    walk_dir(root_path, &mut hasher)?;
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_diff() {
        let diff = r#"diff --git a/src/auth/reset.py b/src/auth/reset.py
index e69de29..b1b2b3b 100644
--- a/src/auth/reset.py
+++ b/src/auth/reset.py
@@ -10,4 +10,6 @@ def validate_token(token):
+def reset_password(token, new_password):
+    # Token expiration check
+    if token.is_expired():
+        return False
"#;
        let report = GitDiffAnalyzer::parse_unified_diff(diff).expect("Failed to parse diff");
        assert_eq!(report.files.len(), 1);
        assert_eq!(report.files[0].path, "src/auth/reset.py");
        assert!(report.files[0].is_security_sensitive);
        assert!(report.files[0]
            .modified_functions
            .contains(&"reset_password".to_string()));
    }
}
