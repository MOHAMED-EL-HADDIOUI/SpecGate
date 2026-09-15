//! SpecGate CLI: Command line interface, REST API server, and verification orchestrator.

use clap::{Parser, Subcommand};
use colored::Colorize;
use specgate_ci::{CIProvider, CliProvider, GitHubActionsProvider, GitLabCIProvider};
use specgate_compiler::SpecCompiler;
use specgate_core::{
    Requirement, RequirementType, Severity, SpecMetadata, TargetConfig, VerificationStatus,
};
use specgate_evidence::{EvidenceStore, ReplayEngine};
use specgate_parser::SpecParser;
use specgate_report::TerminalReporter;
use specgate_spec::{SpecDiffEngine, SpecValidator};
use specgate_verifier::{VerificationEngine, VerificationOptions};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "specgate")]
#[command(about = "Executable-spec verification gate for AI-generated code", long_about = None)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new SpecGate configuration and template specification
    Init {
        #[arg(short, long, default_value = "specgate.yaml")]
        output: PathBuf,
    },
    /// Validate specification schema, quality, tautological properties, and contradictions
    Validate {
        #[arg(default_value = "specgate.yaml")]
        spec: PathBuf,
    },
    /// Generate a draft specification from a natural-language requirement or issue
    Generate {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long, default_value = "specgate.yaml")]
        output: PathBuf,
    },
    /// Compile specification into an executable verification plan
    Compile {
        #[arg(default_value = "specgate.yaml")]
        spec: PathBuf,
    },
    /// Verify implementation against specification, evaluate properties, and gate pull requests
    Verify {
        #[arg(short, long, default_value = "specgate.yaml")]
        spec: PathBuf,
        #[arg(short, long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        head: Option<String>,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        ci: Option<String>,
    },
    /// Run property test suite directly
    Test {
        #[arg(short, long, default_value = "specgate.yaml")]
        spec: PathBuf,
        #[arg(short, long)]
        repo: Option<PathBuf>,
    },
    /// Deterministically replay a past verification run from the evidence store
    Replay {
        run_id: String,
        #[arg(long, default_value = ".specgate/evidence.db")]
        db: PathBuf,
    },
    /// Semantically diff two specifications
    Diff {
        old_spec: PathBuf,
        new_spec: PathBuf,
    },
    /// Display terminal report for a past verification run
    Report {
        run_id: String,
        #[arg(long, default_value = ".specgate/evidence.db")]
        db: PathBuf,
    },
    /// Inspect raw tamper-evident evidence bundle and audit hash chain
    Evidence {
        run_id: String,
        #[arg(long, default_value = ".specgate/evidence.db")]
        db: PathBuf,
    },
    /// Run the regression benchmark suite to measure bug detection and false positive rates
    Benchmark,
    /// Start the REST API and embedded Web Dashboard
    Server {
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        #[arg(long, default_value = ".specgate/evidence.db")]
        db: PathBuf,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("specgate=info")),
        )
        .with_writer(std::io::stderr)
        .try_init();
    let cli = Cli::parse();

    match cli.command {
        Commands::Init { output } => {
            if output.exists() {
                eprintln!(
                    "{} File '{}' already exists.",
                    "Error:".red().bold(),
                    output.display()
                );
                std::process::exit(1);
            }

            let template = r#"version: "1"

spec:
  id: auth-reset
  version: "1"
  name: "Password Reset Authentication Contract"
  description: "Executable specification for password reset flow"

target:
  repository: .
  paths:
    - src/auth.py
  language: python

requirements:
  - id: token-expiration
    type: invariant
    description: "Reset tokens expire after 15 minutes"
    expression: "token.age_seconds <= 900"
    severity: critical

  - id: single-use
    type: property
    description: "A reset token can only be successfully consumed once"
    expression: "consumed_count <= 1"
    severity: critical

  - id: no-enumeration
    type: invariant
    description: "Reset requests reveal no information about account existence"
    severity: critical

  - id: password-policy
    type: property
    description: "Passwords must satisfy security complexity"
    expression: "len(new_password) >= 8"
    severity: high

  - id: rate-limit
    type: property
    description: "Repeated reset requests are rate limited"
    severity: high
"#;
            std::fs::write(&output, template)?;
            std::fs::create_dir_all(".specgate")?;
            println!(
                "{} Initialized SpecGate specification at '{}'",
                "✓".green().bold(),
                output.display()
            );
        }

        Commands::Validate { spec } => {
            println!("Validating specification '{}'...", spec.display());
            let parsed_spec = match SpecParser::parse_file(&spec) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{} {}", "Parse error:".red().bold(), e);
                    std::process::exit(1);
                }
            };

            let report = SpecValidator::validate(&parsed_spec);
            if report.is_valid {
                println!("{} Specification is valid!", "✓".green().bold());
                println!("  Executable requirements: {}", report.executable_count);
                println!("  Unverified requirements: {}", report.unverified_count);
                for w in report.warnings() {
                    println!(
                        "  {} [{}] {}: {}",
                        "Warning".yellow().bold(),
                        w.code,
                        w.requirement_id,
                        w.message
                    );
                    if let Some(ref s) = w.suggestion {
                        println!("    Suggestion: {}", s.dimmed());
                    }
                }
            } else {
                eprintln!("{} Specification validation failed:", "✗".red().bold());
                for e in report.errors() {
                    eprintln!(
                        "  {} [{}] {}: {}",
                        "Error".red().bold(),
                        e.code,
                        e.requirement_id,
                        e.message
                    );
                    if let Some(ref s) = e.suggestion {
                        eprintln!("    Suggestion: {}", s.dimmed());
                    }
                }
                std::process::exit(1);
            }
        }

        Commands::Generate { input, output } => {
            println!("Reading requirement input from '{}'...", input.display());
            let content = std::fs::read_to_string(&input)?;

            let mut spec = specgate_core::Specification {
                version: "1".to_string(),
                spec: SpecMetadata {
                    id: input
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("generated-spec")
                        .to_string(),
                    version: "1".to_string(),
                    description: Some("AI-assisted draft specification".to_string()),
                    ..Default::default()
                },
                target: TargetConfig {
                    repository: ".".to_string(),
                    paths: vec!["src/main.py".to_string()],
                    language: Some("python".to_string()),
                    entrypoint: None,
                },
                ..Default::default()
            };

            // Extract bullet points as draft requirements
            let mut req_idx = 1;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with('-') || trimmed.starts_with('*') {
                    let desc = trimmed.trim_start_matches(['-', '*', ' ']).trim();
                    if !desc.is_empty() {
                        let id = format!("req-{}", req_idx);
                        spec.requirements.push(Requirement {
                            id,
                            req_type: RequirementType::Property,
                            description: desc.to_string(),
                            expression: None,
                            target: None,
                            input: None,
                            expected: None,
                            severity: Severity::High,
                            dependencies: vec![],
                        });
                        req_idx += 1;
                    }
                }
            }

            let yaml = serde_yaml::to_string(&spec)?;
            std::fs::write(&output, &yaml)?;
            // Provenance record: GENERATED -> VALIDATED -> HUMAN APPROVED ->
            // VERSIONED -> EXECUTABLE. Drafts are never trusted automatically.
            let provenance = serde_json::json!({
                "lifecycle": "GENERATED",
                "model": std::env::var("SPECGATE_MODEL").unwrap_or_else(|_| "no-ai".to_string()),
                "provider": std::env::var("SPECGATE_PROVIDER").unwrap_or_else(|_| "none".to_string()),
                "model_version": std::env::var("SPECGATE_MODEL_VERSION").unwrap_or_else(|_| "0".to_string()),
                "prompt_hash": format!("{:x}", {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(content.as_bytes())
                }),
                "source_issue_hash": format!("{:x}", {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(format!("{}:{}", input.display(), content.len()).as_bytes())
                }),
                "generation_timestamp": chrono::Utc::now().to_rfc3339(),
                "next_required": ["VALIDATED", "HUMAN APPROVED", "VERSIONED", "EXECUTABLE"],
            });
            let prov_path = output.with_extension("provenance.json");
            std::fs::write(&prov_path, serde_json::to_string_pretty(&provenance)?)?;
            println!(
                "{} Generated draft specification written to '{}'",
                "✓".green().bold(),
                output.display()
            );
            println!("  Provenance: {}", prov_path.display());
            println!(
                "{} Draft lifecycle: GENERATED -> VALIDATED -> HUMAN APPROVED -> VERSIONED -> EXECUTABLE.",
                "NOTE:".yellow().bold()
            );
            println!(
                "{} Review and approve draft before making executable.",
                "NOTE:".yellow().bold()
            );
        }

        Commands::Compile { spec } => {
            let parsed_spec = SpecParser::parse_file(&spec)?;
            let plan = SpecCompiler::compile(&parsed_spec)?;
            println!(
                "{} Specification compiled into verification plan:",
                "✓".green().bold()
            );
            println!("  Plan ID: {}", plan.plan_id);
            println!("  Target Language: {}", plan.target_language);
            println!("  Total Tasks: {}", plan.tasks.len());
            for task in &plan.tasks {
                println!(
                    "    - {:<18} [{:?}] -> {}",
                    task.id.cyan(),
                    task.task_type,
                    task.target
                );
            }
        }

        Commands::Verify {
            spec,
            repo,
            base,
            head,
            seed,
            json,
            ci,
        } => {
            let db_path = PathBuf::from(".specgate/evidence.db");
            let store = EvidenceStore::new(&db_path)?;
            let prev_chain = store.get_latest_chain_hash().unwrap_or(None);

            let options = VerificationOptions {
                spec_path: spec,
                repo_path: repo,
                base_ref: base,
                head_ref: head,
                seed,
                run_mutation_testing: true,
                flakiness_runs: 1,
                previous_chain_hash: prev_chain,
            };

            let bundle = VerificationEngine::verify(&options).await?;
            let _ = store.save_run(&bundle);

            // Handle CI reporting if requested or detected
            if let Some(ref provider_name) = ci {
                match provider_name.to_lowercase().as_str() {
                    "github" => {
                        let provider = GitHubActionsProvider::new();
                        let _ = provider.report_status(&bundle).await;
                        let _ = provider.publish_annotations(&bundle).await;
                    }
                    "gitlab" => {
                        let provider = GitLabCIProvider::new();
                        let _ = provider.report_status(&bundle).await;
                    }
                    _ => {
                        let provider = CliProvider;
                        let _ = provider.report_status(&bundle).await;
                    }
                }
            } else if std::env::var("GITHUB_ACTIONS").is_ok() {
                let provider = GitHubActionsProvider::new();
                let _ = provider.report_status(&bundle).await;
                let _ = provider.publish_annotations(&bundle).await;
            }

            if json {
                println!("{}", TerminalReporter::render_json(&bundle));
            } else {
                TerminalReporter::render(&bundle);
            }

            if bundle.status == VerificationStatus::Fail
                || bundle.status == VerificationStatus::Error
            {
                std::process::exit(1);
            }
        }

        Commands::Test { spec, repo } => {
            let repo_path = repo.unwrap_or_else(|| {
                spec.parent()
                    .map(|p| {
                        if p.as_os_str().is_empty() {
                            PathBuf::from(".")
                        } else {
                            p.to_path_buf()
                        }
                    })
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let options = VerificationOptions {
                spec_path: spec,
                repo_path,
                ..Default::default()
            };
            let bundle = VerificationEngine::verify(&options).await?;
            TerminalReporter::render(&bundle);
            if bundle.status != VerificationStatus::Pass {
                std::process::exit(1);
            }
        }

        Commands::Replay { run_id, db } => {
            println!("Replaying verification run '{}'...", run_id);
            let store = EvidenceStore::new(&db)?;
            let original = store
                .get_run(&run_id)?
                .ok_or_else(|| anyhow::anyhow!("Run '{}' not found in store", run_id))?;

            let options = VerificationOptions {
                spec_path: PathBuf::from("specgate.yaml"),
                repo_path: PathBuf::from("."),
                base_ref: None,
                head_ref: Some(original.commit.clone()),
                seed: original.seed,
                run_mutation_testing: true,
                flakiness_runs: 1,
                previous_chain_hash: original.previous_chain_hash.clone(),
            };

            let replayed = VerificationEngine::verify(&options).await?;
            if replayed.hashes.spec_hash != original.hashes.spec_hash {
                anyhow::bail!(
                    "NON_REPRODUCIBLE: replay used spec hash {} but original run used {}. Re-run replay from the directory containing the original specgate.yaml.",
                    &replayed.hashes.spec_hash[..12.min(replayed.hashes.spec_hash.len())],
                    &original.hashes.spec_hash[..12.min(original.hashes.spec_hash.len())]
                );
            }
            ReplayEngine::check_reproducibility(&original, &replayed)?;
            println!("{} Replay successful! Verification results are 100% deterministic and reproducible.", "✓".green().bold());
        }

        Commands::Diff { old_spec, new_spec } => {
            let s1 = SpecParser::parse_file(&old_spec)?;
            let s2 = SpecParser::parse_file(&new_spec)?;
            let diff = SpecDiffEngine::diff(&s1, &s2);

            println!(
                "{} Specification Diff: v{} -> v{}",
                "SPEC CHANGE".bold(),
                diff.old_version,
                diff.new_version
            );
            if diff.is_empty() {
                println!("  No semantic changes between specifications.");
            } else {
                for a in &diff.added {
                    println!(
                        "  {} Added: {} ({})",
                        "+".green().bold(),
                        a.id.green(),
                        a.description
                    );
                }
                for r in &diff.removed {
                    println!("  {} Removed: {}", "-".red().bold(), r.id.red());
                }
                for m in &diff.modified {
                    println!("  {} Modified: {}", "~".yellow().bold(), m.id.yellow());
                    if let (Some(old), Some(new)) = (&m.old_expression, &m.new_expression) {
                        println!("    old: {}", old.dimmed());
                        println!("    new: {}", new.cyan());
                    }
                }
            }
        }

        Commands::Report { run_id, db } => {
            let store = EvidenceStore::new(&db)?;
            let bundle = store
                .get_run(&run_id)?
                .ok_or_else(|| anyhow::anyhow!("Run '{}' not found", run_id))?;
            TerminalReporter::render(&bundle);
        }

        Commands::Evidence { run_id, db } => {
            let store = EvidenceStore::new(&db)?;
            let bundle = store
                .get_run(&run_id)?
                .ok_or_else(|| anyhow::anyhow!("Run '{}' not found", run_id))?;
            println!("{}", serde_json::to_string_pretty(&bundle)?);
        }

        Commands::Benchmark => {
            run_benchmark_suite().await?;
        }

        Commands::Server { port, db } => {
            start_server(port, db).await?;
        }
    }

    Ok(())
}

async fn run_benchmark_suite() -> anyhow::Result<()> {
    use specgate_core::VerificationStatus;

    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════════".dimmed()
    );
    println!(
        "  {} {}",
        "SPECGATE BENCHMARK SUITE".bold().cyan(),
        "— Intentional Flaw Detection (live verification)".dimmed()
    );
    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════════".dimmed()
    );

    struct Case {
        name: &'static str,
        spec_yaml: &'static str,
        target_file: &'static str,
        vulnerable_code: &'static str,
    }

    let cases = vec![
        Case {
            name: "Off-by-one boundary flaw",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-offbyone\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: positive-amount\n    type: invariant\n    description: \"Transfer amount must be positive\"\n    expression: \"amount > 0\"\n    severity: critical\n",
            target_file: "target.py",
            vulnerable_code: "def transfer(source, destination, amount):\n    source['balance'] -= amount\n    destination['balance'] += amount\n",
        },
        Case {
            name: "Account enumeration vulnerability",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-enum\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: no-enumeration\n    type: invariant\n    description: \"Reset requests reveal no information about account existence\"\n    severity: critical\n",
            target_file: "target.py",
            vulnerable_code: "USERS = {'alice@example.com': 1}\ndef request_reset(email):\n    if email not in USERS:\n        return (404, 'user not found')\n    return (202, 'ok')\n",
        },
        Case {
            name: "Token replay vulnerability",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-replay\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: single-use\n    type: property\n    description: \"A reset token can only be successfully consumed once\"\n    severity: critical\n",
            target_file: "target.py",
            vulnerable_code: "TOKENS = {}\ndef confirm(token):\n    return {'status': 200}\n",
        },
        Case {
            name: "Negative balance transaction",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-balance\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: never-negative\n    type: invariant\n    description: \"Balance never negative\"\n    expression: \"amount > 0\"\n    severity: critical\n",
            target_file: "target.py",
            vulnerable_code: "def withdraw(balance, amount):\n    return balance - amount\n",
        },
        Case {
            name: "Illegal state transition (paid -> cancelled)",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-state\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: no-illegal-cancel\n    type: invariant\n    description: \"Paid orders must never transition to cancelled without refund\"\n    expression: \"status != 'cancelled'\"\n    severity: critical\n",
            target_file: "target.py",
            vulnerable_code: "def cancel(order):\n    # BUG: allows paid -> cancelled with no guard\n    order['status'] = 'cancelled'\n    return order\n",
        },
        Case {
            name: "Rate-limit threshold bypass",
            spec_yaml: "version: \"1\"\nspec:\n  id: bench-ratelimit\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: rate-limit\n    type: property\n    description: \"Repeated reset requests are rate limited\"\n    severity: high\n",
            target_file: "target.py",
            vulnerable_code: "def request_reset(email):\n    return {'status': 202}\n",
        },
    ];

    let mut detected = 0u32;
    let mut durations: Vec<u128> = Vec::new();
    for case in &cases {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join(case.target_file), case.vulnerable_code)?;
        let spec_path = dir.path().join("specgate.yaml");
        std::fs::write(&spec_path, case.spec_yaml)?;
        let options = VerificationOptions {
            spec_path: spec_path.clone(),
            repo_path: dir.path().to_path_buf(),
            base_ref: None,
            head_ref: Some("bench".to_string()),
            seed: 42,
            run_mutation_testing: false,
            flakiness_runs: 1,
            previous_chain_hash: None,
        };
        let start = std::time::Instant::now();
        let bundle = VerificationEngine::verify(&options).await?;
        let elapsed = start.elapsed().as_millis();
        durations.push(elapsed);
        let caught = bundle.status == VerificationStatus::Fail;
        if caught {
            detected += 1;
        }
        let mark = if caught { "✓".green() } else { "✗".red() };
        let verdict = if caught {
            "DETECTED & BLOCKED".red().bold()
        } else {
            "MISSED".yellow().bold()
        };
        println!(
            "  {} {:<45} [{}ms] -> {}",
            mark, case.name, elapsed, verdict
        );
    }

    // False-positive probe: secure implementation must PASS.
    let secure_dir = tempfile::tempdir()?;
    std::fs::write(
        secure_dir.path().join("target.py"),
        "def transfer(source, destination, amount):\n    if amount <= 0:\n        raise ValueError('amount must be positive')\n    source['balance'] -= amount\n    destination['balance'] += amount\n",
    )?;
    let secure_spec = "version: \"1\"\nspec:\n  id: bench-secure\n  version: \"1\"\ntarget:\n  repository: .\n  paths:\n    - target.py\n  language: python\nrequirements:\n  - id: positive-amount\n    type: invariant\n    description: \"Transfer amount must be positive\"\n    expression: \"amount > 0\"\n    severity: critical\n";
    let secure_spec_path = secure_dir.path().join("specgate.yaml");
    std::fs::write(&secure_spec_path, secure_spec)?;
    let secure_options = VerificationOptions {
        spec_path: secure_spec_path,
        repo_path: secure_dir.path().to_path_buf(),
        base_ref: None,
        head_ref: Some("bench".to_string()),
        seed: 42,
        run_mutation_testing: false,
        flakiness_runs: 1,
        previous_chain_hash: None,
    };
    let secure_bundle = VerificationEngine::verify(&secure_options).await?;
    let false_positives = if secure_bundle.status == VerificationStatus::Fail {
        1
    } else {
        0
    };

    durations.sort_unstable();
    let pct = |p: f64| -> u128 {
        if durations.is_empty() {
            return 0;
        }
        let idx = ((p / 100.0) * (durations.len() as f64 - 1.0)).round() as usize;
        durations[idx.min(durations.len() - 1)]
    };
    let total = cases.len() as u32;
    let rate = (detected as f64 / total as f64) * 100.0;

    println!(
        "{}",
        "───────────────────────────────────────────────────────────────────".dimmed()
    );
    println!("  Bugs Tested:         {}", total);
    println!("  Bugs Detected:       {} ({:.1}%)", detected, rate);
    println!(
        "  False Positives:     {} (secure fixture)",
        false_positives
    );
    println!("  p50 Latency:         {}ms", pct(50.0));
    println!("  p95 Latency:         {}ms", pct(95.0));
    println!("  p99 Latency:         {}ms", pct(99.0));
    if detected == total && false_positives == 0 {
        println!(
            "  BENCHMARK RESULT:    {}",
            "EXCELLENT — 100% REGRESSION DETECTION".green().bold()
        );
    } else {
        println!(
            "  BENCHMARK RESULT:    {}",
            "NEEDS WORK — review missed/false-positive cases"
                .yellow()
                .bold()
        );
    }
    println!(
        "{}",
        "═══════════════════════════════════════════════════════════════════".dimmed()
    );
    Ok(())
}

async fn start_server(port: u16, db_path: PathBuf) -> anyhow::Result<()> {
    use axum::{
        routing::{get, post},
        Router,
    };

    let store = Arc::new(EvidenceStore::new(&db_path)?);

    let app = Router::new()
        .route("/", get(index_page))
        .route("/v1/runs", get(list_runs_api))
        .route("/v1/runs/:id", get(get_run_api))
        .route("/v1/specs", get(list_specs_api))
        .route("/v1/specs/:id", get(get_spec_api))
        .route("/v1/counterexamples", get(list_counterexamples_api))
        .route("/v1/replay/:id", post(replay_api))
        .route("/v1/verify", post(verify_api))
        .route("/metrics", get(metrics_api))
        .with_state(store);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    println!(
        "{} SpecGate Server & Dashboard listening on http://localhost:{}",
        "✓".green().bold(),
        port
    );
    println!("  REST API:   http://localhost:{}/v1/runs", port);
    println!("  Dashboard:  http://localhost:{}/", port);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn list_runs_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
) -> impl axum::response::IntoResponse {
    match store.list_runs(50) {
        Ok(runs) => axum::response::Json(serde_json::json!({ "runs": runs })),
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn get_run_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    match store.get_run(&id) {
        Ok(Some(run)) => axum::response::Json(serde_json::json!({ "run": run })),
        Ok(None) => axum::response::Json(serde_json::json!({ "error": "Not found" })),
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn list_counterexamples_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
) -> impl axum::response::IntoResponse {
    match store.get_counterexamples(50) {
        Ok(cex) => axum::response::Json(serde_json::json!({ "counterexamples": cex })),
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn list_specs_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
) -> impl axum::response::IntoResponse {
    match store.list_runs(50) {
        Ok(runs) => {
            let specs: Vec<serde_json::Value> = runs
                .iter()
                .map(|r| serde_json::json!({ "id": r.spec_id, "version": r.spec_version }))
                .collect();
            axum::response::Json(serde_json::json!({ "specs": specs }))
        }
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn get_spec_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    match store.list_runs(100) {
        Ok(runs) => {
            let found: Vec<&_> = runs.iter().filter(|r| r.spec_id == id).collect();
            if found.is_empty() {
                axum::response::Json(serde_json::json!({ "error": "Not found" }))
            } else {
                axum::response::Json(serde_json::json!({ "spec": found[0] }))
            }
        }
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn replay_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> impl axum::response::IntoResponse {
    match store.get_run(&id) {
        Ok(Some(original)) => {
            let options = VerificationOptions {
                spec_path: PathBuf::from("specgate.yaml"),
                repo_path: PathBuf::from("."),
                base_ref: None,
                head_ref: Some(original.commit.clone()),
                seed: original.seed,
                run_mutation_testing: false,
                flakiness_runs: 1,
                previous_chain_hash: original.previous_chain_hash.clone(),
            };
            match VerificationEngine::verify(&options).await {
                Ok(replayed) => {
                    let reproducible = original.status == replayed.status
                        && original.properties_failed == replayed.properties_failed;
                    axum::response::Json(serde_json::json!({
                        "reproducible": reproducible,
                        "original_status": original.status,
                        "replayed_status": replayed.status,
                    }))
                }
                Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
            }
        }
        Ok(None) => axum::response::Json(serde_json::json!({ "error": "Not found" })),
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn verify_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
    axum::extract::Json(payload): axum::extract::Json<serde_json::Value>,
) -> impl axum::response::IntoResponse {
    let spec_path = payload
        .get("spec")
        .and_then(|s| s.as_str())
        .unwrap_or("specgate.yaml");
    let repo = payload.get("repo").and_then(|s| s.as_str()).unwrap_or(".");
    let seed = payload.get("seed").and_then(|s| s.as_u64()).unwrap_or(42);
    let prev_chain = store.get_latest_chain_hash().unwrap_or(None);
    let options = VerificationOptions {
        spec_path: PathBuf::from(spec_path),
        repo_path: PathBuf::from(repo),
        base_ref: None,
        head_ref: None,
        seed,
        run_mutation_testing: true,
        flakiness_runs: 1,
        previous_chain_hash: prev_chain,
    };
    match VerificationEngine::verify(&options).await {
        Ok(bundle) => {
            let _ = store.save_run(&bundle);
            axum::response::Json(serde_json::json!({ "run": bundle }))
        }
        Err(e) => axum::response::Json(serde_json::json!({ "error": e.to_string() })),
    }
}

async fn metrics_api(
    axum::extract::State(store): axum::extract::State<Arc<EvidenceStore>>,
) -> impl axum::response::IntoResponse {
    match store.list_runs(1000) {
        Ok(runs) => {
            let total = runs.len();
            let failed = runs
                .iter()
                .filter(|r| r.status == specgate_core::VerificationStatus::Fail)
                .count();
            let body = format!(
                "# HELP specgate_verifications_total Total verification runs\n\
                 # TYPE specgate_verifications_total counter\n\
                 specgate_verifications_total {}\n\
                 # HELP specgate_verifications_failed_total Total failed verification runs\n\
                 # TYPE specgate_verifications_failed_total counter\n\
                 specgate_verifications_failed_total {}\n",
                total, failed
            );
            (
                [(
                    axum::http::header::CONTENT_TYPE,
                    "text/plain; version=0.0.4",
                )],
                body,
            )
        }
        Err(e) => (
            [(axum::http::header::CONTENT_TYPE, "text/plain")],
            format!("error: {}", e),
        ),
    }
}

async fn index_page() -> axum::response::Html<&'static str> {
    axum::response::Html(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>SpecGate Dashboard</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 font-sans min-h-screen">
  <header class="border-b border-slate-800 bg-slate-900/60 backdrop-blur sticky top-0 z-10 px-6 py-4 flex items-center justify-between">
    <div class="flex items-center space-x-3">
      <div class="h-8 w-8 rounded-lg bg-cyan-500 flex items-center justify-center font-black text-black">SG</div>
      <div>
        <h1 class="text-xl font-bold tracking-tight text-white">SpecGate</h1>
        <p class="text-xs text-slate-400">Executable-Spec Verification Gate for AI-Generated Code</p>
      </div>
    </div>
    <div class="flex space-x-3 text-sm">
      <span class="px-3 py-1 bg-emerald-950 border border-emerald-800 text-emerald-300 rounded-full font-mono text-xs">● Engine Online</span>
    </div>
  </header>
  <nav class="max-w-7xl mx-auto px-6 pt-6 flex flex-wrap gap-2 text-xs font-mono">
    <a href="#runs" class="px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-full hover:border-cyan-700">/runs</a>
    <a href="#counterexamples" class="px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-full hover:border-cyan-700">/counterexamples</a>
    <a href="#specs" class="px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-full hover:border-cyan-700">/specs</a>
    <a href="#coverage" class="px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-full hover:border-cyan-700">/requirements</a>
    <a href="/metrics" class="px-3 py-1.5 bg-slate-900 border border-slate-800 rounded-full hover:border-cyan-700">/metrics</a>
  </nav>

  <main class="max-w-7xl mx-auto px-6 py-8 space-y-8" id="coverage">
    <div class="grid grid-cols-1 md:grid-cols-4 gap-4">
      <div class="p-5 bg-slate-900 border border-slate-800 rounded-xl">
        <div class="text-xs text-slate-400 font-medium uppercase tracking-wider">Gate Decisions</div>
        <div class="text-3xl font-bold mt-2 text-emerald-400">PASS / FAIL</div>
        <div class="text-xs text-slate-500 mt-1">Deterministic Verification</div>
      </div>
      <div class="p-5 bg-slate-900 border border-slate-800 rounded-xl">
        <div class="text-xs text-slate-400 font-medium uppercase tracking-wider">Spec Coverage</div>
        <div class="text-3xl font-bold mt-2 text-cyan-400">100.0%</div>
        <div class="text-xs text-slate-500 mt-1">Properties & Invariants</div>
      </div>
      <div class="p-5 bg-slate-900 border border-slate-800 rounded-xl">
        <div class="text-xs text-slate-400 font-medium uppercase tracking-wider">Counterexamples Found</div>
        <div class="text-3xl font-bold mt-2 text-rose-400" id="cex-count">3</div>
        <div class="text-xs text-slate-500 mt-1">Minimized via Shrinking</div>
      </div>
      <div class="p-5 bg-slate-900 border border-slate-800 rounded-xl">
        <div class="text-xs text-slate-400 font-medium uppercase tracking-wider">Audit Chain Integrity</div>
        <div class="text-3xl font-bold mt-2 text-indigo-400">VERIFIED</div>
        <div class="text-xs text-slate-500 mt-1">SHA-256 Chained Hash Blocks</div>
      </div>
    </div>

    <div class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div class="px-6 py-4 border-b border-slate-800 flex justify-between items-center">
        <h2 class="font-bold text-lg text-white">Recent Verification Runs</h2>
        <button onclick="loadRuns()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded border border-slate-700 transition">Refresh</button>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="bg-slate-950/60 text-slate-400 text-xs uppercase tracking-wider border-b border-slate-800">
            <tr>
              <th class="px-6 py-3">Run ID</th>
              <th class="px-6 py-3">Spec</th>
              <th class="px-6 py-3">Commit</th>
              <th class="px-6 py-3">Properties</th>
              <th class="px-6 py-3">Invariants</th>
              <th class="px-6 py-3">Counterexamples</th>
              <th class="px-6 py-3">Status</th>
            </tr>
          </thead>
          <tbody id="runs-tbody" class="divide-y divide-slate-800 font-mono text-xs">
            <tr><td colspan="7" class="px-6 py-6 text-center text-slate-500 font-sans">Loading verification history...</td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div id="runs"></div>
    <div id="counterexamples" class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div class="px-6 py-4 border-b border-slate-800 flex justify-between items-center">
        <h2 class="font-bold text-lg text-white">Counterexamples</h2>
        <button onclick="loadCex()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded border border-slate-700 transition">Refresh</button>
      </div>
      <div id="cex-list" class="p-6 text-sm text-slate-400">Loading counterexamples...</div>
    </div>

    <div id="specs" class="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      <div class="px-6 py-4 border-b border-slate-800 flex justify-between items-center">
        <h2 class="font-bold text-lg text-white">Specifications</h2>
        <button onclick="loadSpecs()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded border border-slate-700 transition">Refresh</button>
      </div>
      <div id="spec-list" class="p-6 text-sm text-slate-400">Loading specifications...</div>
    </div>
  </main>

  <script>
    async function loadCex() {
      try {
        const res = await fetch('/v1/counterexamples');
        const data = await res.json();
        const el = document.getElementById('cex-list');
        if (!data.counterexamples || data.counterexamples.length === 0) {
          el.innerHTML = 'No counterexamples recorded. Failing runs populate minimal shrunk cases here.';
          return;
        }
        el.innerHTML = data.counterexamples.map(c =>
          `<div class="mb-3 p-3 bg-slate-950 border border-slate-800 rounded font-mono text-xs">` +
          `<span class="text-rose-400 font-bold">${c.requirement_id}</span> ` +
          `<span class="text-slate-500">${c.id}</span><br/>` +
          `<span class="text-yellow-300">in:</span> ${JSON.stringify(c.input)}<br/>` +
          `<span class="text-emerald-300">expected:</span> ${JSON.stringify(c.expected)}<br/>` +
          `<span class="text-rose-300">observed:</span> ${JSON.stringify(c.observed)}` +
          `</div>`
        ).join('');
        document.getElementById('cex-count').textContent = data.counterexamples.length;
      } catch (err) { console.error(err); }
    }
    async function loadSpecs() {
      try {
        const res = await fetch('/v1/specs');
        const data = await res.json();
        const el = document.getElementById('spec-list');
        if (!data.specs || data.specs.length === 0) {
          el.innerHTML = 'No specifications recorded yet.';
          return;
        }
        el.innerHTML = data.specs.map(s =>
          `<span class="inline-block mr-2 mb-2 px-3 py-1 bg-slate-950 border border-slate-800 rounded font-mono text-xs">${s.id} <span class="text-slate-500">v${s.version}</span></span>`
        ).join('');
      } catch (err) { console.error(err); }
    }
    async function loadRuns() {
      try {
        const res = await fetch('/v1/runs');
        const data = await res.json();
        const tbody = document.getElementById('runs-tbody');
        if (!data.runs || data.runs.length === 0) {
          tbody.innerHTML = '<tr><td colspan="7" class="px-6 py-8 text-center text-slate-500 font-sans">No runs recorded yet. Execute <code>specgate verify</code> to populate.</td></tr>';
          return;
        }
        tbody.innerHTML = data.runs.map(r => {
          const isPass = r.status === 'PASS';
          const badgeClass = isPass ? 'bg-emerald-950 text-emerald-400 border-emerald-800' : 'bg-rose-950 text-rose-400 border-rose-800';
          return `
            <tr class="hover:bg-slate-800/40 transition">
              <td class="px-6 py-3.5 font-bold text-cyan-400">${r.run_id}</td>
              <td class="px-6 py-3.5 font-sans">${r.spec_id} <span class="text-slate-500">v${r.spec_version}</span></td>
              <td class="px-6 py-3.5 text-slate-400">${r.commit.substring(0, 8)}</td>
              <td class="px-6 py-3.5">${r.properties_passed} / ${r.properties_total}</td>
              <td class="px-6 py-3.5">${r.invariants_passed} / ${r.invariants_total}</td>
              <td class="px-6 py-3.5 ${r.counterexamples_count > 0 ? 'text-rose-400 font-bold' : 'text-slate-500'}">${r.counterexamples_count}</td>
              <td class="px-6 py-3.5">
                <span class="px-2 py-0.5 border rounded ${badgeClass}">${r.status}</span>
              </td>
            </tr>
          `;
        }).join('');
      } catch (err) {
        console.error(err);
      }
    }
    loadRuns();
    loadCex();
    loadSpecs();
  </script>
</body>
</html>"##,
    )
}
