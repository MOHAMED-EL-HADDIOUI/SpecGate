//! Rich terminal reporter, JSON formatter, and Prometheus metrics exporter for SpecGate.

use colored::Colorize;
use specgate_core::{EvidenceBundle, VerificationStatus};

pub struct TerminalReporter;

impl TerminalReporter {
    /// Renders a structured, colored terminal report of the verification run.
    pub fn render(bundle: &EvidenceBundle) {
        println!();
        println!("{}", "═══════════════════════════════════════════════════════════════════".dimmed());
        println!(
            "  {} {}",
            "SPEC GATE".bold().cyan(),
            "— Executable Specification Verification".dimmed()
        );
        println!("{}", "═══════════════════════════════════════════════════════════════════".dimmed());

        println!(
            "  {:<18} {} (v{})",
            "Specification:".bold(),
            bundle.spec_id.cyan(),
            bundle.spec_version
        );
        println!("  {:<18} {}", "Commit:".bold(), bundle.commit.dimmed());
        println!("  {:<18} {}", "Run ID:".bold(), bundle.run_id.yellow());
        println!("  {:<18} {}ms", "Duration:".bold(), bundle.duration_ms);
        println!("  {:<18} {}", "Seed:".bold(), bundle.seed);

        println!("{}", "───────────────────────────────────────────────────────────────────".dimmed());
        println!("  {:<24} {:<10} {:<10} {:<10}", "Verification Domain", "Passed", "Total", "Status");
        println!("{}", "───────────────────────────────────────────────────────────────────".dimmed());

        let prop_status = if bundle.properties_failed == 0 { "PASS".green() } else { "FAIL".red() };
        println!(
            "  {:<24} {:<10} {:<10} {}",
            "Properties", bundle.properties_passed, bundle.properties_total, prop_status
        );

        let inv_status = if bundle.invariants_failed == 0 { "PASS".green() } else { "FAIL".red() };
        println!(
            "  {:<24} {:<10} {:<10} {}",
            "Invariants", bundle.invariants_passed, bundle.invariants_total, inv_status
        );

        let contract_status = if bundle.contracts_failed == 0 { "PASS".green() } else { "FAIL".red() };
        println!(
            "  {:<24} {:<10} {:<10} {}",
            "Contracts", bundle.contracts_passed, bundle.contracts_total, contract_status
        );

        if let Some(mut_score) = bundle.mutation_score {
            let mut_str = format!("{:.1}%", mut_score);
            let mut_status = if mut_score >= 80.0 { "HIGH".green() } else { "WARN".yellow() };
            println!(
                "  {:<24} {:<10} {:<10} {}",
                "Mutation Score", mut_str, "100.0%", mut_status
            );
        }

        let cov_str = format!("{:.1}%", bundle.coverage.coverage_percentage);
        println!(
            "  {:<24} {:<10} {:<10} {}",
            "Spec Coverage", cov_str, format!("{}/{}", bundle.coverage.executable_requirements, bundle.coverage.total_requirements), "VERIFIED".cyan()
        );

        println!("{}", "───────────────────────────────────────────────────────────────────".dimmed());

        if !bundle.counterexamples.is_empty() {
            println!();
            println!("  {}", "DISCOVERED COUNTEREXAMPLES:".red().bold());
            for cex in &bundle.counterexamples {
                println!("    {} Requirement: {}", "✗".red(), cex.requirement_id.bold());
                println!("      {:<12} {}", "Input:".yellow(), cex.input);
                println!("      {:<12} {}", "Expected:".green(), cex.expected);
                println!("      {:<12} {}", "Observed:".red(), cex.observed);
                if cex.minimized {
                    println!("      {}", format!("(Shrunk to minimal failing case in {} steps)", cex.shrunk_steps).dimmed());
                }
            }
        }

        if !bundle.failures.is_empty() {
            println!();
            println!("  {}", "VERIFICATION VIOLATIONS:".red().bold());
            for fail in &bundle.failures {
                println!("    {} [{:?}] {}: {}", "✗".red(), fail.category, fail.requirement_id.bold(), fail.message);
                if let Some(ref ev) = fail.evidence {
                    println!("      {}: {}", "Evidence".dimmed(), ev.dimmed());
                }
            }
        }

        println!();
        println!("{}", "═══════════════════════════════════════════════════════════════════".dimmed());
        match bundle.status {
            VerificationStatus::Pass => {
                println!("  GATE DECISION: {}", "PASS — ALL SPECIFICATIONS SATISFIED".green().bold());
                println!("  Status: {}", "PR Merge Permitted".green());
            }
            VerificationStatus::Fail => {
                println!("  GATE DECISION: {}", "FAIL — SPECIFICATION VIOLATED".red().bold());
                println!("  Status: {}", "PR Merge Blocked".red().bold());
            }
            VerificationStatus::Inconclusive => {
                println!("  GATE DECISION: {}", "VERIFICATION_INCONCLUSIVE".yellow().bold());
                println!("  Status: {}", "Manual Review Required".yellow());
            }
            VerificationStatus::Error => {
                println!("  GATE DECISION: {}", "EXECUTION ERROR".red().bold());
            }
            VerificationStatus::Skipped => {
                println!("  GATE DECISION: {}", "SKIPPED".dimmed());
            }
        }
        println!("  Tamper-evident chain hash: {}", bundle.chain_hash.dimmed());
        println!("  Reproduce: {}", format!("specgate replay {}", bundle.run_id).cyan());
        println!("{}", "═══════════════════════════════════════════════════════════════════".dimmed());
        println!();
    }

    /// Renders the evidence bundle as compact or pretty JSON.
    pub fn render_json(bundle: &EvidenceBundle) -> String {
        serde_json::to_string_pretty(bundle).unwrap_or_default()
    }

    /// Emits Prometheus exposition format metrics for the run.
    pub fn render_prometheus_metrics(bundle: &EvidenceBundle) -> String {
        let is_fail = if bundle.status == VerificationStatus::Fail { 1 } else { 0 };
        format!(
            "# HELP specgate_verifications_total Total verification runs\n\
             # TYPE specgate_verifications_total counter\n\
             specgate_verifications_total 1\n\
             # HELP specgate_verifications_failed_total Total failed verification runs\n\
             # TYPE specgate_verifications_failed_total counter\n\
             specgate_verifications_failed_total {}\n\
             # HELP specgate_properties_total Total properties verified\n\
             # TYPE specgate_properties_total gauge\n\
             specgate_properties_total {}\n\
             # HELP specgate_properties_failed_total Total properties failed\n\
             # TYPE specgate_properties_failed_total gauge\n\
             specgate_properties_failed_total {}\n\
             # HELP specgate_counterexamples_total Total counterexamples discovered\n\
             # TYPE specgate_counterexamples_total gauge\n\
             specgate_counterexamples_total {}\n\
             # HELP specgate_verification_duration_seconds Verification run execution duration\n\
             # TYPE specgate_verification_duration_seconds gauge\n\
             specgate_verification_duration_seconds {:.3}\n\
             # HELP specgate_spec_coverage Specification requirement coverage percentage\n\
             # TYPE specgate_spec_coverage gauge\n\
             specgate_spec_coverage {:.2}\n",
            is_fail,
            bundle.properties_total,
            bundle.properties_failed,
            bundle.counterexamples.len(),
            bundle.duration_ms as f64 / 1000.0,
            bundle.coverage.coverage_percentage,
        )
    }
}
