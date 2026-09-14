# AGENTS.md — SpecGate

Rust workspace (edition 2021, resolver 2, 13 crates). Binary: `specgate` (`crates/specgate-cli/src/main.rs`). Orchestrator: `VerificationEngine::verify()` in `crates/specgate-verifier`. Shared deps pinned in root `Cargo.toml` (`[workspace.dependencies]`); crates use `version.workspace = true`.

## Layout

- `crates/specgate-core/` — canonical types (`Specification`, `Requirement`, `VerificationStatus`, `EvidenceBundle`, `VerificationPlan`). Change types here first.
- `crates/specgate-{spec,parser,compiler}/` — validate → parse → compile spec into plan. Quality diagnostics `SG-SPEC-001…006` (tautology, vague terms, contradictions).
- `crates/specgate-{verifier,property,adversarial,sandbox}/` — execution pipeline. Sandbox: process-isolated, no network, 10s timeout, 512MB, strips `*SECRET*/*TOKEN*/*PASSWORD*/*KEY*` env, 2MB output cap.
- `crates/specgate-{git,evidence,ci,report}/` — diff/traceability, SQLite store + hash chain, GitHub/GitLab providers, terminal/JSON/Prometheus output.
- `adapters/{python,typescript}/` — language runners. `examples/demo-password-reset/` (`reset.py` + `specgate.yaml`) is the canonical end-to-end fixture.
- Root `specgate.yaml` is the repo's self-verification spec; `ARCHITECTURE.md` is the design source of truth (pipeline, state machine, security model).

## Commands

```bash
make check    # required gate order: cargo check + cargo fmt --check + clippy -D warnings
cargo test --workspace            # all tests
cargo test --workspace --lib      # what CI runs (lib only)
cargo test -p <crate>             # single crate, e.g. -p specgate-verifier
RUST_LOG=debug cargo test -p <crate>  # with tracing logs

cargo run -- validate <spec>                                  # defaults to specgate.yaml
cargo run -- verify --spec <spec> --repo <path> [--seed 42] [--json] [--ci github] [--base X --head Y]
make demo     # verify --spec examples/demo-password-reset/specgate.yaml --repo examples/demo-password-reset
make benchmark # regression corpus; `benchmark` CLI subcommand takes no args
```

`verify` defaults: `--spec specgate.yaml --repo . --seed 42`. `replay/report/evidence/server` default to `--db .specgate/evidence.db`.

## Spec format (verified against parser + examples)

Top-level `version: "1"`, then `spec.{id, version}`, `target.{repository, paths, language}`, `requirements[]` with `{id, type, description, severity}` + optional `expression`. Requirement `type`: `invariant | property | precondition | postcondition | example | contract | securityConstraint`. Keep `id` unique; expressions are Python-like (`amount > 0`, `len(x) >= 8`).

## Gotchas

- `INCONCLUSIVE` must never become `PASS` (fail-safe rule; see verifier + ARCHITECTURE.md state machine).
- Determinism inputs: spec version + commit + `--seed` + toolchain + lockfile hash. `replay <run-id>` must reproduce bit-for-bit.
- `.specgate/evidence.db` is runtime state and gitignored — never commit it; CI uploads it as `specgate-evidence` artifact (30d retention).
- `Cargo.lock` is tracked (binary crate) — CI and `make install` build with `--locked`, so commit lockfile updates; never gitignore it.
- `specgate init` refuses to overwrite an existing file (exits 1).
- Sandbox strips secrets from env — tests needing credentials must inject via files/args, not env passthrough.
- Clippy gate is `-D warnings` on `--all-targets`; run `cargo fmt --all` before pushing. Conventional Commits required (`feat:/fix:/docs:/test:/chore:`).
- Adding a language adapter: create `adapters/<lang>/`, wire language detection in `specgate-compiler`, add integration tests, document in README.
- CI (`.github/workflows/specgate.yml`): `build --release --locked` → `test --workspace --lib` → `validate specgate.yaml` → `verify --ci github --base --head` (`continue-on-error: true`, then explicit "Block merge on failure" step). Reproduce PR failures locally with the same `--base/--head` flags.
- Prereqs: Rust 1.70+, Python 3.8+ (adapters), Node 16+ (TS adapters).
