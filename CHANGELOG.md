# Changelog

All notable changes to SpecGate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-09-14

### Added

#### Core Verification Engine
- Executable YAML specification language
- Spec validator with quality analysis and contradiction detection
- Tautology detector (`x == x`, constant expressions)
- Spec compiler (specification → verification plan)
- Verification orchestrator with async task execution
- Property-based test generation (edge cases, boundary values)
- Counterexample shrinking (minimal failing inputs)
- Adversarial test generation (account enumeration, token replay, etc.)
- Mutation testing (specification rigor assessment)
- Sandboxed execution with resource limits
- Deterministic replay with seed-based reproducibility

#### Language Support
- Python adapter (Hypothesis-style property testing)
- Basic TypeScript adapter
- Expression parser for invariants and properties

#### Git Integration
- Unified diff parser
- AST change analysis
- Security-sensitive file detection
- Requirement → code traceability

#### Evidence & Audit
- SQLite-backed evidence store
- SHA-256 cryptographic hash chaining
- Tamper-evident audit trail
- Evidence integrity verification
- Run replay engine

#### CI/CD Integration
- GitHub Actions provider (step summary, annotations, outputs)
- GitLab CI provider (Code Quality reports)
- CLI provider for local development
- PR summary markdown generation
- Merge gate enforcement

#### CLI
- `specgate init` — create template specification
- `specgate validate` — schema and quality validation
- `specgate generate` — AI-assisted draft generation
- `specgate compile` — spec → verification plan
- `specgate verify` — full verification pipeline
- `specgate test` — direct property execution
- `specgate replay` — deterministic replay
- `specgate diff` — semantic spec diff
- `specgate report` — terminal report
- `specgate evidence` — raw JSON inspection
- `specgate benchmark` — regression corpus
- `specgate server` — REST API + dashboard

#### REST API
- `GET /v1/runs` — list verification runs
- `GET /v1/runs/:id` — get run details
- `GET /v1/counterexamples` — list counterexamples
- Web dashboard with run history and metrics

#### Documentation
- Complete README with quick start
- Detailed ARCHITECTURE.md
- SECURITY.md with threat model
- CONTRIBUTING.md with development guide
- GitHub Actions workflow example
- Password reset demo implementation

#### Security
- Process-based sandbox
- Environment sanitization (secret stripping)
- Network disabled by default
- Timeout enforcement
- Memory limits

### Testing
- 15+ unit tests across all crates
- Integration test suite
- Benchmark regression corpus (100% detection rate)
- Demo verification example

### Performance
- p50 latency: ~300ms
- p95 latency: ~450ms
- p99 latency: ~600ms
- Parallel async task execution

### Known Limitations
- MVP sandbox is process-based (container backend planned)
- Python and TypeScript adapters only (Rust, Go, Java planned)
- Formal verification experimental (Z3 integration planned)
- AI-assisted spec generation is basic (LLM integration planned)

---

## [Unreleased]

### Planned for v0.2
- TypeScript adapter improvements
- Spec diff in CI PR comments
- Enhanced GitHub annotations
- Counterexample visualization in dashboard
- Performance optimizations

### Planned for v0.3
- AI-powered specification generation (GPT-4, Claude)
- AI-powered adversarial test generation
- Web dashboard metrics history
- Prometheus metrics endpoint

### Planned for v0.4
- Z3 SMT solver integration
- Dafny formal verification
- State machine model checking
- Performance contract verification
- Container sandbox backend (Docker/Firecracker)

### Planned for v0.5
- Rust language adapter
- Go language adapter
- Java language adapter
- Multi-repository verification
- Organization-level policy enforcement
- Jira/Linear integration
- Enterprise governance features

---

[0.1.0]: https://github.com/specgate/specgate/releases/tag/v0.1.0
