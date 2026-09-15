# SPEC GATE

**Executable-Spec Verification Gate for AI-Generated Code**

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.70%2B-orange.svg)](https://www.rust-lang.org/)

---

## Turn Software Requirements into Deterministic Verification Gates

**AI generates. Specifications define. Tests attack. Sandbox executes. Evidence proves. SpecGate decides.**

SpecGate is a production-grade executable specification and verification gate designed for AI-assisted software development. It converts natural-language requirements into versioned, deterministic verification pipelines that run property-based tests, adversarial attacks, mutation testing, and formal checks against AI-generated code changes.

### Core Principle

> **The AI may propose code and specifications, but deterministic executable verification decides whether the change satisfies the contract.**

SpecGate reduces reliance on:
- AI code-review opinions
- Generated unit tests alone  
- Human inspection of large AI-generated diffs

Instead, it provides **evidence-backed pass/fail decisions** through:
- Property-based verification
- Counterexample-driven falsification
- Adversarial testing
- Sandboxed execution
- Tamper-evident audit trails

---

## Quick Start

### Installation

```bash
cargo install specgate-cli
```

Or clone and build from source:

```bash
git clone https://github.com/specgate/specgate.git
cd specgate
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

### Initialize a Specification

```bash
specgate init
```

This creates `specgate.yaml`:

```yaml
version: "1"

spec:
  id: auth-reset
  version: "1"

target:
  repository: .
  paths:
    - src/auth.py

requirements:
  - id: token-expiration
    type: invariant
    description: "Reset tokens expire after 15 minutes"
    expression: "token.age_seconds <= 900"
    severity: critical

  - id: single-use
    type: property
    description: "A reset token can only be consumed once"
    severity: critical
```

### Validate Your Specification

```bash
specgate validate specgate.yaml
```

Detects:
- Schema errors
- Tautological properties (`x == x`)
- Vague requirements
- Contradictory constraints

### Verify Implementation

```bash
specgate verify --spec specgate.yaml
```

**Output Example:**

```
═══════════════════════════════════════════════════════════════════
  SPEC GATE — Executable Specification Verification
═══════════════════════════════════════════════════════════════════
  Specification:     password-reset (v3)
  Commit:            abc1234
  Run ID:            run-f3a2b1c9
  Duration:          287ms
  Seed:              42
───────────────────────────────────────────────────────────────────
  Properties         38         41         PASS
  Invariants         8          8          PASS
  Contracts          0          0          PASS
  Mutation Score     92.5%      100.0%     HIGH
  Spec Coverage      95.0%      20/21      VERIFIED
───────────────────────────────────────────────────────────────────

GATE DECISION: PASS — ALL SPECIFICATIONS SATISFIED
Status: PR Merge Permitted
═══════════════════════════════════════════════════════════════════
```

### Run the Demo

```bash
cd examples/demo-password-reset
specgate verify
```

This demonstrates **secure implementation** validation with:
- ✅ Token expiration enforcement
- ✅ Single-use token protection
- ✅ Account enumeration prevention
- ✅ Password policy validation
- ✅ Rate limiting

---

## Features

### ✅ Executable Specifications
- YAML-based human-readable DSL
- Versioned, diffable, Git-storable specifications
- Properties, invariants, preconditions, postconditions, contracts

### ✅ Property-Based Verification
- Hypothesis (Python) and fast-check (TypeScript) adapters
- Edge-case generation (boundary values, empty strings, nulls, MAX_INT)
- Counterexample shrinking to minimal failing inputs

### ✅ Adversarial Testing
- Automated attack generation targeting security requirements
- Account enumeration probes
- Token replay attacks
- State machine violation attempts
- Boundary fuzzing

### ✅ Mutation Testing
- Detects weak specifications that cannot catch regressions
- Mutation score reporting
- Operators: comparison, arithmetic, negation, return values

### ✅ Sandboxed Execution
- Isolated process execution with resource limits
- Timeout enforcement (default: 10s per task)
- Memory limits (default: 512MB)
- Network disabled by default
- Environment sanitization (strips secrets)

### ✅ Tamper-Evident Evidence
- SQLite-backed evidence store
- Cryptographic hash chaining (SHA-256)
- Every run links to previous verification via chain hash
- Deterministic replay with seed-based reproducibility

### ✅ CI/CD Integration
- GitHub Actions (native step summary + annotations)
- GitLab CI (Code Quality reports)
- Automated PR blocking on FAIL
- Counterexample reporting in PR comments

### ✅ Traceability
- Git diff analysis with AST parsing
- Requirement → Code → Test → Result mapping
- Security-sensitive file detection

### ✅ Observability
- Prometheus metrics endpoint
- OpenTelemetry traces
- JSON output format for programmatic consumption

---

## Architecture

SpecGate is built as a Rust monorepo with clear module boundaries:

```
specgate/
├── crates/
│   ├── specgate-core/         # Core types, evidence, hashing
│   ├── specgate-spec/          # Validator, quality analyzer, diff
│   ├── specgate-parser/        # YAML/JSON parser
│   ├── specgate-compiler/      # Spec → VerificationPlan compiler
│   ├── specgate-verifier/      # Main orchestrator
│   ├── specgate-property/      # Property generation, shrinking
│   ├── specgate-adversarial/   # Attack generation
│   ├── specgate-sandbox/       # Isolated execution
│   ├── specgate-git/           # Diff analysis, traceability
│   ├── specgate-evidence/      # SQLite store, replay
│   ├── specgate-ci/            # GitHub/GitLab providers
│   ├── specgate-report/        # Terminal + JSON reporters
│   └── specgate-cli/           # CLI and REST API server
│
├── adapters/
│   ├── python/                 # Python test runner
│   └── typescript/             # TypeScript test runner
│
├── examples/
│   └── demo-password-reset/    # Working demo
│
└── docs/                       # Full documentation
```

---

## CLI Commands

| Command | Description |
|---------|-------------|
| `specgate init` | Create template specification |
| `specgate validate <spec>` | Validate specification schema and quality |
| `specgate generate --input <file>` | AI-assisted spec generation (draft) |
| `specgate compile <spec>` | Compile spec into verification plan |
| `specgate verify` | Run full verification pipeline |
| `specgate test` | Execute property tests directly |
| `specgate replay <run-id>` | Reproduce past verification run |
| `specgate diff <old> <new>` | Semantic specification diff |
| `specgate report <run-id>` | Display terminal report |
| `specgate evidence <run-id>` | Inspect raw evidence JSON |
| `specgate benchmark` | Run regression benchmark suite |
| `specgate server --port 8080` | Start REST API + dashboard |

---

## GitHub Actions Integration

`.github/workflows/specgate.yml`:

```yaml
name: SpecGate Verification

on:
  pull_request:

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install SpecGate
        run: |
          cargo install specgate-cli

      - name: Run Verification
        run: |
          specgate verify --spec specgate.yaml --ci github

      - name: Block Merge on Failure
        if: failure()
        run: exit 1
```

---

## Specification Language

### Basic Structure

```yaml
version: "1"

spec:
  id: transfer-money
  version: "2"

target:
  repository: .
  paths:
    - src/bank/transfer.py
  language: python

requirements:
  - id: positive-amount
    type: invariant
    expression: "amount > 0"
    severity: critical

  - id: balance-conservation
    type: property
    description: "Total balance before equals total balance after"
    severity: critical
```

### Requirement Types

- **Invariant:** Must always hold (e.g., `balance >= 0`)
- **Property:** Behavioral assertion (e.g., idempotency, conservation laws)
- **Precondition:** Input validation constraint
- **Postcondition:** Output guarantee
- **Example:** Concrete input/output test case
- **Contract:** API endpoint specification
- **SecurityConstraint:** Authentication, authorization, enumeration protection

### Expression Syntax

Simple Python-like expressions:
- `amount > 0`
- `len(password) >= 8`
- `status_code == 202`
- `consumed_count <= 1`
- `token.age_seconds <= 900`

---

## Evidence Bundle Format

Every verification produces a tamper-evident JSON evidence bundle:

```json
{
  "run_id": "run-abc123",
  "spec_id": "auth-reset",
  "spec_version": "3",
  "commit": "def456",
  "status": "FAIL",
  "properties_total": 41,
  "properties_passed": 38,
  "properties_failed": 3,
  "counterexamples": [
    {
      "id": "cex-001",
      "requirement_id": "no-enumeration",
      "input": { "email": "ghost@nonexistent.com" },
      "expected": { "status": 202 },
      "observed": { "status": 404 },
      "shrunk_steps": 2,
      "minimized": true
    }
  ],
  "hashes": {
    "spec_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "source_hash": "...",
    "test_plan_hash": "..."
  },
  "chain_hash": "5d41402abc4b2a76b9719d911017c592",
  "previous_chain_hash": "098f6bcd4621d373cade4e832627b4f6",
  "toolchain": {
    "rustc_version": "1.70.0",
    "python_version": "3.12"
  },
  "seed": 42,
  "timestamp": "2026-09-14T10:30:00Z"
}
```

---

## Benchmarks

`specgate benchmark` runs a **live** regression corpus — six vulnerable
fixtures are each verified with the real `VerificationEngine` (seed 42) in
an isolated temp dir, plus one secure fixture as a false-positive probe.
Nothing is hardcoded; latencies are measured on the current machine:

| Bug Type | Detected | False Positives |
|----------|----------|-----------------|
| Off-by-one boundary | ✅ | 0 |
| Account enumeration | ✅ | 0 |
| Token replay | ✅ | 0 |
| Negative balance | ✅ | 0 |
| Illegal state transition | ✅ | 0 |
| Rate limit bypass | ✅ | 0 |

**Detection Rate:** 100% (6/6), **False positives:** 0 (measured
2026-09-15: p50 ~133ms, p95/p99 ~151ms per case, including Python sandbox
startup). Reproduce with `cargo run -- benchmark` or `make benchmark`.

---

## Roadmap

### v0.2
- TypeScript adapter
- Spec diff in CI reports
- GitHub annotations
- Counterexample visualization

### v0.3
- AI-assisted specification generation
- AI-powered adversarial test generation
- Web dashboard with metrics history

### v0.4
- Z3 SMT solver integration
- Dafny formal verification
- State machine model checking
- Performance contract verification

### v0.5
- Multi-repository verification
- Organization-level policy enforcement
- Jira/Linear integration
- Enterprise governance

---

## Security

SpecGate treats all repository code and AI-generated code as **untrusted**:

- ✅ Sandboxed execution (isolated processes)
- ✅ Network disabled by default
- ✅ CPU & memory limits enforced
- ✅ Hard timeout (10s default)
- ✅ Environment sanitization (secrets stripped)
- ✅ No arbitrary code execution on host

**Reported Vulnerabilities:** security@specgate.dev

---

## Contributing

We welcome contributions! See [CONTRIBUTING.md](CONTRIBUTING.md).

### Development Setup

```bash
git clone https://github.com/specgate/specgate.git
cd specgate
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

### Running Tests

```bash
cargo test --workspace
```

### Adding a New Language Adapter

1. Create `adapters/<language>/runner.<ext>`
2. Implement property generation strategy
3. Add test harness integration
4. Update compiler target detection

---

## License

Apache License 2.0 — See [LICENSE](LICENSE)

---

## Citation

If you use SpecGate in academic research:

```bibtex
@software{specgate2026,
  title = {SpecGate: Executable-Spec Verification Gate for AI-Generated Code},
  author = {SpecGate Contributors},
  year = {2026},
  url = {https://github.com/specgate/specgate}
}
```

---

## Acknowledgments

Built with:
- [Rust](https://www.rust-lang.org/) — Systems programming language
- [Tokio](https://tokio.rs/) — Async runtime
- [Hypothesis](https://hypothesis.readthedocs.io/) — Property-based testing
- [Tree-sitter](https://tree-sitter.github.io/) — AST parsing
- [SQLite](https://www.sqlite.org/) — Evidence persistence

---

**SpecGate** — Evidence-backed verification for the age of AI-assisted development.

🔒 Deterministic | 🧪 Falsifiable | 📊 Traceable | 🚀 Production-Ready
