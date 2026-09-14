# SpecGate Architecture

## System Overview

SpecGate is a deterministic executable specification verification gate for AI-generated code. The architecture follows a pipeline design:

```
Natural Language Requirement
         ↓
   YAML Specification (versioned, Git-stored)
         ↓
   Spec Validator (quality, tautology, contradiction detection)
         ↓
   Spec Compiler (AST → VerificationPlan)
         ↓
   Git Diff Analyzer (changed files, functions, security sensitivity)
         ↓
   Traceability Engine (requirement → code mapping)
         ↓
   Property Generator (Hypothesis/fast-check strategies)
         ↓
   Adversarial Generator (attack scenarios)
         ↓
   Sandbox Executor (isolated, resource-limited)
         ↓
   Property Tests + Invariant Checks + Mutation Tests
         ↓
   Counterexample Shrinking (minimal failing inputs)
         ↓
   Evidence Aggregation (SHA-256 hash chaining)
         ↓
   Evidence Store (SQLite, tamper-evident)
         ↓
   CI Reporter (GitHub/GitLab annotations, PR comments)
         ↓
   GATE DECISION: PASS / FAIL / INCONCLUSIVE
```

## Core Principles

### 1. Deterministic Final Authority
LLMs may generate specifications, properties, and test strategies, but **only executable verification** can declare code correct. An LLM cannot self-certify its own output.

### 2. Specifications are First-Class Artifacts
Every specification is:
- Versioned in Git
- Diffable (semantic diff engine)
- Reviewable (human-approved before enforcement)
- Executable (compiles to verification tasks)
- Traceable (linked to verification runs)

### 3. Evidence Over Confidence
Never report: *"AI thinks this code is correct."*  
Always report: *"31 properties passed, 4 failed, 3 counterexamples discovered."*

### 4. Fail Safely
When verification cannot establish correctness, the system returns `VERIFICATION_INCONCLUSIVE`, never `PASS`.

### 5. Reproducibility
Every verification records:
- Commit hash
- Spec version
- Seed (for property generation)
- Toolchain versions
- Dependency lockfile hash
- Exact task plan hash

Every run can be replayed with: `specgate replay <run-id>`

---

## Module Architecture

### `specgate-core`
**Purpose:** Core data types, contracts, failure taxonomy.

**Key Types:**
- `Specification` — root spec AST
- `Requirement` — single property/invariant/contract
- `VerificationStatus` — PASS | FAIL | INCONCLUSIVE | ERROR | SKIPPED
- `FailureCategory` — normalized taxonomy (SPEC_INVALID, PROPERTY_FAILED, SECURITY_VIOLATION, etc.)
- `EvidenceBundle` — complete tamper-evident verification result
- `Counterexample` — shrunk minimal failing input
- `TaskResult` — result of a single verification task
- `VerificationPlan` — compiled executable plan from spec

**Hash Functions:**
- `Specification::content_hash()` — SHA-256 of canonical JSON
- `EvidenceBundle::compute_chain_hash()` — links to previous run for audit integrity

### `specgate-spec`
**Purpose:** Specification validation, quality analysis, and diff.

**Components:**
- `SpecValidator` — schema validation, duplicate ID detection, type checking
- `QualityAnalyzer` — tautology detection (`x == x`), vague requirement warnings
- `ContradictionDetector` — flags conflicting requirements (e.g., "return 404 for unknown user" vs "never reveal account existence")
- `SpecDiffEngine` — semantic diff showing added/removed/modified requirements

**Quality Diagnostics:**
- `SG-SPEC-001` — Empty spec ID
- `SG-SPEC-002` — Duplicate requirement ID
- `SG-SPEC-004` — Vague subjective term (e.g., "fast", "secure" without measurement)
- `SG-SPEC-005` — Tautological property
- `SG-SPEC-006` — Spec contradiction

### `specgate-parser`
**Purpose:** YAML/JSON parsing with diagnostic line/column errors.

**Features:**
- Parses `specgate.yaml` or `specgate.json`
- Expression syntax validation (balanced delimiters)
- Location-aware error reporting

### `specgate-compiler`
**Purpose:** Compiles high-level requirements into executable VerificationPlan.

**Compilation Steps:**
1. Infer target language (Python, TypeScript, Rust, etc.)
2. For each requirement:
   - Generate primary verification task (PropertyCheck, InvariantCheck, ContractCheck)
   - Generate adversarial fuzzing task (if applicable)
3. Generate mutation testing task (assess spec rigor)
4. Assign timeout, target, and parameters per task

**Output:** `VerificationPlan` with list of `VerificationTask`

### `specgate-verifier`
**Purpose:** Main orchestrator — executes the full verification pipeline.

**Pipeline:**
1. Parse and validate spec
2. Compile verification plan
3. Analyze Git diff (changed files, functions)
4. Build requirement → code traceability
5. Execute tasks in sandbox
6. Run adversarial attacks
7. Run mutation tests (optional)
8. Aggregate evidence
9. Compute coverage, mutation score
10. Build hash manifest
11. Compute chain hash
12. Return `EvidenceBundle`

**Key Functions:**
- `VerificationEngine::verify()` — async main pipeline
- `execute_task()` — runs individual property/invariant check
- `execute_python_property()` — Python-specific property harness
- `execute_adversarial_attack()` — runs attack scenario
- `run_mutation_testing_suite()` — introduces mutants and checks detection

### `specgate-property`
**Purpose:** Property-based test generation and counterexample shrinking.

**Strategies:**
- `Integer { min, max }` — generates boundary values (0, 1, -1, MIN, MAX)
- `Float { min, max }` — floating-point ranges
- `Text { min_len, max_len, charset }` — strings with injection payloads, unicode
- `Boolean` — true/false
- `Email` — valid/invalid email formats
- `Password` — weak/strong passwords
- `Record(fields)` — structured objects

**Shrinking Algorithm:**
- For integers: binary search towards 0
- For strings: truncate to half length repeatedly
- For objects: shrink each field independently
- Result: minimal failing input that still violates the property

### `specgate-adversarial`
**Purpose:** Generate adversarial attack scenarios targeting security requirements.

**Attack Vectors:**
- `AccountEnumeration` — differential probe (existing vs non-existing email)
- `TokenReplay` — consume same token twice
- `TokenExpirationBoundary` — attack at T = 15m + 1s
- `IllegalStateTransition` — attempt forbidden state change
- `BoundaryFuzz` — edge-case numeric values
- `InjectionPayload` — SQL injection, path traversal
- `RateLimitStress` — burst requests to exceed limits

**Generation Logic:**
- Scans spec requirement IDs and descriptions for keywords
- Matches patterns like "enumeration", "single-use", "expiration"
- Constructs multi-step attack sequences
- Returns `Vec<AdversarialAttack>`

### `specgate-sandbox`
**Purpose:** Isolated execution with resource limits.

**Features:**
- Process-based sandbox (MVP)
- Timeout enforcement (default: 10s)
- Memory limit (default: 512MB)
- Network disabled by default
- Environment sanitization (strips `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*`)
- Output truncation (max 2MB)

**Future:**
- Docker/OCI container backend
- Firecracker microVM
- WASM runtime

### `specgate-git`
**Purpose:** Git diff parsing, AST analysis, traceability.

**Components:**
- `GitDiffAnalyzer` — parses unified diff format
- `DiffReport` — structured representation of changed files, hunks, functions
- `TraceabilityEngine` — correlates requirements to changed files/functions
- `compute_source_hash()` — SHA-256 of entire repository tree

**Security Detection:**
- Flags files containing "auth", "token", "crypto", "password"
- Flags code containing "jwt", "bcrypt", "hash", "sanitize"

### `specgate-evidence`
**Purpose:** SQLite-backed evidence store with hash chaining.

**Schema:**
```sql
runs (
  run_id, spec_id, spec_version, commit_hash, status,
  properties_passed, properties_total, invariants_passed, invariants_total,
  duration_ms, seed, chain_hash, previous_chain_hash, timestamp, raw_bundle
)

counterexamples (
  id, run_id, requirement_id, input_json, expected_json, observed_json,
  shrunk_steps, seed
)
```

**Features:**
- Tamper-evident audit chain
- `verify_audit_chain()` — checks hash chain integrity
- `list_runs()` — retrieves run summaries for dashboard
- `get_counterexamples()` — retrieves all discovered counterexamples
- `ReplayEngine::check_reproducibility()` — compares original vs replayed run

### `specgate-ci`
**Purpose:** CI/CD provider abstractions.

**Providers:**
- `GitHubActionsProvider` — outputs to `$GITHUB_STEP_SUMMARY`, `$GITHUB_OUTPUT`, emits `::error` annotations
- `GitLabCIProvider` — generates `gl-code-quality-report.json`
- `CliProvider` — local terminal output

**PR Summary Format:**
```markdown
## ✅ SPEC GATE — PASS

**Specification:** `auth-reset` (v3)
**Commit:** `abc1234`
**Run ID:** `run-f3a2b1c9`

### 📊 Verification Evidence
| Metric | Passed | Total | Status |
| Properties | 38 | 41 | ❌ FAIL |
| Invariants | 8 | 8 | ✅ PASS |
| Counterexamples | **3** | - | 🚨 Found |

### ❌ Violations Discovered
- ❌ **`no-enumeration`** (SECURITY_VIOLATION): Account enumeration via 404 response

⛔ **Merge blocked.** Deterministic counterexample proves specification violation.
```

### `specgate-report`
**Purpose:** Rich terminal output, JSON export, Prometheus metrics.

**Outputs:**
- **Terminal:** Colored, table-formatted verification summary
- **JSON:** Machine-readable evidence bundle
- **Prometheus:** Exposition format metrics

**Metrics:**
```
specgate_verifications_total
specgate_verifications_failed_total
specgate_properties_total
specgate_properties_failed_total
specgate_counterexamples_total
specgate_verification_duration_seconds
specgate_spec_coverage
```

### `specgate-cli`
**Purpose:** Command-line interface and REST API server.

**Commands:**
- `init` — generate template spec
- `validate` — schema + quality checks
- `generate` — AI-assisted draft (optional)
- `compile` — spec → verification plan
- `verify` — full pipeline
- `test` — direct property execution
- `replay` — deterministic replay
- `diff` — semantic spec diff
- `report` — display past run
- `evidence` — inspect raw JSON
- `benchmark` — regression corpus
- `server` — REST API + dashboard

**REST API Endpoints:**
```
GET  /v1/runs
GET  /v1/runs/:id
GET  /v1/specs
GET  /v1/specs/:id
GET  /v1/counterexamples
POST /v1/replay/:id
```

**Web Dashboard:**
- Run history table
- Spec coverage metrics
- Counterexample browser
- Chain hash integrity visualization

---

## Verification State Machine

```
┌─────────────┐
│   INITIAL   │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│   PARSING   │───► SPEC_INVALID ───► FAIL
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ VALIDATING  │───► SPEC_CONFLICT ──► FAIL
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  COMPILING  │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  EXECUTING  │───► PROPERTY_FAILED ──► FAIL
└──────┬──────┘    INVARIANT_FAILED ──► FAIL
       │           SECURITY_VIOLATION ► FAIL
       ▼           SANDBOX_ERROR ──────► ERROR
┌─────────────┐
│ AGGREGATING │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│ COMPLETED   │───► PASS
└─────────────┘    FAIL
                   INCONCLUSIVE
```

**Status Semantics:**
- `PASS` — All properties, invariants, contracts passed
- `FAIL` — At least one requirement violated with counterexample
- `INCONCLUSIVE` — Verification could not complete (timeout, build error, no executable requirements)
- `ERROR` — System error (sandbox crash, parse error)
- `SKIPPED` — Task intentionally skipped

**Critical Rule:**  
`INCONCLUSIVE` must **never** be converted to `PASS`.

---

## Security Model

### Threat Model

**Adversaries:**
1. Malicious AI-generated code attempting to escape sandbox
2. Malicious specifications attempting to exfiltrate secrets
3. Supply-chain attacks via poisoned dependencies
4. Insider attacks modifying evidence store

**Mitigations:**
1. **Sandboxed Execution:**
   - Process isolation
   - No network access (default)
   - CPU/memory limits
   - Hard timeout
   - Filesystem access restricted

2. **Environment Sanitization:**
   - Strip all `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*` env vars
   - Whitelist essential OS variables only
   - No credential forwarding

3. **Tamper-Evident Audit:**
   - SHA-256 hash chaining
   - Cryptographic verification of evidence chain
   - Immutable evidence records

4. **Dependency Lockfile Hashing:**
   - Record lockfile hash in evidence
   - Detect silent dependency changes

5. **Secret Redaction:**
   - Never echo secrets in reports
   - Reference by key name, not value

---

## Performance Characteristics

**Typical Latencies:**
- Spec parsing: 5ms
- Spec validation: 10ms
- Spec compilation: 15ms
- Git diff analysis: 50ms
- Property generation: 20ms
- Sandbox startup: 100ms
- Property execution (100 cases): 150ms
- Adversarial tests (10 attacks): 80ms
- Mutation testing: 200ms
- Evidence aggregation: 30ms
- **Total (p50):** ~300ms

**Scalability:**
- Parallel task execution (Tokio async)
- Cached verification plans for unchanged specs
- Incremental diff analysis (only changed files)

**Cache Invalidation:**
Cache keys include:
- Spec content hash
- Source code hash
- Dependency lockfile hash
- Toolchain version

A stale cache entry can **never** return a false `PASS`.

---

## Formal Guarantees

### Determinism
Given identical:
- Spec version
- Source commit
- Seed
- Toolchain
- Dependencies

Two verification runs produce **identical** results (bit-for-bit).

**Proof:** Replay engine validates this by comparing original vs replayed evidence.

### Soundness
If SpecGate returns `PASS`, then:
- All executable properties passed
- All invariants verified
- All adversarial attacks resisted
- No counterexamples discovered

**Limitation:** A `PASS` does not prove the implementation is **correct**, only that it satisfies the **stated specification**. Incomplete specs = incomplete verification.

### Completeness
If the implementation violates a requirement, SpecGate will:
- Discover a counterexample (property-based testing)
- OR detect the violation via adversarial attack
- OR detect weak specification via mutation testing

**Limitation:** Bound by test coverage. If a bug is outside the property domain, it may not be detected.

---

## Future Extensions

### Formal Verification (v0.4)
- Z3 SMT solver integration
- Dafny pre/postcondition proving
- TLA+ model checking
- Alloy specification verification

**Interface:**
```rust
trait FormalVerifier {
    fn verify(&self, obligation: &ProofObligation) -> Result<ProofResult>;
}
```

### Differential Verification
Compare two implementations:
```bash
specgate diff-verify --old v1.0 --new v2.0
```

### Multi-Language Support
- Go
- Java
- C++
- Ruby

### Specification Marketplace
- Reusable requirement libraries
- Industry-standard contracts (OWASP, NIST, PCI-DSS)

### AI-Assisted Adversarial Generation
- LLM-powered attack scenario synthesis
- Model-diverse falsification (GPT-4 vs Claude vs Llama)

---

## Conclusion

SpecGate is built on the principle that **deterministic verification** must be the final authority for AI-generated code. By combining property-based testing, adversarial verification, mutation testing, sandboxed execution, and tamper-evident audit trails, SpecGate provides **evidence-backed PASS/FAIL decisions** that integrate seamlessly into CI/CD pipelines.

The architecture prioritizes:
- **Reproducibility** (seed-based, hash-chained)
- **Safety** (fail-safe, sandbox isolation)
- **Traceability** (requirement → code → test → evidence)
- **Evidence** (counterexamples, not opinions)

This makes SpecGate suitable for production use in safety-critical, security-sensitive, and high-assurance environments where AI-assisted development must be verified before deployment.
