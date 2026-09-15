# SpecGate Threat Model

## Assets

- Verification verdict (PASS / FAIL / INCONCLUSIVE) consumed by CI merge gates.
- Evidence bundles + SQLite store (`.specgate/evidence.db`) with hash chain.
- Repository source under verification (untrusted).
- CI secrets available in the runner environment.

## Adversaries

1. **Malicious AI-generated code** — attempts sandbox escape, secret
   exfiltration, resource exhaustion (fork bomb, infinite loop, memory blowup),
   filesystem escape, dependency execution via setup scripts.
2. **Malicious specification** — attempts secret exfiltration through crafted
   expressions, path traversal in `target.paths`, oversized payloads.
3. **Supply-chain attacker** — poisons dependencies or lockfile; modifies
   evidence store to flip FAIL into PASS after the fact.
4. **Insider** — edits prior runs or chain hashes to hide a regression.

## Controls

- **Sandboxed execution** (`specgate-sandbox`): process isolation, network
  disabled by default, CPU/memory limits, hard timeout (10s per task default,
  15s adversarial, 30s mutation), 2MB output cap, environment sanitization
  (strips `*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*`, `*AUTH*`; whitelists
  only essential OS vars).
- **Fail-safe verdicts**: `INCONCLUSIVE` never becomes `PASS`; `SKIPPED`
  never counts as passed; vacuous PASS is a bug.
- **Tamper-evident audit**: SHA-256 `spec_hash`, `source_hash`,
  `dependency_hash`, `test_plan_hash`, `result_hash` per run plus
  `compute_chain_hash(previous)` chaining; `verify_audit_chain()` detects edits.
- **Supply-chain recording**: source tree hash + dependency marker recorded in
  every bundle; replay reproduces bit-for-bit from spec version + commit +
  seed + toolchain + lockfile.
- **Secret redaction**: reports reference requirement IDs and key names, never
  secret values; sandbox env never forwards credentials.

## Out of scope

- SpecGate proves conformance to the **stated specification**, not absolute
  correctness or universal security. A `PASS` with an incomplete spec is
  still incomplete verification. Mutation score and coverage are reported so
  reviewers can see the gap.
