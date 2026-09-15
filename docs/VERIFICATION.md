# Verification Pipeline

`VerificationEngine::verify()` (`crates/specgate-verifier`):

1. Parse spec (`specgate-parser`) → validate (`specgate-spec`, SG-SPEC-001…006).
2. Compile to `VerificationPlan` (`specgate-compiler`).
3. Git diff analysis + requirement→code traceability (`specgate-git`).
4. Execute tasks in `ProcessSandbox` (10s timeout, 512MB, no network,
   sanitized env, 2MB output cap).
5. Property execution (Python harness via sandbox; TS static analysis; Rust
   static checks) + adversarial attacks (`specgate-adversarial`) + mutation
   suite.
6. Honest tally: `SKIPPED` never counts as passed; adversarial counted
   separately; `INCONCLUSIVE` never becomes `PASS`.
7. Evidence bundle with SHA-256 manifest + chain hash → SQLite store.

Replay: `specgate replay <run-id>` re-executes with recorded spec version +
commit + seed + toolchain and compares status/counters (`NON_REPRODUCIBLE`
on divergence).
