# Reproducibility

Determinism inputs recorded in every bundle: spec version + content hash,
commit, `--seed` (default 42), toolchain (`rustc`, `cargo`, `python`,
`node`, OS/arch), source tree hash, test-plan hash, environment
(hostname, CPUs, memory, CI env).

`specgate replay <run-id>` (defaults `--db .specgate/evidence.db`) reloads
the original bundle and re-verifies with the recorded seed/commit/chain
parent, then `ReplayEngine::check_reproducibility` compares status and
failure/counterexample counts. Divergence is reported as `NON_REPRODUCIBLE`,
never silently passed.

`.specgate/evidence.db` is runtime state (gitignored); CI uploads it as an
artifact instead of committing it.
