# Benchmarks

`specgate benchmark` runs a **live** regression corpus (no hardcoded
results): six vulnerable fixtures (off-by-one, account enumeration, token
replay, negative balance, illegal paid→cancelled transition, rate-limit
bypass) are each verified with `VerificationEngine::verify(seed=42)` in an
isolated temp dir, plus one secure fixture as a false-positive probe.

Reported: bugs tested, bugs detected (status == FAIL), false positives
(secure fixture FAILs), and p50/p95/p99 of real verification durations.
Methodology and per-case verdicts print to the terminal; numbers are
measured on the current machine, not copied from documentation.
