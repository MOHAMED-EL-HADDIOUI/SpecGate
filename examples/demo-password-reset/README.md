# Demo: Password Reset Verification Gate

Canonical end-to-end fixture for SpecGate.

- `reset.py` — **secure** implementation. Verification must **PASS**.
- `vulnerable.py` + `vulnerable.specgate.yaml` — deliberately vulnerable
  AI-generated regression (enumeration via 404, token replay, missing
  expiration check). Verification must **FAIL** with counterexamples.
- `specgate.yaml` — executable specification (v3) targeting `reset.py`.

```bash
# Secure implementation → PASS
cargo run -- verify --spec examples/demo-password-reset/specgate.yaml --repo examples/demo-password-reset

# Vulnerable regression → FAIL (merge blocked) with counterexample:
#   POST /reset existing email → 202, unknown email → 404 (expected both → 202)
cargo run -- verify --spec examples/demo-password-reset/vulnerable.specgate.yaml --repo examples/demo-password-reset
```
