# SpecGate Specification Language

YAML DSL, `version: "1"` top-level. See `specgate.yaml` and
`examples/demo-password-reset/specgate.yaml`.

```yaml
version: "1"
spec:
  id: password-reset
  version: "3"
target:
  repository: .
  paths: [reset.py]
  language: python
requirements:
  - id: token-expiration
    type: invariant
    description: "Reset tokens expire after 15 minutes"
    expression: "token.age_seconds <= 900"
    severity: critical
```

Requirement `type`: `invariant | property | precondition | postcondition |
example | contract | securityConstraint | performanceConstraint`. Keep `id`
unique. Expressions are Python-like (`amount > 0`, `len(x) >= 8`).

Validator diagnostics: `SG-SPEC-001` empty spec id, `SG-SPEC-002` duplicate
id, `SG-SPEC-003` contract without endpoint, `SG-SPEC-004` vague term without
executable content, `SG-SPEC-005` tautology (`x == x`), `SG-SPEC-006`
contradiction (e.g. `no-enumeration` vs `return 404`).
