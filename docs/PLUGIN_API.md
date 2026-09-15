# Plugin / Adapter API

## Language adapters

Create `adapters/<lang>/runner.<ext>` following the honesty protocol:

- `cases_tested` counts **real target invocations**.
- `PASS` only if ≥ 1 real check executed; otherwise `SKIPPED`, never vacuous
  `PASS`.
- Support `"mode": "quick"` (targeted probes) and `"deep"` (seeded sweep +
  Hypothesis/fast-check where available).

Wire language detection in `SpecCompiler::infer_language`, add integration
tests, document in `README.md`.

## Verifier traits

- `Sandbox::execute` (`specgate-sandbox`) — isolated backends.
- `CIProvider::report_status / publish_annotations` (`specgate-ci`) —
  GitHub/GitLab/CLI.
- `FormalVerifier::verify` (`specgate-core`) — Z3/Dafny/TLA+ obligations.
- `ArtifactStore` concept — local filesystem MVP (`EvidenceStore` SQLite);
  S3/MinIO/GCS later.
