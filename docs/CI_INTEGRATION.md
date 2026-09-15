# CI Integration

## GitHub Actions

Workflow: `.github/workflows/specgate.yml` — `build --release --locked` →
`test --workspace --lib` → `validate specgate.yaml` → `verify --ci github
--base <base> --head <sha>` (`continue-on-error: true`, then explicit
"Block merge on failure" step). Uploads `.specgate/evidence.db` as
`specgate-evidence` (30d retention). Provider writes `$GITHUB_STEP_SUMMARY`
PR summary, `$GITHUB_OUTPUT` outputs, and `::error` / `::notice` annotations
with counterexamples.

Reproduce PR failures locally:

```bash
cargo run -- verify --spec specgate.yaml --repo . --base <base> --head <sha>
```

## GitLab

`GitLabCIProvider` emits `gl-code-quality-report.json` entries per failure.
Select provider with `specgate verify --ci gitlab`.
