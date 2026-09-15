# Development

Prereqs: Rust 1.70+, Python 3.8+ (adapters), Node 16+ (TS adapters).

```bash
make check    # gate order: cargo check + cargo fmt --check + clippy -D warnings
cargo test --workspace            # all tests
cargo test --workspace --lib      # what CI runs (lib only)
cargo test -p <crate>             # single crate, e.g. -p specgate-verifier
RUST_LOG=debug cargo test -p <crate>  # with tracing logs

cargo run -- validate <spec>                                  # defaults to specgate.yaml
cargo run -- verify --spec <spec> --repo <path> [--seed 42] [--json] [--ci github] [--base X --head Y]
make demo     # verify --spec examples/demo-password-reset/specgate.yaml --repo examples/demo-password-reset
make benchmark # regression corpus; `benchmark` CLI subcommand takes no args
```

Conventional Commits required (`feat:/fix:/docs:/test:/chore:`). Run
`cargo fmt --all` before pushing. `Cargo.lock` is tracked (binary crate);
build with `--locked`. Never commit `.specgate/evidence.db`.
`specgate init` refuses to overwrite (exits 1). Sandbox strips secrets from
env — tests needing credentials must inject via files/args.
