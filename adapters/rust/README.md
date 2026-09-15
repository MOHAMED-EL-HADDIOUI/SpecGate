# Rust adapter

Executes a target package's own test suite (`cargo test -p <package> --lib`,
package derived from the `crates/<package>/...` target path) inside the
sandbox and reports real pass/fail counts. Zero tests run → `SKIPPED`, never
a vacuous `PASS`.

Selected automatically for `rust` targets (`.rs` files). Requires `cargo` on
`PATH`; bounded by the sandbox timeout.
