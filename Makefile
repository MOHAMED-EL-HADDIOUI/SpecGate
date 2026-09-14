.PHONY: all build test check lint fmt clean install demo benchmark docs

all: check test build

build:
	cargo build --release

test:
	cargo test --workspace

check:
	cargo check --workspace
	cargo fmt --all --check
	cargo clippy --workspace --all-targets -- -D warnings

lint:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

clean:
	cargo clean
	rm -rf .specgate/

install:
	cargo install --path crates/specgate-cli --locked

demo:
	cargo run --release -- verify --spec examples/demo-password-reset/specgate.yaml --repo examples/demo-password-reset

benchmark:
	cargo run --release -- benchmark

docs:
	cargo doc --workspace --no-deps --open

validate:
	cargo run --release -- validate specgate.yaml

verify:
	cargo run --release -- verify --spec specgate.yaml

server:
	cargo run --release -- server --port 8080

help:
	@echo "SpecGate Makefile"
	@echo ""
	@echo "Targets:"
	@echo "  all        - check + test + build"
	@echo "  build      - build release binary"
	@echo "  test       - run all tests"
	@echo "  check      - run all checks (fmt, clippy)"
	@echo "  lint       - run clippy linter"
	@echo "  fmt        - format code"
	@echo "  clean      - clean build artifacts"
	@echo "  install    - install CLI globally"
	@echo "  demo       - run password reset demo"
	@echo "  benchmark  - run benchmark suite"
	@echo "  docs       - generate and open documentation"
	@echo "  validate   - validate specification"
	@echo "  verify     - run verification pipeline"
	@echo "  server     - start REST API server"
