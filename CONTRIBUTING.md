# Contributing to SpecGate

Thank you for your interest in contributing to SpecGate!

## Development Setup

### Prerequisites

- Rust 1.70+ (`rustup`)
- Python 3.8+ (for adapters)
- Node.js 16+ (for TypeScript adapters)
- SQLite 3 (bundled with rusqlite)

### Building from Source

```bash
git clone https://github.com/specgate/specgate.git
cd specgate
cargo build
cargo test
```

### Running Tests

```bash
# All tests
cargo test --workspace

# Specific crate
cargo test -p specgate-verifier

# With logging
RUST_LOG=debug cargo test
```

### Code Quality

Before submitting:

```bash
# Format
cargo fmt --all

# Lint
cargo clippy --workspace --all-targets -- -D warnings

# Check
cargo check --workspace
```

## Project Structure

```
crates/
├── specgate-core/         # Core types
├── specgate-spec/          # Validation
├── specgate-parser/        # YAML/JSON
├── specgate-compiler/      # Compiler
├── specgate-verifier/      # Orchestrator
├── specgate-property/      # Property testing
├── specgate-adversarial/   # Adversarial tests
├── specgate-sandbox/       # Isolation
├── specgate-git/           # Git integration
├── specgate-evidence/      # Evidence store
├── specgate-ci/            # CI providers
├── specgate-report/        # Reporting
└── specgate-cli/           # CLI + server
```

## Contribution Guidelines

### Submitting Pull Requests

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Add tests for new functionality
5. Run `cargo fmt` and `cargo clippy`
6. Commit with conventional commit messages
7. Push to your fork
8. Open a Pull Request

### Commit Messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat: add Z3 SMT solver integration
fix: correct counterexample shrinking for nested objects
docs: update installation instructions
test: add adversarial test suite for state machines
chore: update dependencies
```

### Adding a New Language Adapter

1. Create `adapters/<language>/`
2. Implement property generation
3. Add test harness
4. Update compiler language detection
5. Add integration tests
6. Document in README

### Reporting Issues

Use GitHub Issues with:
- Clear description
- Minimal reproducible example
- Expected vs actual behavior
- Environment details (OS, Rust version)

### Security Vulnerabilities

**Do not** open public issues for security vulnerabilities.

Email: security@specgate.dev

## Code of Conduct

Be respectful, inclusive, and professional.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
