default: build test lint format docs

build:
  cargo build --workspace --all-targets

test:
  cargo test --workspace --all-targets
  cargo test --workspace --doc

lint:
  cargo clippy --workspace --all-targets -- -D warnings

format:
  cargo fmt --all -- --check

docs:
  cargo doc --workspace --no-deps --all-features