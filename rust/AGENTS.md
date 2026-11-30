# rust/AGENTS.md

Commands: `cd rust && cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo clippy -p centarisone-core --no-default-features -- -D warnings && cargo test --workspace --all-features && cargo audit`

See [`rust/README.md`](README.md) for the workspace layout and [root `AGENTS.md`](../AGENTS.md)
for the rules shared across all three languages.
