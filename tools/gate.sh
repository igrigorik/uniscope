#!/usr/bin/env bash
# The gate: format, lints, docs, tests, and the fixture redaction check.
# Green is necessary, never sufficient — someone who did not write the
# change should also try to break it (see AGENTS.md, "Before you say done").
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked
cargo test --locked
python3 tests/test_fixtures_redacted.py

echo "GATE GREEN"
