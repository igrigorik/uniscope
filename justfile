# Common development tasks for uniscope.
# `tools/gate.sh` remains the single source of truth for CI and pre-commit
# hooks so contributors without `just` are never blocked.

# List available recipes
default:
    @just --list --unsorted

# Build the debug binary
build:
    cargo build --locked

# Build the stripped, LTO-optimized release binary
release:
    cargo build --release --locked
    @ls -lh target/release/uniscope

# Run the test suite (pass extra cargo-test args, e.g. `just test --test check_rules`)
test *args:
    cargo test --locked {{ args }}

# Format check + clippy with -D warnings (fast pre-test check)
lint:
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings

# Format Rust source files
fmt:
    cargo fmt

# Run the full CI / pre-commit gate (delegates to tools/gate.sh)
gate:
    ./tools/gate.sh

# Regenerate ```console transcripts across README.md, docs/, and skills/uniscope/
docs-update:
    UNISCOPE_UPDATE_DOCS=1 cargo test --locked --test doc_transcripts

# Check RustSec advisories and duplicate crate versions
audit:
    cargo audit
    cargo tree --locked --duplicates

# Verify crate packaging, 5-target third-party licence notices, and install.sh
package:
    #!/usr/bin/env bash
    set -euo pipefail
    cargo package --locked
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    for target in aarch64-apple-darwin x86_64-apple-darwin \
        x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
        x86_64-pc-windows-msvc; do
        python3 tools/third-party-notices.py --target "$target" --output "$tmp/notices-$target.txt"
        grep -q '^zstd-sys .*: zstd/LICENSE$' "$tmp/notices-$target.txt"
    done
    sh -n tools/install.sh
    ./tools/test-install.sh

# Break one line and verify a test catches it (wraps tools/mutate.sh)
mutate file anchor replacement *args:
    ./tools/mutate.sh {{ quote(file) }} {{ quote(anchor) }} {{ quote(replacement) }} {{ args }}

# Point git's hooksPath at tools/hooks so commits run tools/gate.sh
hooks:
    git config core.hooksPath tools/hooks

# Remove build artifacts
clean:
    cargo clean
