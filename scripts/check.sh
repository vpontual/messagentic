#!/usr/bin/env bash
# Every check, in order. Exit code 0 means everything passed; use it to gate commits.
set -euo pipefail
cd "$(dirname "$0")/../node"
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --locked
node --check ui/app.js
if [[ -n "${PLAYWRIGHT:-}" ]]; then
  node ../scripts/ui-check.cjs
else
  echo "skipping browser check (set PLAYWRIGHT=/path/to/node_modules/playwright)"
fi
echo "all checks passed"
