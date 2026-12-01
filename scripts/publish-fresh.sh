#!/usr/bin/env bash
# Build a single-commit copy of the current HEAD for a public repository, so private history
# never leaves. Refuses if any pattern from a private list matches the tree.
#
# usage: PUBLISH_NAME=... PUBLISH_EMAIL=<github noreply address> [PUBLISH_ALLOW=<file>] \
#          scripts/publish-fresh.sh <patterns-file> <output-dir>
#   patterns-file: one extended regex per line (kept OUTSIDE this repo: it lists what must
#                  never be published, which is itself private).
#   output-dir:    must not exist; receives a fresh git repository with one commit.
set -euo pipefail
patterns=${1:?patterns file}
out=${2:?output dir}
here="$(cd "$(dirname "$0")/.." && pwd)"
[[ -e "$out" ]] && { echo "refusing: $out exists" >&2; exit 1; }
[[ -z "$(git -C "$here" status --porcelain)" ]] || { echo "refusing: uncommitted changes" >&2; exit 1; }

"$here/scripts/check.sh"

# The pattern list must exist and contain at least one pattern; anything else could
# silently scan nothing.
[[ -r "$patterns" ]] || { echo "refusing: can't read $patterns" >&2; exit 1; }
grep -qvE '^[[:space:]]*$' "$patterns" || { echo "refusing: $patterns has no patterns" >&2; exit 1; }

mkdir -p "$out"
git -C "$here" archive HEAD | tar -x -C "$out"
scan="$(mktemp -d)"
fail() { echo "refusing: $1" >&2; rm -rf "$out" "$scan"; exit 1; }
# Optional PUBLISH_ALLOW: a file of exact strings that are meant to be public even though a
# pattern matches them (e.g. the repository's own URL). They're blanked in a scratch copy
# that gets scanned; the published files are untouched.
cp -a "$out/." "$scan/"
if [[ -n "${PUBLISH_ALLOW:-}" ]]; then
  [[ -r "$PUBLISH_ALLOW" ]] || fail "can't read $PUBLISH_ALLOW"
  while IFS= read -r allowed; do
    [[ -z "$allowed" ]] && continue
    ALLOWED="$allowed" find "$scan" -type f -exec perl -pi -e 's/\Q$ENV{ALLOWED}\E/[allowed]/gi' {} +
  done < "$PUBLISH_ALLOW"
fi
# Case-insensitive, over file contents and file paths. grep exits 0 on a match, 1 on none
# and 2 on any error (bad regex, unreadable file): only 1 lets the release through.
rc=0; grep -rIniEf "$patterns" "$scan" || rc=$?
[[ $rc -eq 0 ]] && fail "private patterns found in the files above"
[[ $rc -eq 1 ]] || fail "the scan failed (grep exit $rc)"
rc=0; (cd "$out" && find . -path ./.git -prune -o -print | grep -iEf "$patterns") || rc=$?
[[ $rc -eq 0 ]] && fail "private patterns found in the file names above"
[[ $rc -eq 1 ]] || fail "the file-name scan failed (grep exit $rc)"
rm -rf "$scan"
git -C "$out" init -q -b main
git -C "$out" add -A
git -C "$out" -c user.name="${PUBLISH_NAME:?set PUBLISH_NAME}" -c user.email="${PUBLISH_EMAIL:?set PUBLISH_EMAIL}" \
  commit -q -m "Initial public release"
echo "fresh repository ready at $out ($(git -C "$out" rev-parse --short HEAD))"
