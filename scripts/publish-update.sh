#!/usr/bin/env bash
# Publish the current tree to the PUBLIC repository as ONE NEW COMMIT ON TOP of its existing history.
#
# Why this and not publish-fresh.sh: people clone the public repository and update it with `git pull`. A rewritten history (a fresh
# single-commit repository, a force-push) would break every one of those clones. publish-fresh.sh is only for the very first release.
# This script never rewrites anything: it clones the public repository, replaces its files with a leak-scanned export of this tree,
# commits on top, and (only with --push) pushes without force. If the public history has moved on in a way that makes the push a
# non-fast-forward, the push is refused and nothing is changed.
#
# usage: PUBLISH_NAME=... PUBLISH_EMAIL=<github noreply address> [PUBLISH_ALLOW=<file>] [PUBLISH_REMOTE=<url>] \
#          scripts/publish-update.sh [--push] [-m "message"] <patterns-file> <work-dir>
#   patterns-file: extended regexes, one per line, of what must never be published (kept OUTSIDE this repo).
#   work-dir:      must not exist; receives the prepared clone, so you can read the diff before anything is pushed.
#   -m:            the commit message; by default the subjects of the private commits made since the last public commit.
#   --push:        push the commit (no force). Without it the script stops after preparing the commit and showing what changed.
set -euo pipefail
push=0; msg=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --push) push=1; shift ;;
    -m) msg=${2:?-m needs a message}; shift 2 ;;
    *) break ;;
  esac
done
patterns=${1:?patterns file}
out=${2:?work dir}
remote=${PUBLISH_REMOTE:-https://github.com/vpontual/messagentic.git}
here="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "refusing: $1" >&2; rm -rf "${scan:-}"; exit 1; }
[[ -e "$out" ]] && { echo "refusing: $out exists" >&2; exit 1; }
[[ -z "$(git -C "$here" status --porcelain)" ]] || fail "uncommitted changes in $here"
: "${PUBLISH_NAME:?set PUBLISH_NAME}"; : "${PUBLISH_EMAIL:?set PUBLISH_EMAIL}"
[[ -r "$patterns" ]] || fail "can't read $patterns"
grep -qvE '^[[:space:]]*$' "$patterns" || fail "$patterns has no patterns"

"$here/scripts/check.sh"

git clone -q "$remote" "$out"
last=$(git -C "$out" log -1 --format=%cI)
# Replace every tracked file with the export of this tree (files removed here are removed there).
git -C "$out" rm -rq --ignore-unmatch . >/dev/null
git -C "$here" archive HEAD | tar -x -C "$out"

# The same scan as publish-fresh.sh, over the files, the file names and the commit message that will be published.
if [[ -z "$msg" ]]; then
  msg="Update"$'\n\n'"$(git -C "$here" log --since="$last" --format='- %s' | head -40)"
fi
scan="$(mktemp -d)"
cp -a "$out/." "$scan/"; rm -rf "$scan/.git"; printf '%s\n' "$msg" > "$scan/.commit-message"
if [[ -n "${PUBLISH_ALLOW:-}" ]]; then
  [[ -r "$PUBLISH_ALLOW" ]] || fail "can't read $PUBLISH_ALLOW"
  while IFS= read -r allowed; do
    [[ -z "$allowed" ]] && continue
    ALLOWED="$allowed" find "$scan" -type f -exec perl -pi -e 's/\Q$ENV{ALLOWED}\E/[allowed]/gi' {} +
  done < "$PUBLISH_ALLOW"
fi
rc=0; grep -rIniEf "$patterns" "$scan" || rc=$?
[[ $rc -eq 0 ]] && fail "private patterns found in the files above"
[[ $rc -eq 1 ]] || fail "the scan failed (grep exit $rc)"
rc=0; (cd "$scan" && find . -print | grep -iEf "$patterns") || rc=$?
[[ $rc -eq 0 ]] && fail "private patterns found in the file names above"
[[ $rc -eq 1 ]] || fail "the file-name scan failed (grep exit $rc)"
rm -rf "$scan"

git -C "$out" add -A
if git -C "$out" diff --cached --quiet; then echo "nothing to publish: the public repository already matches this tree"; exit 0; fi
git -C "$out" -c user.name="$PUBLISH_NAME" -c user.email="$PUBLISH_EMAIL" commit -q -m "$msg"
echo "prepared one commit on top of the public history ($(git -C "$out" rev-list --count HEAD) commits in all):"
git -C "$out" show --stat --format='%h %s' HEAD | head -40
if [[ $push -eq 1 ]]; then
  git -C "$out" push origin HEAD:main        # never --force: a non-fast-forward is refused
  echo "pushed to $remote"
  # The two repositories share no commits, so record which of ours each public commit came from: a tag published/<public sha> on the commit that was published
  # (best effort: the tag is for the maintainer's own records, and a failure here must not look like a failed publish).
  pub=$(git -C "$out" rev-parse --short HEAD)
  git -C "$here" tag "published/$pub" HEAD 2>/dev/null && git -C "$here" push -q origin "published/$pub" 2>/dev/null && echo "recorded: published/$pub = $(git -C "$here" rev-parse --short HEAD) in this repository" || true
else
  echo "not pushed. Read it:  git -C $out show   ·   publish it:  git -C $out push origin HEAD:main"
fi
