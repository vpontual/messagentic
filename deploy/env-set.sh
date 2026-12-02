#!/usr/bin/env bash
# Set one value in deploy/.env without the value ever appearing on a command line, in shell history or in a transcript:
# it is read from standard input (first line).
#
#   ./env-set.sh CLOUDFLARE_TUNNEL_TOKEN < ~/.messagentic-tunnel-token
#   ./env-set.sh MESSAGENTIC_HANDLE <<< 'you@messagentic.example.com'      # a non-secret value can be passed this way
#
# Creates .env from .env.example if it doesn't exist, keeps it readable only by you, and replaces an existing line for the key.
set -euo pipefail
cd "$(dirname "$0")"
key=${1:?usage: env-set.sh KEY < value-file}
[[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || { echo "env-set: not a variable name: $key" >&2; exit 1; }
IFS= read -r value || true
[[ -n "$value" ]] || { echo "env-set: no value on standard input; nothing changed" >&2; exit 1; }
[[ "$value" != *$'\r'* ]] || { echo "env-set: the value contains a carriage return; nothing changed" >&2; exit 1; }
umask 077
[[ -f .env ]] || cp .env.example .env
chmod 600 .env
tmp=$(mktemp .env.XXXXXX)
trap 'rm -f "$tmp"' EXIT
{ grep -v "^${key}=" .env || true; printf '%s=%s\n' "$key" "$value"; } > "$tmp"
mv "$tmp" .env
trap - EXIT
echo "env-set: $key set in deploy/.env"
