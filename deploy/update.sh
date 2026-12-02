#!/usr/bin/env bash
# Update a Messagentic node in place: back up its data, fetch the new version, restart it, wait until
# it reports healthy, and put the old version and data back if it doesn't.
#
#   deploy/update.sh            update to the newest release (git tag vX.Y.Z), or the tip of the branch if the project has no tags
#   deploy/update.sh --check    only say whether a newer version is available
#
# Run it from a clone of this repository, on the machine that runs the node. It uses the compose project in
# this directory (set COMPOSE_FILE to use another). Backups are kept in ./backups (readable only by you).
#
# What it guarantees:
#   * nothing is changed before the new version has been fetched and built, and before the tools it needs are present;
#   * if anything fails while the node is stopped, the node is started again on the OLD version;
#   * the tunnel (cloudflared) is stopped while the node is swapped, so no sender is told "delivered" by a version that
#     is about to be rolled back;
#   * a schema upgrade is one-way (an older node refuses a newer database), so a failed update is undone by restoring the
#     backup, and the data the failed version wrote is kept aside in backups/failed-*.tgz rather than deleted.
set -euo pipefail
cd "$(dirname "$0")"

SERVICE=messagentic
TUNNEL=cloudflared
WAIT_SECS=${WAIT_SECS:-120}
say() { printf '%s\n' "$*"; }
die() { printf 'update: %s\n' "$*" >&2; exit 1; }
command -v docker >/dev/null || die "docker is not installed"

prebuilt=${MESSAGENTIC_IMAGE:-}
[[ -z "$prebuilt" && -f .env ]] && prebuilt=$(sed -n 's/^MESSAGENTIC_IMAGE=//p' .env | tail -1)

in_git=0; git rev-parse --git-dir >/dev/null 2>&1 && in_git=1
latest_tag() { git tag -l 'v[0-9]*' --sort=-v:refname | head -1; }

if [[ "${1:-}" == "--check" ]]; then
  [[ -z "$prebuilt" ]] || die "--check looks at git; you run a prebuilt image ($prebuilt): use \`docker compose pull\`"
  [[ $in_git -eq 1 ]] || die "this is not a git checkout"
  git fetch --tags --quiet
  tag=$(latest_tag)
  if [[ -n "$tag" ]]; then
    [[ "$(git rev-parse HEAD)" == "$(git rev-list -n1 "$tag")" ]] && say "up to date ($tag)" || say "a newer release is available: $tag. Run deploy/update.sh"
  else
    behind=$(git rev-list --count HEAD..@{u} 2>/dev/null || echo "?")
    [[ "$behind" == "0" ]] && say "up to date" || say "$behind new commit(s) available: run deploy/update.sh"
  fi
  exit 0
fi

compose_id() { docker compose ps -aq "$1" 2>/dev/null | head -1; }
running() { [[ -n "$(docker compose ps -q "$1" 2>/dev/null | head -1)" ]]; }

prev_ref=""
if [[ -z "$prebuilt" && $in_git -eq 1 ]]; then prev_ref=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD); fi
restore_checkout() { [[ -n "$prev_ref" ]] && git checkout -q "$prev_ref" 2>/dev/null || true; }

fetch() {
  if [[ -n "$prebuilt" ]]; then docker compose pull "$SERVICE"; return; fi
  [[ $in_git -eq 1 ]] || die "this is not a git checkout (and MESSAGENTIC_IMAGE is not set)"
  git fetch --tags --quiet
  local tag; tag=$(latest_tag)
  if [[ -n "$tag" ]]; then git checkout -q "$tag"; else git pull --ff-only; fi
  docker compose build "$SERVICE" || { restore_checkout; die "the new version did not build; nothing was changed"; }
}

cid=$(compose_id "$SERVICE")
if [[ -z "$cid" ]]; then
  say "no node found here: fetching and starting it"
  fetch; docker compose up -d "$SERVICE"
  exit 0
fi

volume=$(docker inspect "$cid" --format '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Name}}{{end}}{{end}}')
[[ -n "$volume" ]] || die "can't find the node's data volume"
old_image=$(docker inspect "$cid" --format '{{.Image}}')
tag=$(docker inspect "$cid" --format '{{.Config.Image}}')
# A node that was built from source and is now switched to a published image (MESSAGENTIC_IMAGE) is updated to that image, not compared with its old local tag.
[[ -n "$prebuilt" ]] && tag="$prebuilt"

# 1. Everything the update needs, before anything is stopped: the helper image, room for the backup, the new version.
docker image inspect alpine >/dev/null 2>&1 || docker pull -q alpine >/dev/null || die "can't get the 'alpine' image used for the backup; nothing was changed"
mkdir -p backups && chmod 700 backups
need_kb=$(docker run --rm -v "$volume":/data:ro alpine du -sk /data | cut -f1)
free_kb=$(df -Pk backups | awk 'NR==2 {print $4}')
(( free_kb > need_kb * 3 + 51200 )) || die "not enough free disk for a backup (need about $(( need_kb * 3 / 1024 + 50 )) MB); nothing was changed"
fetch
new_image=$(docker image inspect "$tag" --format '{{.Id}}')
if [[ "$new_image" == "$old_image" ]]; then say "already running the newest version"; exit 0; fi

# 2. From here the node is down: whatever fails, start the OLD version again.
stamp=$(date +%Y%m%d-%H%M%S)
backup="messagentic-data-$stamp.tgz"
swapped=0
back_to_old() {
  docker tag "$old_image" "$tag" 2>/dev/null || true
  restore_checkout
  docker compose up -d --no-build "$SERVICE" >/dev/null 2>&1 || true
  running "$TUNNEL" || docker compose start "$TUNNEL" >/dev/null 2>&1 || true
}
on_exit() { local rc=$?; if [[ $rc -ne 0 && $swapped -eq 0 ]]; then say "update failed before the new version started: starting the old version again" >&2; back_to_old; fi; }
trap on_exit EXIT

had_tunnel=0; running "$TUNNEL" && had_tunnel=1
[[ $had_tunnel -eq 1 ]] && docker compose stop "$TUNNEL"
docker compose stop "$SERVICE"
docker run --rm -v "$volume":/data:ro -v "$PWD/backups":/out alpine \
  sh -c "umask 077; tar czf /out/$backup -C /data . && chown $(id -u):$(id -g) /out/$backup"
[[ -s "backups/$backup" ]] || die "the backup is empty"
say "backup written: deploy/backups/$backup"

# 3. Start the new version and wait for its own health check, with the tunnel still off.
healthy() {
  for ((i = 0; i < WAIT_SECS; i += 2)); do
    c=$(docker compose ps -q "$SERVICE" 2>/dev/null | head -1)
    [[ -n "$c" ]] && [[ "$(docker inspect "$c" --format '{{.State.Health.Status}}' 2>/dev/null)" == "healthy" ]] && return 0
    sleep 2
  done
  return 1
}
swapped=1
docker compose up -d --no-build "$SERVICE"
if healthy; then
  [[ $had_tunnel -eq 1 ]] && docker compose start "$TUNNEL"
  say "updated and healthy:"
  docker compose exec -T "$SERVICE" messagentic status || true
  exit 0
fi

# 4. It didn't come up: keep what it wrote, then put the old version and the old data back.
say "the new version did not become healthy within ${WAIT_SECS}s: rolling back" >&2
docker compose logs --tail 40 "$SERVICE" >&2 || true
docker compose stop "$SERVICE" || true
docker run --rm -v "$volume":/data:ro -v "$PWD/backups":/out alpine \
  sh -c "umask 077; tar czf /out/failed-$stamp.tgz -C /data . && chown $(id -u):$(id -g) /out/failed-$stamp.tgz" \
  && say "what the new version wrote is kept in deploy/backups/failed-$stamp.tgz" >&2
docker tag "$old_image" "$tag"
restore_checkout
docker run --rm -v "$volume":/data -v "$PWD/backups":/in:ro alpine \
  sh -c "find /data -mindepth 1 -delete && tar xzf /in/$backup -C /data"
docker compose up -d --no-build "$SERVICE"
if healthy; then
  [[ $had_tunnel -eq 1 ]] && docker compose start "$TUNNEL"
  die "rolled back to the previous version and your data; the update failed (logs above)"
fi
die "rollback also failed: your data is in backups/$backup and the previous image is $old_image"
