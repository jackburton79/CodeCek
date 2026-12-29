#!/usr/bin/env bash
# Forced-command deploy script for the production VM.
#
# Install it BY HAND at /usr/local/bin/codecheck-deploy (owner root, mode 755) and bind it to the
# deploy key in ~deploy/.ssh/authorized_keys with command="/usr/local/bin/codecheck-deploy",...
# The pipeline can therefore only ever run this script, and cannot change it.
#
# Protocol (stdin): line 1 = GitHub actor, line 2 = short-lived registry token,
# rest = tar.gz bundle with exactly the files in BUNDLE_FILES. The release tag comes in
# SSH_ORIGINAL_COMMAND. Layout under $BASE: .env (secrets, created by hand), app/ (current
# release), app.prev/ (previous release, used for rollback).
set -euo pipefail
umask 027

BASE="${CODECHECK_BASE:-/opt/codecheck}"
HEALTH_TIMEOUT="${CODECHECK_HEALTH_TIMEOUT:-120}"
STABLE_SECONDS="${CODECHECK_STABLE_SECONDS:-10}"
MAX_BUNDLE_BYTES=$((1024 * 1024))
BUNDLE_FILES=(docker-compose.yml deploy/docker-compose.prod.yml infra/redis/entrypoint.sh
  infra/caddy/Caddyfile)
SERVICES=(redis api worker fetcher egress-proxy egress-proxy-auth token-broker caddy)

fail() { echo "deploy: $*" >&2; exit "${2:-1}"; }

tag="${SSH_ORIGINAL_COMMAND:-}"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "invalid release tag" 2

# This script is installed by hand, so it can be older than the repository: the release workflow
# compares this hash with its own copy and warns if they differ.
echo "deploy: script sha256 $(sha256sum "${BASH_SOURCE[0]}" | cut -d' ' -f1)"

IFS= read -r actor || fail "missing credentials header" 2
IFS= read -r token || fail "missing credentials header" 2
[[ "$actor" =~ ^[A-Za-z0-9-]{1,39}$ && -n "$token" ]] || fail "invalid credentials header" 2
[[ -f "$BASE/.env" ]] || fail "$BASE/.env not found" 2

exec 9>"$BASE/.deploy.lock"
flock -n 9 || fail "another deploy is running" 3

work="$(mktemp -d "$BASE/.stage.XXXXXX")"
# shellcheck disable=SC2329  # invoked through the EXIT trap
cleanup() {
  rm -rf "$work"
  docker logout ghcr.io >/dev/null 2>&1 || true
}
trap cleanup EXIT

compose() { # <project dir> <tag> <compose args...>
  local dir="$1" t="$2" acl=""
  shift 2
  # Redis reads its ACL rules from entrypoint.sh when it starts. Compose recreates a container
  # only when its configuration changes, not when a mounted file does, so the file's hash is part
  # of Redis's configuration: new rules restart Redis, otherwise it keeps running with the old ones
  # and the services of the new release are refused (NOPERM).
  [[ -f "$dir/infra/redis/entrypoint.sh" ]] && acl="$(sha256sum "$dir/infra/redis/entrypoint.sh" | cut -c1-16)"
  (cd "$dir" && REDIS_ACL_REV="$acl" TAG="$t" docker compose --env-file "$BASE/.env" -p codecheck \
    -f docker-compose.yml -f deploy/docker-compose.prod.yml "$@")
}

# --- receive and validate the bundle -------------------------------------------------------
head -c $((MAX_BUNDLE_BYTES + 1)) >"$work/bundle.tgz"
(($(stat -c %s "$work/bundle.tgz") <= MAX_BUNDLE_BYTES)) || fail "bundle too large" 2
expected="$(printf '%s\n' "${BUNDLE_FILES[@]}" | sort)"
actual="$(tar tzf "$work/bundle.tgz" | sort)" || fail "unreadable bundle" 2
[[ "$actual" == "$expected" ]] || fail "unexpected bundle content" 2
mkdir "$work/app"
tar xzf "$work/bundle.tgz" -C "$work/app" --no-same-owner --no-same-permissions
for f in "${BUNDLE_FILES[@]}"; do
  [[ -f "$work/app/$f" && ! -L "$work/app/$f" ]] || fail "bundle member is not a regular file: $f" 2
done
# umask 027 above leaves these files unreadable for "others", but they are bind-mounted into
# containers that run as unprivileged users (redis uid 999, caddy): make them world-readable.
# The bundle holds no secrets (those live in $BASE/.env, which keeps its own mode).
find "$work/app" -type d -exec chmod 755 {} +
find "$work/app" -type f -exec chmod 644 {} +
printf '%s\n' "$tag" >"$work/app/VERSION"

# --- pull the images before touching anything ------------------------------------------------
printf '%s' "$token" | docker login ghcr.io -u "$actor" --password-stdin >/dev/null
compose "$work/app" "$tag" pull || fail "image pull failed (nothing was changed)"

# --- switch release --------------------------------------------------------------------------
prev_tag=""
[[ -f "$BASE/app/VERSION" ]] && prev_tag="$(<"$BASE/app/VERSION")"
rm -rf "$BASE/app.prev"
[[ -d "$BASE/app" ]] && mv "$BASE/app" "$BASE/app.prev"
mv "$work/app" "$BASE/app"

wait_healthy() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT)) pass svc id
  for pass in first second; do
    while ((SECONDS < deadline)); do
      local ok=1 ids
      for svc in "${SERVICES[@]}"; do
        # A service may have several containers (WORKER_REPLICAS): every one must be running.
        ids="$(compose "$BASE/app" "$tag" ps -q "$svc")"
        [[ -n "$ids" ]] || ok=0
        for id in $ids; do
          [[ "$(docker inspect -f '{{.State.Status}}' "$id")" == running ]] || ok=0
        done
      done
      id="$(compose "$BASE/app" "$tag" ps -q api)"
      [[ -n "$id" && "$(docker inspect -f '{{.State.Health.Status}}' "$id")" == healthy ]] || ok=0
      ((ok)) && break
      sleep 2
    done
    ((ok)) || return 1
    # A crash loop alternates between running and restarting: look again after a pause.
    [[ "$pass" == first ]] && sleep "$STABLE_SECONDS"
  done
  return 0
}

if compose "$BASE/app" "$tag" up -d --no-build --remove-orphans && wait_healthy; then
  rm -rf "$BASE/app.failed"
  docker image prune -f >/dev/null 2>&1 || true
  echo "deploy: $tag is live (previous: ${prev_tag:-none})"
  exit 0
fi

echo "deploy: $tag did not become healthy, rolling back" >&2
rm -rf "$BASE/app.failed"
mv "$BASE/app" "$BASE/app.failed"
if [[ -n "$prev_tag" && -d "$BASE/app.prev" ]]; then
  mv "$BASE/app.prev" "$BASE/app"
  compose "$BASE/app" "$prev_tag" up -d --no-build --remove-orphans || true
  echo "deploy: rolled back to $prev_tag" >&2
else
  echo "deploy: no previous release to roll back to" >&2
fi
exit 1
