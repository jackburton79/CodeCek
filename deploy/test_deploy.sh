#!/usr/bin/env bash
# Tests deploy.sh against a fake `docker`, so no Docker daemon is needed.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# --- fake docker ---------------------------------------------------------------------------
mkdir "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  login) cat >/dev/null ;;
  logout|image) ;;
  inspect)
    case "$*" in
      *Health.Status*) echo "${STUB_API_HEALTH:-healthy}" ;;
      *" ${STUB_DOWN_ID:-none}") echo restarting ;;
      *) echo running ;;
    esac ;;
  compose)
    case "$*" in
      *" ps -q worker") printf '%s\n' ${STUB_WORKER_IDS:-id-worker} ;;
      *" ps -q "*) echo "id-${@: -1}" ;;
      *" pull"*) [[ "${STUB_PULL_FAIL:-0}" == 1 ]] && exit 1 || true ;;
      *" up "*) echo "up tag=$TAG dir=$(basename "$PWD")" >>"$STUB_LOG" ;;
    esac ;;
esac
EOF
chmod +x "$tmp/bin/docker"

export PATH="$tmp/bin:$PATH"
export STUB_LOG="$tmp/log"
export CODECHECK_BASE="$tmp/base"
export CODECHECK_HEALTH_TIMEOUT=4
export CODECHECK_STABLE_SECONDS=0

mkdir "$CODECHECK_BASE"
echo "IMAGE_PREFIX=ghcr.io/test" >"$CODECHECK_BASE/.env"

# --- helpers -------------------------------------------------------------------------------
make_bundle() { # <output> [extra tar args...]
  local out="$1"
  shift
  (cd "$root" && tar czf "$out" docker-compose.yml deploy/docker-compose.prod.yml \
    infra/redis/entrypoint.sh infra/caddy/Caddyfile "$@")
}

run_deploy() { # <tag> <bundle>; prints exit code
  local rc=0
  { printf '%s\n%s\n' octocat s3cret-token; cat "$2"; } |
    SSH_ORIGINAL_COMMAND="$1" bash "$here/deploy.sh" >"$tmp/out" 2>&1 || rc=$?
  echo "$rc"
}

fails=0
check() { # <description> <condition result: 0=ok>
  if [[ "$2" == 0 ]]; then echo "ok   - $1"; else echo "FAIL - $1"; fails=$((fails + 1)); cat "$tmp/out"; fi
}

make_bundle "$tmp/good.tgz"

# 1. invalid tags are rejected before anything happens
for bad in "" "latest" "v1.2" "v1.2.3; rm -rf /" "../v1.2.3"; do
  rc="$(run_deploy "$bad" "$tmp/good.tgz")"
  check "rejects tag '$bad'" "$([[ "$rc" == 2 ]] && echo 0 || echo 1)"
done
check "nothing deployed after rejections" "$([[ ! -e "$CODECHECK_BASE/app" ]] && echo 0 || echo 1)"

# 2. first deploy
rc="$(run_deploy v1.0.0 "$tmp/good.tgz")"
check "first deploy succeeds" "$([[ "$rc" == 0 ]] && echo 0 || echo 1)"
check "reports the hash of the installed script" "$(grep -qx "deploy: script sha256 $(sha256sum "$here/deploy.sh" | cut -d' ' -f1)" "$tmp/out" && echo 0 || echo 1)"
check "VERSION is v1.0.0" "$([[ "$(<"$CODECHECK_BASE/app/VERSION")" == v1.0.0 ]] && echo 0 || echo 1)"
check "bundle files are readable by containers (644)" "$([[ "$(stat -c %a "$CODECHECK_BASE/app/infra/redis/entrypoint.sh")" == 644 ]] && echo 0 || echo 1)"
check "compose up used tag v1.0.0" "$(grep -q 'up tag=v1.0.0 dir=app' "$STUB_LOG" && echo 0 || echo 1)"
check "registry logout happened" "$(grep -q 'docker logout' "$STUB_LOG" && echo 0 || echo 1)"
stage_left=0
for d in "$CODECHECK_BASE"/.stage.*; do [[ -e "$d" ]] && stage_left=1; done
check "no stage directories left" "$stage_left"

# 3. second deploy keeps the previous release
rc="$(run_deploy v1.1.0 "$tmp/good.tgz")"
check "second deploy succeeds" "$([[ "$rc" == 0 ]] && echo 0 || echo 1)"
check "previous release kept for rollback" "$([[ "$(<"$CODECHECK_BASE/app.prev/VERSION")" == v1.0.0 ]] && echo 0 || echo 1)"

# 4. unhealthy release is rolled back
: >"$STUB_LOG"
rc="$(STUB_API_HEALTH=unhealthy run_deploy v1.2.0 "$tmp/good.tgz")"
check "unhealthy deploy fails" "$([[ "$rc" == 1 ]] && echo 0 || echo 1)"
check "rolled back to v1.1.0" "$([[ "$(<"$CODECHECK_BASE/app/VERSION")" == v1.1.0 ]] && echo 0 || echo 1)"
check "compose up re-run with v1.1.0" "$(grep -q 'up tag=v1.1.0' "$STUB_LOG" && echo 0 || echo 1)"

# 5. failed pull changes nothing
rc="$(STUB_PULL_FAIL=1 run_deploy v1.3.0 "$tmp/good.tgz")"
check "pull failure aborts" "$([[ "$rc" == 1 ]] && echo 0 || echo 1)"
check "release untouched after pull failure" "$([[ "$(<"$CODECHECK_BASE/app/VERSION")" == v1.1.0 ]] && echo 0 || echo 1)"

# 6. bundles with unexpected content are rejected
echo extra >"$root/.deploy-test-extra"
make_bundle "$tmp/extra.tgz" .deploy-test-extra
rm -f "$root/.deploy-test-extra"
rc="$(run_deploy v1.4.0 "$tmp/extra.tgz")"
check "rejects bundle with an extra file" "$([[ "$rc" == 2 ]] && echo 0 || echo 1)"

mkdir "$tmp/sym"
(cd "$tmp/sym" && mkdir -p deploy infra/redis infra/caddy && cp "$root/docker-compose.yml" . && cp "$root/infra/caddy/Caddyfile" infra/caddy/ &&
  cp "$root/deploy/docker-compose.prod.yml" deploy/ && ln -s /etc/passwd infra/redis/entrypoint.sh &&
  tar czf "$tmp/symlink.tgz" docker-compose.yml deploy/docker-compose.prod.yml infra/redis/entrypoint.sh \
    infra/caddy/Caddyfile)
rc="$(run_deploy v1.4.0 "$tmp/symlink.tgz")"
check "rejects bundle with a symlink member" "$([[ "$rc" == 2 ]] && echo 0 || echo 1)"

head -c 2000000 /dev/zero >"$tmp/huge.tgz"
rc="$(run_deploy v1.4.0 "$tmp/huge.tgz")"
check "rejects oversized bundle" "$([[ "$rc" == 2 ]] && echo 0 || echo 1)"

check "release still v1.1.0 after all rejections" "$([[ "$(<"$CODECHECK_BASE/app/VERSION")" == v1.1.0 ]] && echo 0 || echo 1)"

# 7. several workers (WORKER_REPLICAS): all must be running
rc="$(STUB_WORKER_IDS="id-worker-1 id-worker-2" run_deploy v1.5.0 "$tmp/good.tgz")"
check "deploy with two running workers succeeds" "$([[ "$rc" == 0 ]] && echo 0 || echo 1)"
rc="$(STUB_WORKER_IDS="id-worker-1 id-worker-2" STUB_DOWN_ID=id-worker-2 run_deploy v1.6.0 "$tmp/good.tgz")"
check "deploy with one worker not running fails" "$([[ "$rc" == 1 ]] && echo 0 || echo 1)"
check "rolled back to v1.5.0" "$([[ "$(<"$CODECHECK_BASE/app/VERSION")" == v1.5.0 ]] && echo 0 || echo 1)"

if ((fails == 0)); then
  echo "all deploy tests passed"
else
  echo "$fails deploy test(s) failed"
  exit 1
fi
