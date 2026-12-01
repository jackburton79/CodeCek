#!/bin/sh
# Regression test for SEC-001: checks, against a running Redis started with
# infra/redis/entrypoint.sh, that each service user has only the permissions it needs.
#
# Usage: REDIS_API_PASSWORD=... REDIS_FETCHER_PASSWORD=... REDIS_WORKER_PASSWORD=... \
#        [REDIS_HOST=127.0.0.1] [REDIS_PORT=6379] sh infra/redis/test_acl.sh
set -u

HOST="${REDIS_HOST:-127.0.0.1}"
PORT="${REDIS_PORT:-6379}"
JOB="analysis:11111111-2222-3333-4444-555555555555"
CID="99999999-8888-7777-6666-555555555555"
OTHER_CID="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
FPROC="analysis:fetcher:processing:$CID"
WPROC="analysis:worker:processing:$CID"
FAILED=0

# rc <user> <password> <redis command...>: prints the reply (errors included).
rc() {
  user="$1"
  pass="$2"
  shift 2
  redis-cli -h "$HOST" -p "$PORT" --user "$user" --pass "$pass" --no-auth-warning "$@" 2>&1
}

allowed() {
  name="$1"
  out="$2"
  case "$out" in
    *NOPERM* | *NOAUTH* | *WRONGPASS* | *"(error)"* | *ERR* | *"Could not connect"*)
      echo "FAIL  $name: expected success, got: $out"
      FAILED=1
      ;;
    *) echo "ok    $name" ;;
  esac
}

denied() {
  name="$1"
  out="$2"
  case "$out" in
    *NOPERM* | *NOAUTH* | *WRONGPASS*) echo "ok    $name" ;;
    *)
      echo "FAIL  $name: expected a permission error, got: $out"
      FAILED=1
      ;;
  esac
}

A="$REDIS_API_PASSWORD"
F="$REDIS_FETCHER_PASSWORD"
W="$REDIS_WORKER_PASSWORD"

# Without a working server the checks below would prove nothing: stop early.
for u in "api $A" "fetcher $F" "worker $W"; do
  # shellcheck disable=SC2086
  set -- $u
  case "$(rc "$1" "$2" ping)" in
    PONG) ;;
    *)
      echo "FAIL  cannot authenticate as $1 on $HOST:$PORT"
      exit 2
      ;;
  esac
done

echo "== default user"
denied "no credentials" "$(redis-cli -h "$HOST" -p "$PORT" ping 2>&1)"
denied "default user is disabled" "$(rc default "$A" ping)"
denied "wrong password" "$(rc worker "not-the-right-password" ping)"

echo "== api"
allowed "api creates a session" "$(rc api "$A" hset session:abc uid 1 email a@example.com csrf x)"
allowed "api reads a session" "$(rc api "$A" hgetall session:abc)"
allowed "api stores sign-in state" "$(rc api "$A" hset oauth:abc verifier x)"
allowed "api reads sign-in state" "$(rc api "$A" hget oauth:abc verifier)"
allowed "api rate limit" "$(rc api "$A" incrby rl:login:ip:1.2.3.4 1)"
allowed "api rate limit refund" "$(rc api "$A" incrby rl:login:ip:1.2.3.4 -1)"
allowed "api sets the expiry once" "$(rc api "$A" expire rl:login:ip:1.2.3.4 900 nx)"
allowed "api enqueues a job" "$(rc api "$A" rpush analysis:jobs '{}')"
allowed "api reads the queue length" "$(rc api "$A" llen analysis:jobs)"
allowed "api reads a job" "$(rc api "$A" hgetall "$JOB")"
denied "api cannot flush" "$(rc api "$A" flushall)"
denied "api cannot read config" "$(rc api "$A" config get '*')"
denied "api cannot list keys" "$(rc api "$A" keys '*')"
denied "api cannot run scripts" "$(rc api "$A" eval 'return 1' 0)"
allowed "api lists the consumers" "$(rc api "$A" smembers analysis:consumers)"
allowed "api forgets a consumer" "$(rc api "$A" srem analysis:consumers "worker:$OTHER_CID")"
allowed "api checks a consumer is alive" "$(rc api "$A" exists "analysis:worker:alive:$CID")"
allowed "api takes a dead consumer's job" "$(rc api "$A" lpop "$WPROC")"
allowed "api requeues at the front" "$(rc api "$A" lpush analysis:scan '{}')"
allowed "api takes a fetched job" "$(rc api "$A" blmove analysis:fetched analysis:api:dispatching left right 1)"
allowed "api puts back a job left mid-decision" "$(rc api "$A" lmove analysis:api:dispatching analysis:fetched right left)"
allowed "api drops a decided job" "$(rc api "$A" lrem analysis:api:dispatching 1 x)"
allowed "api writes reused findings" "$(rc api "$A" set "$JOB:findings" '[]' ex 60)"
denied "api cannot SET anything else" "$(rc api "$A" set session:x y)"
denied "api cannot BLMOVE other lists" "$(rc api "$A" lmove analysis:jobs analysis:scan left right)"
allowed "api counts crashes" "$(rc api "$A" hincrby "$JOB" crashes 1)"

echo "== fetcher"
rc api "$A" rpush analysis:jobs '{"id":"x"}' >/dev/null
allowed "fetcher takes a job" "$(rc fetcher "$F" blmove analysis:jobs "$FPROC" left right 1)"
allowed "fetcher hands a job back" "$(rc fetcher "$F" lmove "$FPROC" analysis:jobs right left)"
allowed "fetcher drops a finished job" "$(rc fetcher "$F" lrem "$FPROC" 1 '{"id":"x"}')"
allowed "fetcher pops a cleanup request" "$(rc fetcher "$F" lpop analysis:cleanup)"
allowed "fetcher keeps itself alive" "$(rc fetcher "$F" set "analysis:fetcher:alive:$CID" 1 ex 30)"
allowed "fetcher registers" "$(rc fetcher "$F" sadd analysis:consumers "fetcher:$CID")"
denied "fetcher cannot list the consumers" "$(rc fetcher "$F" smembers analysis:consumers)"
denied "fetcher cannot forget consumers" "$(rc fetcher "$F" srem analysis:consumers "fetcher:$CID")"
denied "fetcher cannot SET job data" "$(rc fetcher "$F" set "$JOB" x)"
denied "fetcher cannot read its alive key" "$(rc fetcher "$F" get "analysis:fetcher:alive:$CID")"
denied "fetcher cannot take scans" "$(rc fetcher "$F" blmove analysis:scan "$FPROC" left right 1)"
denied "fetcher cannot use a worker list" "$(rc fetcher "$F" lmove analysis:jobs "$WPROC" left right)"
denied "fetcher cannot move jobs elsewhere" "$(rc fetcher "$F" lmove analysis:jobs analysis:other left right)"
allowed "fetcher updates status" "$(rc fetcher "$F" hset "$JOB" status fetching)"
allowed "fetcher hands a checkout to the api" "$(rc fetcher "$F" rpush analysis:fetched '{}')"
denied "fetcher cannot queue scans directly" "$(rc fetcher "$F" rpush analysis:scan '{}')"
denied "fetcher cannot read a job" "$(rc fetcher "$F" hgetall "$JOB")"
denied "fetcher cannot read findings" "$(rc fetcher "$F" get "$JOB:findings")"
denied "fetcher cannot write sessions" "$(rc fetcher "$F" hset session:abc uid 2)"
denied "fetcher cannot touch sign-in state" "$(rc fetcher "$F" hset oauth:abc verifier x)"
denied "fetcher cannot read sessions" "$(rc fetcher "$F" hgetall session:abc)"
denied "fetcher cannot touch rate limits" "$(rc fetcher "$F" incrby rl:login:ip:1.2.3.4 1)"
denied "fetcher cannot read queue length" "$(rc fetcher "$F" llen analysis:jobs)"
denied "fetcher cannot flush" "$(rc fetcher "$F" flushall)"

echo "== worker"
rc api "$A" rpush analysis:scan '{"id":"x"}' >/dev/null
allowed "worker takes a scan" "$(rc worker "$W" blmove analysis:scan "$WPROC" left right 1)"
allowed "worker hands a scan back" "$(rc worker "$W" lmove "$WPROC" analysis:scan right left)"
allowed "worker drops a finished scan" "$(rc worker "$W" lrem "$WPROC" 1 '{"id":"x"}')"
allowed "worker keeps itself alive" "$(rc worker "$W" set "analysis:worker:alive:$CID" 1 ex 30)"
allowed "worker registers" "$(rc worker "$W" sadd analysis:consumers "worker:$CID")"
denied "worker cannot list the consumers" "$(rc worker "$W" smembers analysis:consumers)"
denied "worker cannot take jobs" "$(rc worker "$W" blmove analysis:jobs "$WPROC" left right 1)"
denied "worker cannot use a fetcher list" "$(rc worker "$W" lmove analysis:scan "$FPROC" left right)"
denied "worker cannot pop the scan queue directly" "$(rc worker "$W" lpop analysis:scan)"
denied "worker cannot register in other sets" "$(rc worker "$W" sadd user:1:x y)"
allowed "worker updates status" "$(rc worker "$W" hset "$JOB" status running)"
allowed "worker stores findings" "$(rc worker "$W" set "$JOB:findings" '[]' ex 60)"
allowed "worker asks for cleanup" "$(rc worker "$W" rpush analysis:cleanup '{}')"
denied "worker cannot read a job" "$(rc worker "$W" hgetall "$JOB")"
denied "worker cannot read findings" "$(rc worker "$W" get "$JOB:findings")"
denied "worker cannot write sessions" "$(rc worker "$W" hset session:abc uid 2 email evil@example.com csrf x)"
denied "worker cannot touch sign-in state" "$(rc worker "$W" hset oauth:abc verifier x)"
denied "worker cannot read sessions" "$(rc worker "$W" hgetall session:abc)"
denied "worker cannot touch rate limits" "$(rc worker "$W" incrby rl:login:ip:1.2.3.4 1)"
denied "worker cannot touch user lists" "$(rc worker "$W" zadd user:1:analyses 1 x)"
denied "worker cannot enqueue jobs" "$(rc worker "$W" rpush analysis:jobs '{}')"
denied "worker cannot read queue length" "$(rc worker "$W" llen analysis:scan)"
denied "worker cannot flush" "$(rc worker "$W" flushall)"
denied "worker cannot read config" "$(rc worker "$W" config get '*')"
denied "worker cannot list keys" "$(rc worker "$W" keys '*')"
denied "worker cannot run scripts" "$(rc worker "$W" eval 'return 1' 0)"

if [ "$FAILED" -ne 0 ]; then
  echo "ACL test FAILED"
  exit 1
fi
echo "ACL test passed"
