#!/bin/sh
# Starts Redis with one ACL user per service (least privilege).
#
# Why: worker and fetcher process untrusted code. With a single shared password a
# compromised analyzer could forge sessions (session:*) and read every user's data.
# Each service now gets its own user that can only touch the keys and commands it needs.
#
# The ACL file is generated at start-up, in the container's tmpfs, from environment
# variables; only SHA-256 hashes of the passwords are written to it.
# Extra arguments are passed to redis-server (used by infra/redis/test_acl.sh).
set -eu
umask 077

ACL=/tmp/users.acl
MIN_LEN=16

need() {
  eval "value=\${$1:-}"
  case "$value" in
    "" | *[[:space:]]*)
      echo "$1 must be set and must not contain whitespace" >&2
      exit 1
      ;;
  esac
  if [ "${#value}" -lt "$MIN_LEN" ]; then
    echo "$1 must be at least $MIN_LEN characters long" >&2
    exit 1
  fi
}

hash() {
  printf '%s' "$1" | sha256sum | cut -d' ' -f1
}

need REDIS_API_PASSWORD
need REDIS_FETCHER_PASSWORD
need REDIS_WORKER_PASSWORD

# Job ids are UUIDs: these globs match exactly "analysis:<uuid>" and "analysis:<uuid>:findings".
JOB='analysis:????????-????-????-????-????????????'
FINDINGS="$JOB:findings"
# CLIENT SETINFO (sent by redis-py on connect, Redis >= 7.2) is deliberately not allowed:
# the client ignores that error, and the rules stay valid on older servers.
COMMON='-@all +ping'

{
  # Nobody can use the default user.
  echo "user default off"

  # api: sessions, sign-in state, rate limits, per-user lists, enqueueing and reading results.
  echo "user api on #$(hash "$REDIS_API_PASSWORD") ~session:* ~rl:* ~user:* ~oauth:* ~analysis:* $COMMON" \
    "+hset +hget +hgetall +expire +incrby +multi +exec +del +zadd +zrange +zrevrange +zrem +zremrangebyrank +get +rpush +llen"

  # fetcher: pops jobs and cleanup requests, updates the job status, queues scans.
  # Write-only on job data: it cannot read other users' analyses or touch sessions.
  echo "user fetcher on #$(hash "$REDIS_FETCHER_PASSWORD") ~analysis:jobs ~analysis:cleanup %W~analysis:scan" \
    "%W~$JOB $COMMON +blpop +hset +rpush"

  # worker: pops scans, writes status and findings, asks for cleanup.
  # Write-only on job data; no access to sessions, rate limits or the jobs queue.
  echo "user worker on #$(hash "$REDIS_WORKER_PASSWORD") ~analysis:scan %W~analysis:cleanup" \
    "%W~$JOB %W~$FINDINGS $COMMON +blpop +hset +set +rpush"
} > "$ACL"

exec redis-server --aclfile "$ACL" --save "" --appendonly no "$@"
