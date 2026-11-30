#!/usr/bin/env bash
# Daily backup of the CodeCek database, run by the systemd timer that setup-vm.sh installs
# (codecheck-backup.timer). Installed as /usr/local/sbin/codecheck-backup, owned by root.
#
# What it does: asks the api container for a consistent copy of the SQLite database (safe while
# the app runs), checks it, copies it to the VM under $BACKUP_DIR (root only), encrypts it when
# a passphrase file exists, and keeps only the newest $KEEP copies.
#
# It does not send anything off the VM: take the files elsewhere yourself (docs/deployment.md).
# A backup that lives only on the machine it protects is not a backup against losing the machine.
set -euo pipefail
umask 077

BASE="${CODECHECK_BASE:-/opt/codecheck}"
DIR="${CODECHECK_BACKUP_DIR:-$BASE/backups}"
KEEP="${CODECHECK_BACKUP_KEEP:-14}"
PASSFILE="${CODECHECK_BACKUP_PASSFILE:-$BASE/backup.pass}"
API="${CODECHECK_API_CONTAINER:-codecheck-api-1}"

reason=""
fail() { reason="$*"; echo "codecheck-backup: $*" >&2; exit 1; }

# The result goes into the application's event log, where the admin page shows the last one and
# warns when there is no recent success. Best effort: if the api cannot be reached the backup
# itself must not fail because of it, and the admin page warns anyway when no success is recorded.
report() { docker exec "$API" python -m app.manage backup-event "$1" "$2" >/dev/null 2>&1 || true; }

# 10# forces base 10: a value such as 08 would otherwise be read as an invalid octal number.
if [[ ! "$KEEP" =~ ^[0-9]{1,4}$ ]] || ((10#$KEEP < 1 || 10#$KEEP > 3650)); then
  fail "CODECHECK_BACKUP_KEEP must be a number between 1 and 3650"
fi
KEEP=$((10#$KEEP))

install -d -m 700 "$DIR"
stamp="$(date +%Y%m%d-%H%M%S)"
inner="/data/.backup-$stamp-$$.db"
work="$(mktemp "$DIR/.work.XXXXXX")"
gnupg=""
cleanup() {
  local status=$?
  ((status == 0)) || report failed "${reason:-step failed, exit code $status}"
  rm -f "$work" "$work.gpg"
  if [[ -n "$gnupg" ]]; then
    gpgconf --homedir "$gnupg" --kill gpg-agent >/dev/null 2>&1 || true
    rm -rf "$gnupg"
  fi
  docker exec "$API" rm -f "$inner" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# The copy is made and checked inside the container, where the application's own code runs.
docker exec "$API" python -m app.manage backup "$inner" >/dev/null
docker exec "$API" python -c "
import sqlite3, sys
con = sqlite3.connect('file:$inner?mode=ro', uri=True)
sys.exit(0 if con.execute('PRAGMA integrity_check').fetchone()[0] == 'ok' else 1)
" || fail "the copy of the database failed its integrity check"
docker cp "$API:$inner" "$work" >/dev/null

if [[ -f "$PASSFILE" ]]; then
  [[ -s "$PASSFILE" ]] || fail "$PASSFILE is empty"
  # gpg keeps its working files in a home directory, ~/.gnupg by default. The systemd unit hides
  # /root (ProtectHome), which made every encrypted backup fail, so gpg gets a private directory
  # of its own next to the backups, removed at the end.
  gnupg="$(mktemp -d "$DIR/.gnupg.XXXXXX")"
  chmod 700 "$gnupg"
  export GNUPGHOME="$gnupg"
  gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$PASSFILE" \
    --symmetric --cipher-algo AES256 -o "$work.gpg" "$work"
  final="$DIR/codecheck-$stamp.db.gpg"
  mv -f "$work.gpg" "$final"
else
  final="$DIR/codecheck-$stamp.db"
  mv -f "$work" "$final"
  echo "codecheck-backup: no $PASSFILE: this copy is not encrypted (the folder is root only)" >&2
fi
chmod 600 "$final"

# Rotation: the newest $KEEP copies stay (only files this script makes: codecheck-*.db[.gpg]).
mapfile -t old < <(find "$DIR" -maxdepth 1 -type f \( -name 'codecheck-*.db' -o -name 'codecheck-*.db.gpg' \) \
  -printf '%T@ %p\n' | sort -rn | tail -n +$((KEEP + 1)) | cut -d' ' -f2-)
for f in "${old[@]}"; do rm -f -- "$f"; done

echo "codecheck-backup: wrote $final ($(stat -c %s "$final") bytes), kept $(
  find "$DIR" -maxdepth 1 -type f -name 'codecheck-*.db*' | wc -l
) of at most $KEEP"
report ok "$(basename "$final"), $(stat -c %s "$final") bytes, $([[ "$final" == *.gpg ]] && echo encrypted || echo "not encrypted")"
