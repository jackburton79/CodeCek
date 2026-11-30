#!/usr/bin/env bash
# Tests backup.sh against a fake `docker` (no daemon needed): the copy, the integrity check, the
# optional encryption, the rotation and what is left behind when something fails.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/fs"

# A real SQLite file, so the copy is something that can be opened again.
python3 - "$tmp/fs/source.db" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE t (x TEXT)")
con.execute("INSERT INTO t VALUES ('hello')")
con.commit()
PY

cat >"$tmp/bin/docker" <<'EOF2'
#!/usr/bin/env bash
# exec <container> python -m app.manage backup <path> | python -c <code> | rm -f <path>; cp <c:path> <dest>
case "$1" in
  exec)
    shift 2
    case "$1" in
      python)
        if [[ "$2" == -m ]]; then
          if [[ "${STUB_NO_CONTAINER:-0}" == 1 ]]; then echo "no such container" >&2; exit 1; fi
          if [[ "$4" == backup-event ]]; then echo "$5 $6" >>"$STUB_FS/events.log"; exit 0; fi
          cp "$STUB_FS/source.db" "$STUB_FS/$(basename "$5")"
        else
          if [[ "${STUB_BAD_COPY:-0}" == 1 ]]; then exit 1; fi
        fi ;;
      rm) rm -f "$STUB_FS/$(basename "$3")" ;;
    esac ;;
  cp) cp "$STUB_FS/$(basename "${2#*:}")" "$3" ;;
esac
EOF2
chmod +x "$tmp/bin/docker"

export PATH="$tmp/bin:$PATH" STUB_FS="$tmp/fs"
export CODECHECK_BASE="$tmp/base" CODECHECK_BACKUP_KEEP=3
mkdir "$CODECHECK_BASE"
dir="$CODECHECK_BASE/backups"
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1" >&2; exit 1; }
count() { find "$dir" -maxdepth 1 -type f -name 'codecheck-*' | wc -l; }
hidden() { find "$dir" -maxdepth 1 -name '.work.*' | wc -l; }

# 1. plain copy: a readable database, private permissions, nothing left behind
bash "$here/backup.sh" 2>"$tmp/err"
f="$(find "$dir" -name 'codecheck-*.db' | head -1)"
[[ -n "$f" ]] || bad "no backup written"
[[ "$(python3 -c "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute('select x from t').fetchone()[0])" "$f")" == hello ]] || bad "copy is not the database"
[[ "$(stat -c %a "$f")" == 600 && "$(stat -c %a "$dir")" == 700 ]] || bad "permissions"
[[ "$(hidden)" == 0 ]] || bad "temporary file left"
[[ -z "$(find "$tmp/fs" -name '.backup-*')" ]] || bad "copy left inside the container"
grep -q "not encrypted" "$tmp/err" || bad "no warning about the missing passphrase"
[[ "$(tail -1 "$tmp/fs/events.log")" == "ok codecheck-"*".db, "*" bytes, not encrypted" ]] || bad "no success event for the plain copy"
ok "plain backup is a readable, private copy and says it is not encrypted"

# 2. rotation keeps the newest three (names differ by second)
for _ in 1 2 3 4 5; do sleep 1.1; bash "$here/backup.sh" 2>/dev/null; done
[[ "$(count)" == 3 ]] || bad "rotation kept $(count) files instead of 3"
ok "rotation keeps 3 copies"

# 3. files that are not ours are never touched
touch "$dir/notes.txt"
sleep 1.1; bash "$here/backup.sh" 2>/dev/null
[[ -f "$dir/notes.txt" ]] || bad "rotation removed a foreign file"
ok "rotation only removes its own files"

# 4. encryption: the file is not a SQLite file and decrypts to one
printf 'a long test passphrase\n' >"$CODECHECK_BASE/backup.pass"
sleep 1.1; bash "$here/backup.sh" 2>"$tmp/err"
g="$(find "$dir" -name 'codecheck-*.db.gpg' | head -1)"
[[ -n "$g" ]] || bad "no encrypted backup"
! grep -q "SQLite format" "$g" || bad "the encrypted file contains plain SQLite"
gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$CODECHECK_BASE/backup.pass" -d "$g" >"$tmp/dec.db"
[[ "$(python3 -c "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute('select x from t').fetchone()[0])" "$tmp/dec.db")" == hello ]] || bad "decrypted copy differs"
! grep -q "not encrypted" "$tmp/err" || bad "warned about encryption although a passphrase exists"
[[ "$(hidden)" == 0 ]] || bad "temporary file left (encrypted)"
[[ "$(tail -1 "$tmp/fs/events.log")" == "ok codecheck-"*".db.gpg, "*" bytes, encrypted" ]] || bad "no success event for the encrypted copy"
ok "encrypted backup decrypts to the database"

# 4b. the systemd unit hides /root: gpg must not need its default home directory
sleep 1.1
HOME=/proc/no-such-home bash "$here/backup.sh" 2>"$tmp/err" || { cat "$tmp/err" >&2; bad "backup fails when the home directory is not writable"; }
[[ "$(hidden)" == 0 && -z "$(find "$dir" -name '.gnupg.*')" ]] || bad "gpg working directory left behind"
ok "encrypted backup works with an unwritable home directory and leaves nothing behind"

# 5. failures: non-zero exit, older copies kept, no leftovers
before="$(count)"
sleep 1.1
STUB_NO_CONTAINER=1 bash "$here/backup.sh" 2>/dev/null && bad "succeeded without the container"
STUB_BAD_COPY=1 bash "$here/backup.sh" 2>"$tmp/err" && bad "succeeded with a corrupt copy"
grep -q "integrity" "$tmp/err" || bad "no integrity message"
[[ "$(tail -1 "$tmp/fs/events.log")" == "failed the copy of the database failed its integrity check" ]] || bad "no failure event with the reason"
[[ "$(count)" == "$before" && "$(hidden)" == 0 ]] || bad "a failed run changed the backups or left files"
ok "failed runs exit non-zero and leave the existing copies alone"

# 6. a wrong retention is refused before anything happens
CODECHECK_BACKUP_KEEP=0 bash "$here/backup.sh" 2>/dev/null && bad "KEEP=0 accepted"
CODECHECK_BACKUP_KEEP='1;rm' bash "$here/backup.sh" 2>/dev/null && bad "KEEP with a command accepted"
CODECHECK_BACKUP_KEEP=3651 bash "$here/backup.sh" 2>/dev/null && bad "KEEP above the limit accepted"
CODECHECK_BACKUP_KEEP=99999 bash "$here/backup.sh" 2>/dev/null && bad "KEEP with five digits accepted"
ok "invalid retention refused"
echo "all backup tests passed"
