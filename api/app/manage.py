"""Admin CLI. Access is by invitation only: this is how people are let in and kept out.

docker compose exec api python -m app.manage invite octocat      # by GitHub login or numeric id
docker compose exec api python -m app.manage revoke octocat
docker compose exec api python -m app.manage invites             # invitations not used yet
docker compose exec api python -m app.manage accounts
docker compose exec api python -m app.manage block octocat       # by login or by numeric id
docker compose exec api python -m app.manage unblock octocat
docker compose exec api python -m app.manage drop-legacy-users   # old password table
docker compose exec api python -m app.manage backup /data/backup.db  # safe while running
docker compose exec -it api python -m app.manage delete-account octocat  # asks for confirmation

An invitation names a GitHub login (or a numeric id, which cannot be renamed) and is used up by
the first sign-in. Logins in ADMIN_LOGINS can always sign in. `revoke` and `block` also end open
sessions on the next request. `delete-account` deletes the account and its personal data
(see app/erasure.py); it shows what will happen and asks you to type the login or id again.
"""

import argparse
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from app import db, events


def _block(who: str, blocked: bool) -> int:
    db.init_db()
    if who.isdecimal():
        db.set_blocked_by_id(int(who), blocked)
        matched = 1
    else:
        matched = db.set_blocked_by_login(who, blocked)
    if not matched:
        print(f"No account with login {who}: use the numeric GitHub id", file=sys.stderr)
        return 1
    print(f"{who}: {'blocked' if blocked else 'unblocked'}")
    return 0


def _open_signup_refusal(command: str) -> int | None:
    """invite/revoke do nothing with SIGNUP_MODE=open: say so instead of pretending."""
    from app.settings import open_signup

    if not open_signup():
        return None
    print(
        f"{command}: sign-up is open (SIGNUP_MODE=open), so invitations and revocations have no"
        " effect. Use block/unblock.",
        file=sys.stderr,
    )
    return 1


def _invite(who: str) -> int:
    db.init_db()
    try:
        enabled = db.invite(who)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    print(
        f"{who}: can sign in now" if enabled else f"{who}: invited, waiting for the first sign-in"
    )
    return 0


def _revoke(who: str) -> int:
    db.init_db()
    try:
        changed = db.revoke(who)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not changed:
        print(f"{who}: no account and no invitation", file=sys.stderr)
        return 1
    print(f"{who}: access revoked")
    return 0


def _invites() -> int:
    db.init_db()
    for row in db.list_invites():
        print(f"{row['key']:<40}  {row['created_at']}")
    return 0


def _status(row) -> str:
    if row["blocked"]:
        return "BLOCKED"
    return "allowed" if row["allowed"] else "not allowed"


def _accounts() -> int:
    db.init_db()
    for row in db.list_accounts():
        print(f"{row['github_id']:>12}  {row['login']:<40}  {row['last_login_at']}  {_status(row)}")
    return 0


def _drop_legacy_users() -> int:
    db.init_db()
    print("users table dropped" if db.drop_legacy_users() else "no users table")
    return 0


def _backup(target: str) -> int:
    """A consistent copy of the database, safe while the app runs (WAL: copying the file is not)."""
    path = Path(target)
    if path.exists():
        print(f"{target} already exists: choose a new file", file=sys.stderr)
        return 1
    db.init_db()
    with closing(db.connect()) as source, closing(sqlite3.connect(path)) as copy:
        source.backup(copy)
    path.chmod(0o600)  # holds accounts and scan results
    print(f"database copied to {target}")
    return 0


def _delete_account(who: str, yes: bool) -> int:
    from app import erasure  # imports redis: only this command needs it
    from app.redis_client import get_redis

    db.init_db()
    try:
        todo = erasure.plan(who)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 2
    if not todo.exists:
        print(f"{who}: no account and no invitation", file=sys.stderr)
        return 1
    if todo.problem:
        print(f"{who} cannot be deleted: {todo.problem}", file=sys.stderr)
        return 1
    print("This deletes the account and its personal data. It cannot be undone.")
    print("\n".join(todo.summary()))
    if not yes:
        expected = todo.login or str(todo.github_id)
        try:
            typed = input(f"Type {expected} to confirm: ").strip()
        except EOFError:
            typed = ""
        if typed.lower().removeprefix("@") != expected.lower():
            print("Not confirmed: nothing was deleted.", file=sys.stderr)
            return 1
    done = erasure.delete_account(get_redis(), who)
    if done.problem:  # the members changed between the summary and the deletion
        print(f"{who} cannot be deleted: {done.problem}", file=sys.stderr)
        return 1
    events.record("info", "account.deleted", done.event_message(), actor="cli")
    print("Account deleted.")
    return 0


def _backup_event(result: str, message: str) -> int:
    """Called by the backup script (deploy/backup.sh) to put its outcome in the event log."""
    db.init_db()
    if result == "ok":
        events.record("info", "backup", f"copy made: {message}", source="backup")
    else:
        events.record("error", "backup", f"backup failed: {message}", source="backup")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("accounts", help="list the accounts that have signed in")
    sub.add_parser("invites", help="list invitations that have not been used yet")
    for name in ("invite", "revoke", "block", "unblock"):
        sub.add_parser(name, help=f"{name} an account").add_argument("who")
    delete = sub.add_parser("delete-account", help="delete an account and its personal data")
    delete.add_argument("who")
    delete.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    sub.add_parser("drop-legacy-users", help="drop the old password table")
    sub.add_parser("backup", help="copy the database to a new file").add_argument("target")
    event = sub.add_parser(
        "backup-event", help="record the outcome of a backup (used by the script)"
    )
    event.add_argument("result", choices=("ok", "failed"))
    event.add_argument("message", nargs="?", default="")
    args = parser.parse_args()
    if args.command == "accounts":
        return _accounts()
    if args.command == "invites":
        return _invites()
    if args.command == "drop-legacy-users":
        return _drop_legacy_users()
    if args.command == "backup":
        return _backup(args.target)
    if args.command == "backup-event":
        return _backup_event(args.result, args.message)
    if args.command == "delete-account":
        return _delete_account(args.who, args.yes)
    if args.command in ("invite", "revoke"):
        refused = _open_signup_refusal(args.command)
        if refused is not None:
            return refused
    if args.command == "invite":
        return _invite(args.who)
    if args.command == "revoke":
        return _revoke(args.who)
    return _block(args.who, args.command == "block")


if __name__ == "__main__":
    sys.exit(main())
