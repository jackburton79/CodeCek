"""Admin CLI. Access is by invitation only: this is how people are let in and kept out.

docker compose exec api python -m app.manage invite octocat      # by GitHub login or numeric id
docker compose exec api python -m app.manage revoke octocat
docker compose exec api python -m app.manage invites             # invitations not used yet
docker compose exec api python -m app.manage accounts
docker compose exec api python -m app.manage block octocat       # by login or by numeric id
docker compose exec api python -m app.manage unblock octocat
docker compose exec api python -m app.manage drop-legacy-users   # old password table

An invitation names a GitHub login (or a numeric id, which cannot be renamed) and is used up by
the first sign-in. Logins in ADMIN_LOGINS can always sign in. `revoke` and `block` also end open
sessions on the next request.
"""

import argparse
import sys

from app import db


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


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("accounts", help="list the accounts that have signed in")
    sub.add_parser("invites", help="list invitations that have not been used yet")
    for name in ("invite", "revoke", "block", "unblock"):
        sub.add_parser(name, help=f"{name} an account").add_argument("who")
    sub.add_parser("drop-legacy-users", help="drop the old password table")
    args = parser.parse_args()
    if args.command == "accounts":
        return _accounts()
    if args.command == "invites":
        return _invites()
    if args.command == "drop-legacy-users":
        return _drop_legacy_users()
    if args.command == "invite":
        return _invite(args.who)
    if args.command == "revoke":
        return _revoke(args.who)
    return _block(args.who, args.command == "block")


if __name__ == "__main__":
    sys.exit(main())
