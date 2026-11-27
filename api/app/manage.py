"""Admin CLI. Anyone with a GitHub account can sign in; this is how abuse is handled.

docker compose run --rm api python -m app.manage accounts
docker compose run --rm api python -m app.manage block octocat      # by login or by numeric id
docker compose run --rm api python -m app.manage unblock octocat
docker compose run --rm api python -m app.manage drop-legacy-users   # old password table

A blocked account cannot sign in and its open sessions stop working on the next request.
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
        print(f"Nessun account con login {who}: usa l'id numerico di GitHub", file=sys.stderr)
        return 1
    print(f"{who}: {'bloccato' if blocked else 'sbloccato'}")
    return 0


def _accounts() -> int:
    db.init_db()
    for row in db.list_accounts():
        flag = "BLOCCATO" if row["blocked"] else ""
        print(f"{row['github_id']:>12}  {row['login']:<40}  {row['last_login_at']}  {flag}")
    return 0


def _drop_legacy_users() -> int:
    db.init_db()
    print("Tabella users eliminata" if db.drop_legacy_users() else "Nessuna tabella users")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("accounts", help="elenca gli account che hanno fatto accesso")
    for name in ("block", "unblock"):
        sub.add_parser(name, help=f"{name} un account").add_argument("who")
    sub.add_parser("drop-legacy-users", help="elimina la vecchia tabella delle password")
    args = parser.parse_args()
    if args.command == "accounts":
        return _accounts()
    if args.command == "drop-legacy-users":
        return _drop_legacy_users()
    return _block(args.who, args.command == "block")


if __name__ == "__main__":
    sys.exit(main())
