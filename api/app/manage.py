"""Admin CLI. Accounts are created here: there is no public registration.

docker compose run --rm api python -m app.manage create-user you@example.com
"""

import argparse
import getpass
import sqlite3
import sys

from app import db
from app.security import hash_password

MIN_PASSWORD_LENGTH = 12


def create_user(email: str) -> int:
    email = email.strip().lower()
    if "@" not in email or len(email) > 254:
        print("Email non valida", file=sys.stderr)
        return 2
    password = getpass.getpass("Password: ")
    if password != getpass.getpass("Ripeti la password: "):
        print("Le password non coincidono", file=sys.stderr)
        return 2
    if not MIN_PASSWORD_LENGTH <= len(password) <= 1024:
        print(f"La password deve avere almeno {MIN_PASSWORD_LENGTH} caratteri", file=sys.stderr)
        return 2
    db.init_db()
    try:
        db.create_user(email, hash_password(password))
    except sqlite3.IntegrityError:
        print("Esiste già un utente con questa email", file=sys.stderr)
        return 1
    print(f"Utente {email} creato")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.manage")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="crea un utente")
    cu.add_argument("email")
    args = parser.parse_args()
    return create_user(args.email)


if __name__ == "__main__":
    sys.exit(main())
