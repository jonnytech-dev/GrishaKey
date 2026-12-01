# Command-line tools for the server owner. Run from the project folder:
#   python manage.py make-admin you@example.com
# In Docker:
#   docker compose exec grishakey python manage.py make-admin you@example.com
# Never imports main.py (that would start the web server and need STORAGE_SECRET).
import argparse
import os
import sys
from pathlib import Path

from core import storage

BASE_DIR = Path(__file__).resolve().parent


def db_path() -> Path:
    # Same place main.py uses (copied from main.py): GRISHAKEY_DATA, or a "data" folder here
    return Path(os.environ.get("GRISHAKEY_DATA", BASE_DIR / "data")) / "grishakey.db"


def make_admin(email: str) -> int:
    # Changes the role only. Never touches passwords, keys, or vault data.
    email = email.strip().lower()
    path = db_path()
    if not path.is_file():
        print(f"No database found at {path}. Start the app once first, or set GRISHAKEY_DATA.")
        return 1

    db_connection = storage.db_connect(path)
    try:
        # Same startup migrations the app runs, so older databases have the role columns
        storage.create_tables(db_connection)

        user = storage.get_user_by_email(db_connection, email)
        if user is None:
            print("No account with that email.")
            return 1

        account = storage.get_user_account(db_connection, user["user_id"])
        if user["role"] == "admin":
            print(f"{email} is already an admin.")
            return 0

        with db_connection:
            storage.set_user_role(db_connection, user["user_id"], "admin")
        storage.add_audit(db_connection, "made_admin", target_user_id=user["user_id"], detail="via terminal")

        print(f"{email} is now an admin. They'll see the Admin page the next time they sign in.")
        if account is not None and account["disabled_at"] is not None:
            print("Note: this account is disabled.")
        return 0
    finally:
        db_connection.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python manage.py", description="GrishaKey server tools.")
    commands = parser.add_subparsers(dest="command", required=True, metavar="make-admin <email>")
    make = commands.add_parser("make-admin", help="Make an existing account an admin.")
    make.add_argument("email")
    # No or unknown arguments: argparse prints the usage line and exits with code 2
    args = parser.parse_args(argv)
    if args.command == "make-admin":
        return make_admin(args.email)
    parser.print_usage()
    return 2


if __name__ == "__main__":
    sys.exit(main())
