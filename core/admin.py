# Admin tools: manage ACCOUNTS, never contents.
# Nothing in this file reads, decrypts, or returns vault data, entry data, or keys.
# Admins see account information only; other users' data stays locked with their own keys.
import sqlite3
from datetime import datetime, timezone

from core import sessions, storage
from core.models import Session

ROLES = ("admin", "user")

# Fields an admin may see for each account. Never hashes, salts, keys, nonces, or recovery data.
ACCOUNT_FIELDS = ("user_id", "username", "email", "role", "auth_source", "created_at",
                  "last_login_at", "disabled_at", "vaults_owned")

# Page sizes the admin page offers (anything else falls back to the first)
USER_PAGE_SIZES = (10, 25, 50)
ACTIVITY_PAGE_SIZES = (20, 50, 100, 200)
ACTIVITY_CATEGORIES = ("important", "signins", "all")


def _paging(page, per_page, allowed: tuple[int, ...]) -> tuple[int, int]:
    # (limit, offset) from a page number (at least 1) and an allowed page size
    per_page = per_page if per_page in allowed else allowed[0]
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    return per_page, (page - 1) * per_page


def _now() -> str:
    # UTC time in the same format SQLite uses, e.g. "2026-11-16 14:03:22"
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def is_active_admin(db_connection: sqlite3.Connection, session: Session | None) -> bool:
    # Checked against the database every time, so a demoted or disabled admin loses access at once
    # (the role saved in the Session at sign-in is never trusted for this)
    if session is None:
        return False
    account = storage.get_user_account(db_connection, session.user_id)
    return account is not None and account["role"] == "admin" and account["disabled_at"] is None


def _require_admin(db_connection: sqlite3.Connection, session: Session | None) -> None:
    if not is_active_admin(db_connection, session):
        raise PermissionError("Only admins can do this.")


def _get_target(db_connection: sqlite3.Connection, user_id: str) -> sqlite3.Row:
    account = storage.get_user_account(db_connection, user_id)
    if account is None:
        raise ValueError("That account doesn't exist.")
    return account


def _not_yourself(session: Session, user_id: str, what: str) -> None:
    if session.user_id == user_id:
        raise ValueError(f"You can't {what} your own account.")


def _check_admins_left(db_connection: sqlite3.Connection) -> None:
    # Run INSIDE the transaction, after the change: if no active admin is left, raising rolls it back
    if storage.count_admins(db_connection) == 0:
        raise ValueError("There must always be at least one active admin.")


# ---------- Startup ----------

def bootstrap_admin(db_connection: sqlite3.Connection) -> str | None:
    # Existing installs (made before admins existed): if there are accounts but no admin,
    # the oldest active account becomes the admin. Returns its username, or None if nothing changed.
    if storage.count_users(db_connection) == 0 or storage.count_admins(db_connection, include_disabled=True) > 0:
        return None
    oldest = storage.get_oldest_active_user(db_connection)
    if oldest is None:
        return None
    with db_connection:
        storage.set_user_role(db_connection, oldest["user_id"], "admin")
    storage.add_audit(db_connection, "admin_bootstrap", target_user_id=oldest["user_id"],
                      detail="oldest account made admin at startup")
    return oldest["username"]


# ---------- Accounts ----------

def list_users(db_connection: sqlite3.Connection, session: Session, search: str = "",
               page: int = 1, per_page: int = 10) -> tuple[list[dict], int]:
    # Account information only (see ACCOUNT_FIELDS), one page at a time.
    # Returns (rows on this page, how many accounts match the search in total).
    _require_admin(db_connection, session)
    limit, offset = _paging(page, per_page, USER_PAGE_SIZES)
    rows = storage.list_users_for_admin(db_connection, search, limit, offset)
    total = storage.count_users_for_admin(db_connection, search)
    users = []
    for row in rows:
        user = {field: row[field] for field in ACCOUNT_FIELDS}
        # Only "admin" and "user" exist; anything else is shown as a regular user
        if user["role"] not in ROLES:
            user["role"] = "user"
        users.append(user)
    return users, total


def disable_user(db_connection: sqlite3.Connection, session: Session, user_id: str) -> None:
    # Blocks sign-in and ends every session the account has (web and extension)
    _require_admin(db_connection, session)
    _not_yourself(session, user_id, "disable")
    _get_target(db_connection, user_id)
    with db_connection:
        storage.set_user_disabled(db_connection, user_id, _now())
        _check_admins_left(db_connection)
    sessions.destroy_user(user_id)
    storage.add_audit(db_connection, "user_disabled", actor_user_id=session.user_id, target_user_id=user_id)


def enable_user(db_connection: sqlite3.Connection, session: Session, user_id: str) -> None:
    _require_admin(db_connection, session)
    _get_target(db_connection, user_id)
    with db_connection:
        storage.set_user_disabled(db_connection, user_id, None)
    storage.add_audit(db_connection, "user_enabled", actor_user_id=session.user_id, target_user_id=user_id)


def set_role(db_connection: sqlite3.Connection, session: Session, user_id: str, role: str) -> None:
    # "admin" or "user"
    _require_admin(db_connection, session)
    if role not in ROLES:
        raise ValueError('Role must be "admin" or "user".')
    _not_yourself(session, user_id, "change the role of")
    _get_target(db_connection, user_id)
    with db_connection:
        storage.set_user_role(db_connection, user_id, role)
        _check_admins_left(db_connection)
    storage.add_audit(db_connection, "role_changed", actor_user_id=session.user_id, target_user_id=user_id,
                      detail=f"now {role}")


def delete_user(db_connection: sqlite3.Connection, session: Session, user_id: str) -> None:
    # Deletes the account and everything it alone owns. Refused if anyone else would lose data.
    _require_admin(db_connection, session)
    _not_yourself(session, user_id, "delete")
    target = _get_target(db_connection, user_id)
    if storage.user_owns_shared_vaults(db_connection, user_id):
        raise ValueError("This user owns shared vaults. Remove the other people first.")
    with db_connection:
        # Checked again inside the transaction, so nothing new can be shared in between
        if storage.user_owns_shared_vaults(db_connection, user_id):
            raise ValueError("This user owns shared vaults. Remove the other people first.")
        storage.delete_user_account(db_connection, user_id)
        _check_admins_left(db_connection)
    sessions.destroy_user(user_id)
    # The username is kept in the log so the entry still makes sense after the account is gone
    storage.add_audit(db_connection, "user_deleted", actor_user_id=session.user_id, target_user_id=user_id,
                      detail=f"deleted account {target['username']}")


# ---------- Settings ----------

def get_registration_open(db_connection: sqlite3.Connection, session: Session) -> bool:
    _require_admin(db_connection, session)
    return storage.get_setting(db_connection, "registration_open", "true") != "false"


def set_registration_open(db_connection: sqlite3.Connection, session: Session, is_open: bool) -> None:
    _require_admin(db_connection, session)
    storage.set_setting(db_connection, "registration_open", "true" if is_open else "false")
    storage.add_audit(db_connection, "registration_opened" if is_open else "registration_closed",
                      actor_user_id=session.user_id)


# ---------- Activity ----------

def list_activity(db_connection: sqlite3.Connection, session: Session, category: str = "important",
                  page: int = 1, per_page: int = 20) -> tuple[list[dict], int]:
    # The latest audit entries, newest first (account events only, never secrets), one page at a time.
    # category: "important" (all but normal sign-ins), "signins", or "all".
    # Returns (rows on this page, how many entries match the filter in total).
    _require_admin(db_connection, session)
    if category not in ACTIVITY_CATEGORIES:
        category = "important"
    limit, offset = _paging(page, per_page, ACTIVITY_PAGE_SIZES)
    rows = [dict(row) for row in storage.list_audit(db_connection, category, limit, offset)]
    return rows, storage.count_audit(db_connection, category)
