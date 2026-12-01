from fastapi import FastAPI
from fastapi.testclient import TestClient
import os
import pytest

import api
from core import admin, auth, sessions, sharing, storage, vault


PASSWORD = "c0rrect1horseb@ttery"

# Columns an admin must never receive
SECRET_FIELDS = ("password_hash", "kek_salt", "encrypted_dek", "encrypted_dek_nonce",
                 "encrypted_private_key", "private_key_nonce", "public_key",
                 "recovery_salt", "encrypted_dek_recovery", "encrypted_dek_recovery_nonce")


def setup_db(tmp_path):
    # Fresh DB with tables for each test
    db_connection = storage.db_connect(tmp_path / "test.db")
    storage.create_tables(db_connection)
    return db_connection


def make_session(db_connection, username):
    # Registers a user and logs them in, returning (user_id, Session)
    user_id = auth.register(db_connection, username, f"{username}@gmail.com", PASSWORD)
    return user_id, auth.login(db_connection, f"{username}@gmail.com", PASSWORD)


@pytest.fixture
def three(tmp_path):
    # jon (first account → admin), amy and eve (regular users)
    db_connection = setup_db(tmp_path)
    jon_id, jon = make_session(db_connection, "jon")
    amy_id, amy = make_session(db_connection, "amy")
    eve_id, eve = make_session(db_connection, "eve")
    yield db_connection, (jon_id, jon), (amy_id, amy), (eve_id, eve)
    db_connection.close()


def raw_user(db_connection, username, created_at):
    # A user row written straight to the DB (like an install made before admins existed)
    storage.create_user(db_connection, user_id=f"id-{username}", username=username,
                        email=f"{username}@gmail.com", password_hash="x", encrypted_dek=os.urandom(48),
                        encrypted_dek_nonce=os.urandom(12), kek_salt=os.urandom(16),
                        public_key=os.urandom(32), encrypted_private_key=os.urandom(48),
                        private_key_nonce=os.urandom(12))
    db_connection.execute("UPDATE users SET created_at = ? WHERE username = ?", (created_at, username))
    db_connection.commit()


# ========== Roles ==========

class Test_Roles:
    # The first account on an install is the admin; the next ones are regular users
    def test_first_user_is_admin_second_is_user(self, three):
        db_connection, (jon_id, _), (amy_id, _), _ = three
        assert storage.get_user_account(db_connection, jon_id)["role"] == "admin"
        assert storage.get_user_account(db_connection, amy_id)["role"] == "user"

    # Startup on an old install with no admin: the oldest account is promoted, with an audit entry
    def test_bootstrap_promotes_oldest_user(self, tmp_path):
        db_connection = setup_db(tmp_path)
        raw_user(db_connection, "newer", "2025-06-01 00:00:00")
        raw_user(db_connection, "oldest", "2024-01-01 00:00:00")

        assert admin.bootstrap_admin(db_connection) == "oldest"
        assert storage.get_user_account(db_connection, "id-oldest")["role"] == "admin"
        assert storage.get_user_account(db_connection, "id-newer")["role"] == "user"
        actions = [row["action"] for row in storage.list_audit(db_connection)]
        assert "admin_bootstrap" in actions

        # Runs on every startup, but only changes something once
        assert admin.bootstrap_admin(db_connection) is None
        db_connection.close()

    # An empty install has nobody to promote
    def test_bootstrap_does_nothing_without_users(self, tmp_path):
        db_connection = setup_db(tmp_path)
        assert admin.bootstrap_admin(db_connection) is None
        db_connection.close()

    # Older databases get the new columns without losing data
    def test_migration_adds_columns(self, tmp_path):
        db_connection = setup_db(tmp_path)
        _, jon = make_session(db_connection, "jon")
        storage.create_tables(db_connection)      # running it again is safe
        columns = [row["name"] for row in db_connection.execute("PRAGMA table_info(users)")]
        assert "disabled_at" in columns and "last_login_at" in columns
        assert auth.login(db_connection, "jon@gmail.com", PASSWORD).user_id == jon.user_id
        db_connection.close()


# ========== Permission checks ==========

class Test_Permissions:
    # Every admin function refuses a regular user, before doing anything
    def test_regular_user_gets_permission_error_everywhere(self, three):
        db_connection, (jon_id, _), (_, amy), (eve_id, _) = three
        calls = [
            lambda: admin.list_users(db_connection, amy),
            lambda: admin.disable_user(db_connection, amy, eve_id),
            lambda: admin.enable_user(db_connection, amy, eve_id),
            lambda: admin.set_role(db_connection, amy, eve_id, "admin"),
            lambda: admin.set_role(db_connection, amy, amy.user_id, "admin"),
            lambda: admin.delete_user(db_connection, amy, jon_id),
            lambda: admin.set_registration_open(db_connection, amy, False),
            lambda: admin.get_registration_open(db_connection, amy),
            lambda: admin.list_activity(db_connection, amy),
        ]
        for call in calls:
            with pytest.raises(PermissionError):
                call()
        # Nothing changed
        assert storage.get_user_account(db_connection, eve_id)["disabled_at"] is None
        assert storage.get_user_account(db_connection, amy.user_id)["role"] == "user"
        assert storage.get_user_account(db_connection, jon_id) is not None

    # No session at all is refused too
    def test_no_session_is_refused(self, three):
        db_connection = three[0]
        with pytest.raises(PermissionError):
            admin.list_users(db_connection, None)

    # A demoted admin loses access at once, even with the Session from when they were an admin
    def test_role_is_checked_in_the_database(self, three):
        db_connection, (_, jon), (amy_id, amy_old), _ = three
        admin.set_role(db_connection, jon, amy_id, "admin")
        amy_admin = auth.login(db_connection, "amy@gmail.com", PASSWORD)
        admin.list_users(db_connection, amy_admin)
        admin.set_role(db_connection, jon, amy_id, "user")
        with pytest.raises(PermissionError):
            admin.list_users(db_connection, amy_admin)

    # A disabled admin can't use admin tools
    def test_disabled_admin_is_refused(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        admin.set_role(db_connection, jon, amy_id, "admin")
        amy = auth.login(db_connection, "amy@gmail.com", PASSWORD)
        admin.disable_user(db_connection, jon, amy_id)
        with pytest.raises(PermissionError):
            admin.list_users(db_connection, amy)


# ========== List users ==========

class Test_List_Users:
    # Account info only: no hashes, salts, keys, nonces, or recovery data
    def test_list_users_has_no_secret_fields(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        auth.create_recovery_code(db_connection, amy_id, PASSWORD)
        users, total = admin.list_users(db_connection, jon)
        assert len(users) == 3 and total == 3
        for user in users:
            for field in SECRET_FIELDS:
                assert field not in user
            assert set(user) == set(admin.ACCOUNT_FIELDS)
            for value in user.values():
                assert not isinstance(value, bytes)

    # The storage query itself never selects secrets either
    def test_storage_query_has_no_secret_columns(self, three):
        db_connection = three[0]
        for row in storage.list_users_for_admin(db_connection):
            assert not set(row.keys()) & set(SECRET_FIELDS)

    # Shows sign-in time and owned vault count
    def test_list_users_details(self, three):
        db_connection, (jon_id, jon), _, _ = three
        sharing.create_vault(db_connection, jon, "Work")
        me = next(u for u in admin.list_users(db_connection, jon)[0] if u["user_id"] == jon_id)
        assert me["vaults_owned"] == 2          # Personal + Work
        assert me["last_login_at"] is not None
        assert me["disabled_at"] is None


# ========== Disable / enable ==========

class Test_Disable:
    def test_disabled_user_cannot_sign_in(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        admin.disable_user(db_connection, jon, amy_id)

        # Right password → the disabled message
        with pytest.raises(auth.AccountDisabledError, match="This account is disabled"):
            auth.login(db_connection, "amy@gmail.com", PASSWORD)
        # Wrong password → the usual vague error (doesn't reveal anything)
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "amy@gmail.com", "wr0ng!password-1")

    def test_disable_ends_existing_sessions(self, three):
        db_connection, (_, jon), (amy_id, amy), _ = three
        web_token = sessions.create(amy)
        extension_token = sessions.create(amy)
        admin.disable_user(db_connection, jon, amy_id)
        assert sessions.get(web_token) is None
        assert sessions.get(extension_token) is None

    def test_enable_restores_sign_in(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        admin.disable_user(db_connection, jon, amy_id)
        admin.enable_user(db_connection, jon, amy_id)
        assert auth.login(db_connection, "amy@gmail.com", PASSWORD).user_id == amy_id

    # Recovery codes can't get around a disabled account
    def test_recovery_refuses_disabled_account(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        code = auth.create_recovery_code(db_connection, amy_id, PASSWORD)
        admin.disable_user(db_connection, jon, amy_id)
        with pytest.raises(auth.AccountDisabledError):
            auth.recover_account(db_connection, "amy@gmail.com", code, "n3w-password-12345")
        # The password was not changed
        admin.enable_user(db_connection, jon, amy_id)
        assert auth.login(db_connection, "amy@gmail.com", PASSWORD).user_id == amy_id

    def test_unknown_user(self, three):
        db_connection, (_, jon), _, _ = three
        with pytest.raises(ValueError):
            admin.disable_user(db_connection, jon, "no-such-user")


# ========== Guardrails ==========

class Test_Guardrails:
    def test_cannot_disable_demote_or_delete_yourself(self, three):
        db_connection, (jon_id, jon), _, _ = three
        with pytest.raises(ValueError):
            admin.disable_user(db_connection, jon, jon_id)
        with pytest.raises(ValueError):
            admin.set_role(db_connection, jon, jon_id, "user")
        with pytest.raises(ValueError):
            admin.delete_user(db_connection, jon, jon_id)
        account = storage.get_user_account(db_connection, jon_id)
        assert account["role"] == "admin" and account["disabled_at"] is None

    def test_invalid_role(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        with pytest.raises(ValueError):
            admin.set_role(db_connection, jon, amy_id, "owner")

    # The last active admin can't be removed. Normally only reachable in a race (another admin was
    # demoted at the same moment), so the admin check is skipped here to reach the guard directly.
    @pytest.mark.parametrize("action", ["demote", "disable", "delete"])
    def test_cannot_remove_last_admin(self, three, monkeypatch, action):
        db_connection, (jon_id, _), (_, amy), _ = three
        monkeypatch.setattr(admin, "_require_admin", lambda db, session: None)
        with pytest.raises(ValueError, match="at least one active admin"):
            if action == "demote":
                admin.set_role(db_connection, amy, jon_id, "user")
            elif action == "disable":
                admin.disable_user(db_connection, amy, jon_id)
            else:
                admin.delete_user(db_connection, amy, jon_id)
        # Rolled back: jon is still an active admin
        account = storage.get_user_account(db_connection, jon_id)
        assert account["role"] == "admin" and account["disabled_at"] is None

    # With two admins, one can demote the other
    def test_can_demote_another_admin(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        admin.set_role(db_connection, jon, amy_id, "admin")
        admin.set_role(db_connection, jon, amy_id, "user")
        assert storage.get_user_account(db_connection, amy_id)["role"] == "user"


# ========== Delete ==========

class Test_Delete:
    def test_refuses_when_vault_has_other_members(self, three):
        db_connection, (_, jon), (amy_id, amy), _ = three
        work = sharing.create_vault(db_connection, amy, "Work")
        sharing.share_vault(db_connection, amy, work, "eve@gmail.com")
        with pytest.raises(ValueError, match="owns shared vaults"):
            admin.delete_user(db_connection, jon, amy_id)
        assert storage.get_user_account(db_connection, amy_id) is not None

    def test_refuses_when_entry_is_shared_directly(self, three):
        db_connection, (_, jon), (amy_id, amy), _ = three
        personal = sharing.list_vaults(db_connection, amy)[0].vault_id
        entry = vault.add_entry(db_connection, amy, personal, "Gmail", "", "amy", "Pw-123456!", "")
        sharing.share_entry(db_connection, amy, entry, "eve@gmail.com")
        with pytest.raises(ValueError, match="owns shared vaults"):
            admin.delete_user(db_connection, jon, amy_id)

    def test_deletes_account_and_what_it_alone_owns(self, three):
        db_connection, (_, jon), (amy_id, amy), (eve_id, eve) = three
        personal = sharing.list_vaults(db_connection, amy)[0].vault_id
        vault.add_entry(db_connection, amy, personal, "Gmail", "", "amy", "Pw-123456!", "")
        token = sessions.create(amy)

        # amy is also a member of eve's vault, and added an entry there
        eve_work = sharing.create_vault(db_connection, eve, "Eve work")
        sharing.share_vault(db_connection, eve, eve_work, "amy@gmail.com", "edit")
        amy_in_eve = vault.add_entry(db_connection, amy, eve_work, "Shared", "", "amy", "Pw-654321!", "")

        admin.delete_user(db_connection, jon, amy_id)

        assert storage.get_user_account(db_connection, amy_id) is None
        assert db_connection.execute("SELECT COUNT(*) FROM vaults WHERE owner_id = ?", (amy_id,)).fetchone()[0] == 0
        assert db_connection.execute("SELECT COUNT(*) FROM vault_entries WHERE vault_id = ?", (personal,)).fetchone()[0] == 0
        assert db_connection.execute("SELECT COUNT(*) FROM vault_shares WHERE user_id = ?", (amy_id,)).fetchone()[0] == 0
        assert db_connection.execute("SELECT COUNT(*) FROM login_attempts WHERE email = 'amy@gmail.com'").fetchone()[0] == 0
        assert sessions.get(token) is None
        # eve keeps her vault and the entry amy added to it
        assert vault.get_entry(db_connection, eve, amy_in_eve).title == "Shared"


# ========== Sign-ups ==========

class Test_Registration:
    def test_closed_registration_is_refused(self, three):
        db_connection, (_, jon), _, _ = three
        admin.set_registration_open(db_connection, jon, False)
        assert admin.get_registration_open(db_connection, jon) is False
        assert auth.is_registration_open(db_connection) is False
        with pytest.raises(auth.RegistrationClosedError, match="Sign-ups are closed"):
            auth.register(db_connection, "kim", "kim@gmail.com", PASSWORD)
        assert storage.get_user_by_email(db_connection, "kim@gmail.com") is None

        admin.set_registration_open(db_connection, jon, True)
        assert isinstance(auth.register(db_connection, "kim", "kim@gmail.com", PASSWORD), str)

    # With zero users, sign-up always works, so a new install can create its first admin
    def test_empty_install_can_always_register(self, tmp_path):
        db_connection = setup_db(tmp_path)
        storage.set_setting(db_connection, "registration_open", "false")
        user_id = auth.register(db_connection, "jon", "jon@gmail.com", PASSWORD)
        assert storage.get_user_account(db_connection, user_id)["role"] == "admin"
        db_connection.close()

    def test_open_by_default(self, three):
        db_connection, (_, jon), _, _ = three
        assert admin.get_registration_open(db_connection, jon) is True


# ========== Admins can't read other people's data ==========

class Test_No_Access_To_Contents:
    def test_admin_cannot_read_other_users_entries_or_vaults(self, three):
        db_connection, (_, jon), (_, amy), _ = three
        amy_vault = sharing.create_vault(db_connection, amy, "Amy private")
        secret = vault.add_entry(db_connection, amy, amy_vault, "Bank", "https://bank.example",
                                 "amy", "Amy-Bank-Pw!99", "pin 1234")

        assert vault.get_entry(db_connection, jon, secret) is None
        assert all(e.vault_entry_id != secret for e in vault.list_entries(db_connection, jon))
        jon_vaults = {v.vault_id for v in sharing.list_vaults(db_connection, jon)}
        assert amy_vault not in jon_vaults

    # Nothing an admin function returns contains another user's entry data
    def test_admin_outputs_contain_no_vault_data(self, three):
        db_connection, (_, jon), (_, amy), _ = three
        personal = sharing.list_vaults(db_connection, amy)[0].vault_id
        vault.add_entry(db_connection, amy, personal, "Bank", "https://bank.example",
                        "amy", "Amy-Bank-Pw!99", "pin 1234")
        text = repr(admin.list_users(db_connection, jon)) + repr(admin.list_activity(db_connection, jon, "all", 1, 200))
        for leaked in ("Amy-Bank-Pw!99", "Bank", "bank.example", "pin 1234", "Personal"):
            assert leaked not in text


# ========== Activity log ==========

class Test_Audit:
    def test_sign_in_success_and_failure_are_logged(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "amy@gmail.com", "wr0ng!password-1")
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "nobody@gmail.com", "wr0ng!password-1")
        rows, _ = admin.list_activity(db_connection, jon, "all", 1, 200)
        success = [r for r in rows if r["action"] == "login_success" and r["target_user_id"] == amy_id]
        failed = [r for r in rows if r["action"] == "login_failed"]
        assert success and success[0]["detail"] == "via web"
        assert {r["target_user_id"] for r in failed} == {amy_id, None}

    def test_admin_actions_are_logged_with_admin_as_actor(self, three):
        db_connection, (jon_id, jon), (amy_id, _), (eve_id, _) = three
        admin.disable_user(db_connection, jon, amy_id)
        admin.enable_user(db_connection, jon, amy_id)
        admin.set_role(db_connection, jon, amy_id, "admin")
        admin.set_role(db_connection, jon, amy_id, "user")
        admin.set_registration_open(db_connection, jon, False)
        admin.set_registration_open(db_connection, jon, True)
        admin.delete_user(db_connection, jon, eve_id)

        rows, _ = admin.list_activity(db_connection, jon, "all", 1, 200)
        mine = {r["action"] for r in rows if r["actor_user_id"] == jon_id}
        for action in ("user_disabled", "user_enabled", "role_changed", "registration_closed",
                       "registration_opened", "user_deleted"):
            assert action in mine
        # Newest first
        assert rows[0]["action"] == "user_deleted"

    def test_other_account_events_are_logged(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        code = auth.create_recovery_code(db_connection, amy_id, PASSWORD)
        with pytest.raises(auth.InvalidCredentialsError):
            auth.recover_account(db_connection, "amy@gmail.com", "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", "n3w-password-12345")
        auth.recover_account(db_connection, "amy@gmail.com", code, "n3w-password-12345")
        auth.change_password(db_connection, amy_id, "n3w-password-12345", PASSWORD)
        admin.disable_user(db_connection, jon, amy_id)
        with pytest.raises(auth.AccountDisabledError):
            auth.login(db_connection, "amy@gmail.com", PASSWORD)

        actions = {r["action"] for r in admin.list_activity(db_connection, jon, "all", 1, 200)[0] if r["target_user_id"] == amy_id}
        for action in ("register", "recovery_failed", "recovery_used", "password_changed",
                       "login_disabled"):
            assert action in actions

    def test_lockout_is_logged(self, three, monkeypatch):
        db_connection, (_, jon), (amy_id, _), _ = three
        monkeypatch.setattr(auth, "MAX_FAILED_LOGIN_ATTEMPTS", 1)
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "amy@gmail.com", "wr0ng!password-1")
        with pytest.raises(auth.AccountLockedError):
            auth.login(db_connection, "amy@gmail.com", PASSWORD)
        rows, _ = admin.list_activity(db_connection, jon, "all", 1, 200)
        assert any(r["action"] == "login_locked" and r["target_user_id"] == amy_id for r in rows)

    # No detail ever holds a password, recovery code, email, or key
    def test_details_hold_no_secrets(self, three):
        db_connection, (_, jon), (amy_id, amy), (eve_id, _) = three
        code = auth.create_recovery_code(db_connection, amy_id, PASSWORD)
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "amy@gmail.com", "wr0ng!password-1")
        auth.recover_account(db_connection, "amy@gmail.com", code, "n3w-password-12345")
        admin.disable_user(db_connection, jon, eve_id)
        admin.delete_user(db_connection, jon, eve_id)

        rows, _ = admin.list_activity(db_connection, jon, "all", 1, 200)
        assert rows
        for row in rows:
            for value in row.values():
                assert not isinstance(value, bytes)
            detail = row["detail"] or ""
            for secret in (PASSWORD, "wr0ng!password-1", "n3w-password-12345", code, "@"):
                assert secret not in detail


# ========== Extension API ==========

class Test_API:
    @pytest.fixture
    def client(self, tmp_path):
        db_path = tmp_path / "test.db"
        db_connection = storage.db_connect(db_path)
        storage.create_tables(db_connection)
        _, jon = make_session(db_connection, "jon")
        amy_id, _ = make_session(db_connection, "amy")
        db_connection.close()
        api.setup(db_path)
        test_app = FastAPI()
        test_app.include_router(api.router)
        return TestClient(test_app), db_path, jon, amy_id

    def test_disabled_user_gets_403(self, client):
        test_client, db_path, jon, amy_id = client
        token = test_client.post("/api/v1/login", json={"email": "amy@gmail.com", "password": PASSWORD}).json()["token"]

        db_connection = storage.db_connect(db_path)
        admin.disable_user(db_connection, jon, amy_id)
        db_connection.close()

        # The existing extension token stops working
        assert test_client.get("/api/v1/vaults", headers={"Authorization": f"Bearer {token}"}).status_code == 401
        # And signing in again is refused with the disabled message
        response = test_client.post("/api/v1/login", json={"email": "amy@gmail.com", "password": PASSWORD})
        assert response.status_code == 403
        assert response.json()["detail"] == auth.DISABLED_MESSAGE

    # Extension sign-ins are logged; sign-outs are not (too noisy)
    def test_extension_sign_in_is_logged_but_not_logout(self, client):
        test_client, db_path, jon, amy_id = client
        token = test_client.post("/api/v1/login", json={"email": "amy@gmail.com", "password": PASSWORD}).json()["token"]
        test_client.post("/api/v1/logout", headers={"Authorization": f"Bearer {token}"})

        db_connection = storage.db_connect(db_path)
        rows, _ = admin.list_activity(db_connection, jon, "all", 1, 200)
        db_connection.close()
        assert any(r["action"] == "login_success" and r["detail"] == "via extension" for r in rows)
        assert not any(r["action"] == "logout" for r in rows)

    # No admin routes in the API
    def test_no_admin_routes(self):
        assert not any("admin" in route.path for route in api.router.routes)


# ========== Account type (Local / AD) ==========

class Test_Auth_Source:
    # New accounts are Local, and the column is in list_users rows
    def test_new_accounts_are_local(self, three):
        db_connection, (_, jon), _, _ = three
        users, _ = admin.list_users(db_connection, jon)
        assert users and all(u["auth_source"] == "local" for u in users)
        for user in users:
            for field in SECRET_FIELDS:
                assert field not in user

    # Accounts made before the column existed get 'local' from the migration
    def test_existing_accounts_become_local(self, tmp_path):
        db_connection = storage.db_connect(tmp_path / "old.db")
        db_connection.execute("""CREATE TABLE users(
            user_id TEXT NOT NULL PRIMARY KEY, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
            encrypted_dek BLOB NOT NULL, encrypted_dek_nonce BLOB NOT NULL, kek_salt BLOB NOT NULL,
            public_key BLOB NOT NULL, encrypted_private_key BLOB NOT NULL, private_key_nonce BLOB NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
        db_connection.execute("INSERT INTO users (user_id, username, email, password_hash, encrypted_dek, "
                              "encrypted_dek_nonce, kek_salt, public_key, encrypted_private_key, private_key_nonce) "
                              "VALUES ('old', 'old', 'old@gmail.com', 'x', x'00', x'00', x'00', x'00', x'00', x'00')")
        db_connection.commit()
        storage.create_tables(db_connection)
        assert db_connection.execute("SELECT auth_source FROM users WHERE user_id = 'old'").fetchone()[0] == "local"
        db_connection.close()


# ========== Users: search and paging ==========

class Test_User_Search_And_Paging:
    @pytest.fixture
    def many(self, tmp_path):
        # An admin plus 13 users written straight to the DB (registering them would be slow)
        db_connection = setup_db(tmp_path)
        _, jon = make_session(db_connection, "jon")
        for i in range(12):
            raw_user(db_connection, f"user{i:02d}", "2025-01-01 00:00:00")
        raw_user(db_connection, "Kim_Lee", "2025-01-01 00:00:00")
        yield db_connection, jon
        db_connection.close()

    def test_search_by_username_and_email_any_case(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        rows, total = admin.list_users(db_connection, jon, search="AM")
        assert total == 1 and rows[0]["user_id"] == amy_id
        rows, total = admin.list_users(db_connection, jon, search="eve@GMAIL")
        assert total == 1 and rows[0]["username"] == "eve"
        rows, total = admin.list_users(db_connection, jon, search="nobody-matches")
        assert rows == [] and total == 0

    def test_wildcards_are_literal(self, many):
        db_connection, jon = many
        assert admin.list_users(db_connection, jon, search="%") == ([], 0)
        assert admin.list_users(db_connection, jon, search="\\") == ([], 0)
        # "_" only matches a real underscore (Kim_Lee), not any one character
        rows, total = admin.list_users(db_connection, jon, search="_")
        assert total == 1 and rows[0]["username"] == "Kim_Lee"

    def test_search_is_trimmed_and_capped(self, three):
        db_connection, (_, jon), _, _ = three
        assert admin.list_users(db_connection, jon, search="  amy  ")[1] == 1
        assert admin.list_users(db_connection, jon, search="a" * 500)[1] == 0

    # 13 users, 10 per page: 10 on page 1, 3 on page 2
    def test_thirteen_users(self, tmp_path):
        db_connection = setup_db(tmp_path)
        _, jon = make_session(db_connection, "jon")
        for i in range(12):
            raw_user(db_connection, f"user{i:02d}", "2025-01-01 00:00:00")
        page1, total = admin.list_users(db_connection, jon, page=1, per_page=10)
        page2, _ = admin.list_users(db_connection, jon, page=2, per_page=10)
        assert total == 13 and len(page1) == 10 and len(page2) == 3
        assert not {u["user_id"] for u in page1} & {u["user_id"] for u in page2}
        names = [u["username"] for u in page1 + page2]
        assert names == sorted(names, key=str.lower)
        db_connection.close()

    def test_bad_page_size_and_page_fall_back(self, many):
        db_connection, jon = many
        assert len(admin.list_users(db_connection, jon, per_page=1000)[0]) == 10
        assert len(admin.list_users(db_connection, jon, per_page=25)[0]) == 14
        assert len(admin.list_users(db_connection, jon, page=0)[0]) == 10
        assert len(admin.list_users(db_connection, jon, page=-5)[0]) == 10


# ========== Activity: filter, paging, retention ==========

class Test_Activity_Filter_And_Paging:
    def test_important_hides_normal_sign_ins(self, three):
        db_connection, (_, jon), (amy_id, _), _ = three
        admin.disable_user(db_connection, jon, amy_id)
        rows, total = admin.list_activity(db_connection, jon)          # "important" is the default
        actions = {r["action"] for r in rows}
        assert "login_success" not in actions and "user_disabled" in actions
        assert total == storage.count_audit(db_connection, "important")

    def test_signins_shows_only_sign_in_events(self, three):
        db_connection, (_, jon), _, _ = three
        with pytest.raises(auth.InvalidCredentialsError):
            auth.login(db_connection, "amy@gmail.com", "wr0ng!password-1")
        rows, total = admin.list_activity(db_connection, jon, "signins", 1, 200)
        assert rows and total == len(rows)
        assert {r["action"] for r in rows} <= set(storage.SIGNIN_ACTIONS)
        assert {"login_success", "login_failed"} <= {r["action"] for r in rows}

    def test_all_includes_everything(self, three):
        db_connection, (_, jon), _, _ = three
        _, everything = admin.list_activity(db_connection, jon, "all")
        assert everything == db_connection.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]

    def test_page_sizes(self, three):
        db_connection, (_, jon), _, _ = three
        for _ in range(30):
            storage.add_audit(db_connection, "user_enabled", actor_user_id=jon.user_id)
        assert len(admin.list_activity(db_connection, jon, "all", 1, 500)[0]) == 20     # falls back to 20
        rows, total = admin.list_activity(db_connection, jon, "all", 1, 200)
        assert len(rows) == total > 30
        page2, _ = admin.list_activity(db_connection, jon, "all", 2, 20)
        assert len(page2) == total - 20

    def test_unknown_category_falls_back_to_important(self, three):
        db_connection, (_, jon), _, _ = three
        rows, _ = admin.list_activity(db_connection, jon, "everything-please", 1, 200)
        assert rows and all(r["action"] != "login_success" for r in rows)

    # Signing out (web or extension) no longer writes anything
    def test_no_sign_out_entries(self, three):
        db_connection, _, _, _ = three
        assert not hasattr(auth, "record_logout")
        assert db_connection.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'logout'").fetchone()[0] == 0

    def test_retention_deletes_only_old_entries(self, three):
        db_connection = three[0]
        db_connection.execute("INSERT INTO audit_log (at, action) VALUES (datetime('now', '-100 days'), 'old')")
        db_connection.execute("INSERT INTO audit_log (at, action) VALUES (datetime('now', '-10 days'), 'recent')")
        db_connection.commit()
        assert storage.delete_old_audit(db_connection, 90) == 1
        actions = {row[0] for row in db_connection.execute("SELECT action FROM audit_log")}
        assert "old" not in actions and "recent" in actions and "login_success" in actions

    def test_updated_functions_still_need_admin(self, three):
        db_connection, _, (_, amy), _ = three
        with pytest.raises(PermissionError):
            admin.list_users(db_connection, amy, search="jon", page=2, per_page=25)
        with pytest.raises(PermissionError):
            admin.list_activity(db_connection, amy, "all", 1, 200)
