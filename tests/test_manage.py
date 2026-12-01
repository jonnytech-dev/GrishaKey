import pytest

import manage
from core import auth, storage

PASSWORD = "c0rrect1horseb@ttery"


@pytest.fixture
def data(tmp_path, monkeypatch):
    # A temporary data folder with two accounts: the first (admin) and jon (user)
    monkeypatch.setenv("GRISHAKEY_DATA", str(tmp_path))
    db_connection = storage.db_connect(tmp_path / "grishakey.db")
    storage.create_tables(db_connection)
    auth.register(db_connection, "first", "first@example.com", PASSWORD)
    jon_id = auth.register(db_connection, "jon", "jon@example.com", PASSWORD)
    db_connection.close()
    return tmp_path, jon_id


def open_db(tmp_path):
    return storage.db_connect(tmp_path / "grishakey.db")


def made_admin_rows(db_connection):
    return db_connection.execute("SELECT * FROM audit_log WHERE action = 'made_admin'").fetchall()


def role_of(db_connection, user_id):
    return storage.get_user_account(db_connection, user_id)["role"]


class Test_Make_Admin:
    def test_user_becomes_admin_with_audit_entry(self, data, capsys):
        tmp_path, jon_id = data
        assert manage.main(["make-admin", "jon@example.com"]) == 0
        assert "jon@example.com is now an admin." in capsys.readouterr().out

        db_connection = open_db(tmp_path)
        assert role_of(db_connection, jon_id) == "admin"
        rows = made_admin_rows(db_connection)
        assert len(rows) == 1
        assert rows[0]["target_user_id"] == jon_id
        assert rows[0]["actor_user_id"] is None
        assert rows[0]["detail"] == "via terminal"
        db_connection.close()

    def test_unknown_email(self, data, capsys):
        tmp_path, jon_id = data
        assert manage.main(["make-admin", "nobody@example.com"]) == 1
        assert "No account with that email." in capsys.readouterr().out

        db_connection = open_db(tmp_path)
        assert role_of(db_connection, jon_id) == "user"
        assert made_admin_rows(db_connection) == []
        db_connection.close()

    def test_already_admin(self, data, capsys):
        tmp_path, _jon_id = data
        assert manage.main(["make-admin", "first@example.com"]) == 0
        assert "first@example.com is already an admin." in capsys.readouterr().out

        db_connection = open_db(tmp_path)
        assert made_admin_rows(db_connection) == []
        db_connection.close()

    def test_email_ignores_case_and_spaces(self, data):
        tmp_path, jon_id = data
        assert manage.main(["make-admin", "  JON@Example.COM  "]) == 0

        db_connection = open_db(tmp_path)
        assert role_of(db_connection, jon_id) == "admin"
        db_connection.close()

    def test_disabled_account_gets_a_note_and_stays_disabled(self, data, capsys):
        tmp_path, jon_id = data
        db_connection = open_db(tmp_path)
        with db_connection:
            db_connection.execute("UPDATE users SET disabled_at = datetime('now') WHERE user_id = ?", (jon_id,))
        db_connection.close()

        assert manage.main(["make-admin", "jon@example.com"]) == 0
        assert "Note: this account is disabled." in capsys.readouterr().out
        db_connection = open_db(tmp_path)
        assert storage.get_user_account(db_connection, jon_id)["disabled_at"] is not None
        db_connection.close()

    @pytest.mark.parametrize("argv", [[], ["unknown"], ["make-admin"]])
    def test_bad_arguments_exit_2(self, data, argv):
        with pytest.raises(SystemExit) as exit_info:
            manage.main(argv)
        assert exit_info.value.code == 2
