import pytest

from app import db


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))
    db.init_db()


def test_a_trusted_sign_in_creates_the_account():
    assert db.record_login(4242, "octocat", trusted=True) is True
    assert [(r["github_id"], r["login"]) for r in db.list_accounts()] == [(4242, "octocat")]


def test_a_renamed_account_keeps_its_identity():
    db.record_login(4242, "old-name", trusted=True)
    db.record_login(4242, "new-name", trusted=True)
    rows = db.list_accounts()
    assert len(rows) == 1 and rows[0]["login"] == "new-name"


def test_a_reused_login_is_a_different_account():
    """GitHub can give an abandoned name to someone else: the id tells them apart."""
    db.record_login(1, "shared-name", trusted=True)
    db.record_login(2, "shared-name", trusted=True)
    assert len(db.list_accounts()) == 2


def test_blocked_account_cannot_sign_in_and_unblocking_restores_it():
    db.record_login(7, "abuser", trusted=True)
    assert db.set_blocked_by_login("ABUSER", True) == 1  # names compare case-insensitively
    assert db.is_blocked(7)
    assert db.record_login(7, "abuser", trusted=True) is False
    assert db.set_blocked_by_login("abuser", False) == 1
    assert db.record_login(7, "abuser", trusted=True) is True


def test_an_account_that_never_signed_in_can_be_blocked_by_id():
    db.set_blocked_by_id(99, True)
    assert db.is_blocked(99)
    assert db.record_login(99, "late-arrival", trusted=True) is False


def test_unknown_account_is_not_blocked():
    assert db.is_blocked(12345) is False
    assert db.set_blocked_by_login("nobody", True) == 0


def test_blocking_one_account_does_not_touch_others():
    db.record_login(1, "a", trusted=True)
    db.record_login(2, "b", trusted=True)
    db.set_blocked_by_login("a", True)
    assert not db.is_blocked(2)


def test_legacy_password_table_is_dropped_on_request():
    import sqlite3

    conn = sqlite3.connect(db._path())
    conn.execute("CREATE TABLE users (id INTEGER, email TEXT, password_hash TEXT)")
    conn.commit()
    conn.close()
    assert db.drop_legacy_users() is True
    assert db.drop_legacy_users() is False
    db.record_login(1, "a", trusted=True)  # accounts are untouched
    assert len(db.list_accounts()) == 1


def test_nobody_signs_in_without_an_invitation_and_nothing_is_stored():
    assert db.record_login(5, "stranger") is False
    assert db.list_accounts() == []
    assert not db.access_allowed(5, "stranger")


def test_an_invitation_by_login_is_used_up_by_the_first_sign_in():
    assert db.invite("@Octocat") is False  # nobody has signed in yet: the invitation waits
    assert [r["key"] for r in db.list_invites()] == ["octocat"]
    assert db.record_login(4242, "OctoCat") is True
    assert db.list_invites() == []
    assert db.access_allowed(4242, "octocat")
    assert db.record_login(4242, "octocat") is True  # and the account stays allowed


def test_an_invitation_by_numeric_id_survives_a_rename():
    db.invite("4242")
    assert db.record_login(4242, "whatever-name") is True
    assert db.record_login(4343, "whatever-name") is False  # same name, other account


def test_an_invitation_is_not_used_by_someone_else():
    db.invite("octocat")
    assert db.record_login(1, "someone-else") is False
    assert [r["key"] for r in db.list_invites()] == ["octocat"]


def test_inviting_an_existing_account_enables_it_and_revoking_disables_it():
    db.record_login(7, "member", trusted=True)
    db.revoke("member")
    assert not db.access_allowed(7, "member")
    assert db.invite("MEMBER") is True
    assert db.access_allowed(7, "member")
    assert db.revoke("member") == 1
    assert not db.access_allowed(7, "member")
    assert db.record_login(7, "member") is False


def test_revoking_cancels_a_waiting_invitation():
    db.invite("later")
    assert db.revoke("later") == 1
    assert db.record_login(9, "later") is False
    assert db.revoke("later") == 0


def test_a_blocked_account_stays_out_even_if_invited():
    db.set_blocked_by_id(8, True)
    db.invite("8")
    assert db.record_login(8, "blocked-one") is False
    assert not db.access_allowed(8, "blocked-one")


def test_admin_logins_always_sign_in_and_losing_the_listing_ends_access(monkeypatch):
    monkeypatch.setenv("ADMIN_LOGINS", "Boss, @other")
    assert db.record_login(1, "boss") is True
    assert db.access_allowed(1, "boss")
    monkeypatch.setenv("ADMIN_LOGINS", "")
    assert not db.access_allowed(1, "boss")  # admin status was never stored as a permission
    assert db.record_login(1, "boss") is False


def test_databases_from_the_open_registration_version_start_closed(tmp_path, monkeypatch):
    import sqlite3

    path = tmp_path / "old.db"
    monkeypatch.setenv("DB_PATH", str(path))
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE accounts (github_id INTEGER PRIMARY KEY, login TEXT NOT NULL,"
        " blocked INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,"
        " last_login_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    )
    conn.execute("INSERT INTO accounts (github_id, login) VALUES (1, 'early-user')")
    conn.commit()
    conn.close()
    db.init_db()
    db.init_db()  # running it again is harmless
    assert not db.access_allowed(1, "early-user")
    assert db.record_login(1, "early-user") is False
    assert db.invite("early-user") is True
    assert db.access_allowed(1, "early-user")


@pytest.mark.parametrize("bad", ["", "a b", "-x", "x" * 50, "ünï", "a/b"])
def test_invalid_names_are_rejected(bad):
    with pytest.raises(ValueError):
        db.invite(bad)
