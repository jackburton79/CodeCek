import pytest

from app import db


@pytest.fixture(autouse=True)
def database(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "test.db"))
    db.init_db()


def test_first_sign_in_creates_the_account():
    assert db.record_login(4242, "octocat") is True
    assert [(r["github_id"], r["login"]) for r in db.list_accounts()] == [(4242, "octocat")]


def test_a_renamed_account_keeps_its_identity():
    db.record_login(4242, "old-name")
    db.record_login(4242, "new-name")
    rows = db.list_accounts()
    assert len(rows) == 1 and rows[0]["login"] == "new-name"


def test_a_reused_login_is_a_different_account():
    """GitHub can give an abandoned name to someone else: the id tells them apart."""
    db.record_login(1, "shared-name")
    db.record_login(2, "shared-name")
    assert len(db.list_accounts()) == 2


def test_blocked_account_cannot_sign_in_and_unblocking_restores_it():
    db.record_login(7, "abuser")
    assert db.set_blocked_by_login("ABUSER", True) == 1  # names compare case-insensitively
    assert db.is_blocked(7)
    assert db.record_login(7, "abuser") is False
    assert db.set_blocked_by_login("abuser", False) == 1
    assert db.record_login(7, "abuser") is True


def test_an_account_that_never_signed_in_can_be_blocked_by_id():
    db.set_blocked_by_id(99, True)
    assert db.is_blocked(99)
    assert db.record_login(99, "late-arrival") is False


def test_unknown_account_is_not_blocked():
    assert db.is_blocked(12345) is False
    assert db.set_blocked_by_login("nobody", True) == 0


def test_blocking_one_account_does_not_touch_others():
    db.record_login(1, "a")
    db.record_login(2, "b")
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
    db.record_login(1, "a")  # accounts are untouched
    assert len(db.list_accounts()) == 1
