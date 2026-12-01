"""The privacy notice (app/privacy.py, GDPR review point G-02)."""

import logging

import pytest
from fastapi.testclient import TestClient

from app import db, privacy
from app.main import app
from app.sessions import create_session
from app.settings import cookie_name

NAMES = (
    "PRIVACY_NOTICE_ENABLED",
    "PRIVACY_CONTROLLER_NAME",
    "PRIVACY_CONTACT_EMAIL",
    "PRIVACY_HOSTING",
    "PRIVACY_BACKUP_DAYS",
    "PRIVACY_NOTICE_FILE",
    "GITHUB_APP_SLUG",
)


@pytest.fixture(autouse=True)
def clean(env, monkeypatch):
    for name in NAMES:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("PRIVACY_CONTROLLER_NAME", "Ada Rossi")
    monkeypatch.setenv("PRIVACY_CONTACT_EMAIL", "privacy@example.org")
    monkeypatch.setenv("PRIVACY_HOSTING", "Example Cloud, Frankfurt (EU)")


def test_the_page_is_public_and_names_the_controller(client, configured):
    page = client.get("/privacy")
    assert page.status_code == 200
    assert "Ada Rossi" in page.text and "mailto:privacy@example.org" in page.text
    assert "Example Cloud, Frankfurt (EU)" in page.text
    assert "not filled in" not in page.text


def test_the_durations_come_from_the_code(client, configured, monkeypatch):
    monkeypatch.setenv("PRIVACY_BACKUP_DAYS", "7")
    text = client.get("/privacy").text
    assert "30 days" in text and "8 hours" in text and "10 minutes" in text and "7 days" in text
    assert "codeberg.org" in text and "github.com" in text


def test_private_repositories_are_mentioned_only_when_enabled(client, configured, monkeypatch):
    assert "GitHub App" not in client.get("/privacy").text
    monkeypatch.setenv("GITHUB_APP_SLUG", "codecek")
    assert "GitHub App" in client.get("/privacy").text


def test_without_settings_the_page_says_so(client):
    text = client.get("/privacy").text
    assert "not filled in who is responsible" in text and "mailto:" not in text


def test_the_values_are_escaped(client, monkeypatch):
    monkeypatch.setenv("PRIVACY_CONTROLLER_NAME", "<script>x</script>")
    monkeypatch.setenv("PRIVACY_CONTACT_EMAIL", "a@example.org")
    text = client.get("/privacy").text
    assert "<script>x</script>" not in text and "&lt;script&gt;" in text


def test_an_operator_file_replaces_the_text(client, monkeypatch, tmp_path):
    custom = tmp_path / "privacy.html"
    custom.write_text("<h2>Informativa</h2><p>Testo del gestore.</p>", encoding="utf-8")
    monkeypatch.setenv("PRIVACY_NOTICE_FILE", str(custom))
    text = client.get("/privacy").text
    assert "<h2>Informativa</h2>" in text and "What is kept" not in text
    assert privacy.notice().configured


def test_an_unreadable_file_falls_back_to_the_generated_text(client, configured, monkeypatch):
    monkeypatch.setenv("PRIVACY_NOTICE_FILE", "/nonexistent/privacy.html")
    assert "What is kept" in client.get("/privacy").text


def test_every_page_links_to_it(client):
    assert 'href="/privacy"' in client.get("/login").text


def test_missing_settings_are_reported_only_in_production(monkeypatch, caplog):
    assert privacy.missing() == []  # the development login
    monkeypatch.setenv("AUTH_MODE", "github")
    assert privacy.missing() == ["PRIVACY_CONTROLLER_NAME", "PRIVACY_CONTACT_EMAIL"]
    with caplog.at_level(logging.WARNING, logger="privacy"):
        privacy.warn_if_missing()
    assert "PRIVACY_CONTROLLER_NAME" in caplog.text
    monkeypatch.setenv("PRIVACY_CONTROLLER_NAME", "Ada Rossi")
    monkeypatch.setenv("PRIVACY_CONTACT_EMAIL", "privacy@example.org")
    assert privacy.missing() == []


def test_the_admin_page_warns_until_it_is_configured(env, monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "github")
    monkeypatch.setenv("ADMIN_LOGINS", "boss")
    db.record_login(1, "boss", trusted=True)
    admin = TestClient(app, follow_redirects=False)
    admin.cookies.set(cookie_name(), create_session(env, 1, "boss"))
    assert "does not say who is responsible" in admin.get("/admin").text
    monkeypatch.setenv("PRIVACY_CONTROLLER_NAME", "Ada Rossi")
    monkeypatch.setenv("PRIVACY_CONTACT_EMAIL", "privacy@example.org")
    assert "does not say who is responsible" not in admin.get("/admin").text


def test_it_can_be_turned_off(client, monkeypatch):
    monkeypatch.setenv("PRIVACY_NOTICE_ENABLED", "false")
    assert client.get("/privacy").status_code == 404
    assert 'href="/privacy"' not in client.get("/login").text
    monkeypatch.setenv("AUTH_MODE", "github")
    assert privacy.missing() == []  # nothing to report when it is off


@pytest.mark.parametrize("value", ["true", "TRUE", "1", "flase", ""])
def test_anything_but_false_keeps_it_on(client, monkeypatch, value):
    monkeypatch.setenv("PRIVACY_NOTICE_ENABLED", value)
    assert client.get("/privacy").status_code == 200


def test_turned_off_the_admin_page_does_not_warn(env, monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "github")
    monkeypatch.setenv("ADMIN_LOGINS", "boss")
    monkeypatch.setenv("PRIVACY_NOTICE_ENABLED", "false")
    db.record_login(1, "boss", trusted=True)
    admin = TestClient(app, follow_redirects=False)
    admin.cookies.set(cookie_name(), create_session(env, 1, "boss"))
    page = admin.get("/admin").text
    assert "does not say who is responsible" not in page and 'href="/privacy"' not in page
