import pytest

from app.settings import SettingsError, int_limit


def test_default_when_unset_or_empty(monkeypatch):
    monkeypatch.delenv("LIMIT_X", raising=False)
    assert int_limit("LIMIT_X", 10, 100) == 10
    monkeypatch.setenv("LIMIT_X", "  ")
    assert int_limit("LIMIT_X", 10, 100) == 10


def test_a_valid_value_is_used(monkeypatch):
    monkeypatch.setenv("LIMIT_X", "25")
    assert int_limit("LIMIT_X", 10, 100) == 25
    monkeypatch.setenv("LIMIT_X", "100")
    assert int_limit("LIMIT_X", 10, 100) == 100


@pytest.mark.parametrize("bad", ["0", "-3", "101", "ten", "1.5", "1e3", "999999999"])
def test_a_bad_value_stops_the_app(monkeypatch, bad):
    monkeypatch.setenv("LIMIT_X", bad)
    with pytest.raises(SettingsError):
        int_limit("LIMIT_X", 10, 100)
