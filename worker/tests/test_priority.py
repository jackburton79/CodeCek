import os

from worker_app import main


def test_lower_priority_uses_the_configured_value(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "nice", lambda n: calls.append(n) or n)
    monkeypatch.setenv("WORKER_NICE", "7")
    assert main.lower_priority() == 7
    assert calls == [7]


def test_lower_priority_is_clamped_and_tolerates_bad_values(monkeypatch):
    calls = []
    monkeypatch.setattr(os, "nice", lambda n: calls.append(n) or n)
    monkeypatch.setenv("WORKER_NICE", "500")
    main.lower_priority()
    monkeypatch.setenv("WORKER_NICE", "abc")
    main.lower_priority()
    assert calls == [19, 10]


def test_lower_priority_can_be_disabled(monkeypatch):
    monkeypatch.setattr(os, "nice", lambda n: (_ for _ in ()).throw(AssertionError("called")))
    monkeypatch.setenv("WORKER_NICE", "0")
    assert main.lower_priority() is None
