import logging
import uuid

from worker_app import main
from worker_app.scanner import ScanResult


class FakeRedis:
    def __init__(self):
        self.data = {}
        self.lists = {}

    def hset(self, key, mapping):
        self.data.setdefault(key, {}).update({k: str(v) for k, v in mapping.items()})

    def set(self, key, value, ex=None):
        self.data[key] = value

    def rpush(self, key, value):
        self.lists.setdefault(key, []).append(value)


def test_process_logs_the_start_of_the_job_and_of_each_tool(tmp_path, monkeypatch, caplog):
    job_id = str(uuid.uuid4())
    (tmp_path / job_id / "src").mkdir(parents=True)
    monkeypatch.setattr(main, "WORKSPACES", tmp_path)
    cov = {"files_supported": "3", "files_total": "5", "languages": ""}

    def fake_scan(root, on_stage, selection):
        on_stage("semgrep", 1, 2, cov)
        on_stage("cppcheck", 2, 2, cov)
        return ScanResult([], [], cov, ["semgrep:python"], {})

    monkeypatch.setattr(main, "scan", fake_scan)
    with caplog.at_level(logging.INFO, logger="worker"):
        main.process(FakeRedis(), {"id": job_id})
    messages = [rec.getMessage() for rec in caplog.records]
    assert messages[0] == f"job {job_id} started"
    assert f"job {job_id}: semgrep started (step 1 of 2, 3 of 5 files covered)" in messages
    assert f"job {job_id}: cppcheck started (step 2 of 2, 3 of 5 files covered)" in messages
    assert messages[-1].startswith(f"job {job_id} completed")
