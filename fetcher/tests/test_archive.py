"""Unpacking archives sent by CI: only plain files and directories, inside the destination,
within the size and file limits."""

import io
import tarfile

import pytest

from fetcher_app import archive
from fetcher_app.git_ops import FetchError


def _tar(path, entries):
    with tarfile.open(path, "w:gz") as tar:
        for name, kind, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
                continue
            info.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE,
                         "hardlink": tarfile.LNKTYPE, "device": tarfile.CHRTYPE,
                         "fifo": tarfile.FIFOTYPE}[kind]  # fmt: skip
            info.linkname = data or ""
            tar.addfile(info)
    return path


def _tree(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


def test_a_git_archive_is_unpacked(tmp_path):
    src = _tar(tmp_path / "a.tar.gz", [("pkg", "dir", None), ("pkg/m.py", "file", b"x = 1\n"),
                                       ("README", "file", b"hi")])  # fmt: skip
    archive.extract(src, tmp_path / "out")
    assert _tree(tmp_path / "out") == ["README", "pkg", "pkg/m.py"]
    assert (tmp_path / "out" / "pkg" / "m.py").stat().st_mode & 0o777 == 0o644


def test_links_devices_and_fifos_are_skipped(tmp_path):
    src = _tar(tmp_path / "a.tar.gz", [
        ("a", "file", b"1"), ("s", "symlink", "/etc/passwd"), ("h", "hardlink", "a"),
        ("d", "device", None), ("f", "fifo", None), ("x", "symlink", "/tmp"),  # noqa: S108
        ("x/y", "file", b"2"),  # through a (skipped) link: lands in a real directory
    ])  # fmt: skip
    archive.extract(src, tmp_path / "out")
    assert _tree(tmp_path / "out") == ["a", "x", "x/y"]
    assert not any(p.is_symlink() for p in (tmp_path / "out").rglob("*"))


def test_paths_outside_the_destination_are_refused(tmp_path):
    src = _tar(tmp_path / "a.tar.gz", [("ok", "file", b"1"), ("../evil", "file", b"x")])
    with pytest.raises(FetchError, match="unsafe path"):
        archive.extract(src, tmp_path / "out")
    assert not (tmp_path / "out").exists() and not (tmp_path / "evil").exists()


def test_absolute_paths_stay_inside(tmp_path):
    src = _tar(tmp_path / "a.tar.gz", [("/etc/cron.d/x", "file", b"x")])
    archive.extract(src, tmp_path / "out")
    assert _tree(tmp_path / "out") == ["etc", "etc/cron.d", "etc/cron.d/x"]


def test_the_unpacked_size_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "MAX_TOTAL_BYTES", 1000)
    # Compresses to almost nothing: the classic archive bomb shape.
    src = _tar(tmp_path / "a.tar.gz", [("zeros", "file", b"\0" * 100_000)])
    assert src.stat().st_size < 2000
    with pytest.raises(FetchError, match="too large"):
        archive.extract_here(src, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_the_number_of_files_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "MAX_FILES", 3)
    src = _tar(tmp_path / "a.tar.gz", [(f"f{i}", "file", b"") for i in range(5)])
    with pytest.raises(FetchError, match="too large"):
        archive.extract_here(src, tmp_path / "out")


@pytest.mark.parametrize("content", [b"not an archive", b"\x1f\x8b\x08\x00garbage", b""])
def test_anything_but_a_tar_gz_is_refused(tmp_path, content):
    (tmp_path / "a.tar.gz").write_bytes(content)
    with pytest.raises(FetchError, match="invalid archive"):
        archive.extract(tmp_path / "a.tar.gz", tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_missing_or_linked_archive_is_refused(tmp_path):
    with pytest.raises(FetchError, match="missing"):
        archive.extract(tmp_path / "nope.tar.gz", tmp_path / "out")
    real = _tar(tmp_path / "real.tar.gz", [("a", "file", b"1")])
    (tmp_path / "link.tar.gz").symlink_to(real)
    with pytest.raises(FetchError, match="missing"):
        archive.extract(tmp_path / "link.tar.gz", tmp_path / "out")


def test_fetch_unpacks_uploads_instead_of_cloning(tmp_path, monkeypatch):
    import json
    import uuid

    from fetcher_app import main

    job_id = str(uuid.uuid4())
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    _tar(uploads / f"{job_id}.tar.gz", [("a.py", "file", b"x")])
    work = tmp_path / "ws"
    work.mkdir()
    monkeypatch.setattr(main, "WORKSPACES", work)
    monkeypatch.setattr(main, "UPLOADS", uploads)
    monkeypatch.setattr(main, "has_capacity", lambda _: True)

    def no_clone(*_a, **_k):
        raise AssertionError("an upload must not be cloned")

    monkeypatch.setattr(main, "clone", no_clone)

    class Queue:
        def __init__(self):
            self.pushed, self.state = [], {}

        def hset(self, key, mapping=None, **_):
            self.state.update(mapping or {})

        def rpush(self, queue, payload):
            self.pushed.append(payload)

    r = Queue()
    # "repo_url" or a crafted file name in the job cannot change which archive is read.
    main.fetch(r, {"id": job_id, "repo_url": "https://codeberg.org/o/r", "source": "upload",
                   "upload": "../../etc/passwd"})  # fmt: skip
    assert r.state["status"] == "fetched", r.state
    assert (work / job_id / "src" / "a.py").read_bytes() == b"x"
    assert json.loads(r.pushed[0])["id"] == job_id


def _longname_bomb(path, declared):
    """A few KB of gzip that declare a GNU long-name header of `declared` bytes (SEC-021)."""
    import gzip

    info = tarfile.TarInfo("././@LongLink")
    info.type = tarfile.GNUTYPE_LONGNAME
    info.size = declared
    with gzip.open(path, "wb", compresslevel=9) as out:
        out.write(info.tobuf(tarfile.GNU_FORMAT))
        chunk = b"a" * (1 << 20)
        for _ in range(declared >> 20):
            out.write(chunk)
        out.write(b"\0" * 1024)
    return path


def test_a_huge_declared_header_cannot_exhaust_memory(tmp_path):
    src = _longname_bomb(tmp_path / "bomb.tar.gz", 600 * 1024 * 1024)
    assert src.stat().st_size < 2 * 1024 * 1024  # the archive itself is small
    with pytest.raises(FetchError):
        archive.extract(src, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_the_child_refuses_instead_of_being_killed(tmp_path):
    """The memory cap turns the allocation into a MemoryError the child reports (exit 2)."""
    import subprocess
    import sys
    from pathlib import Path

    src = _longname_bomb(tmp_path / "bomb.tar.gz", 600 * 1024 * 1024)
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "fetcher_app.unpack", str(src), str(tmp_path / "out")],
        cwd=Path(archive.__file__).resolve().parent.parent, capture_output=True, check=False,
    )  # fmt: skip
    assert done.returncode == archive.EXIT_REFUSED
    assert b"too large" in done.stderr


def test_a_refused_archive_gives_a_short_reason(tmp_path):
    src = _tar(tmp_path / "a.tar.gz", [("../evil", "file", b"x")])
    with pytest.raises(FetchError, match="unsafe path"):
        archive.extract(src, tmp_path / "out")
    bad = tmp_path / "junk.tar.gz"
    bad.write_bytes(b"\x1f\x8bnot really")
    with pytest.raises(FetchError, match="invalid archive"):
        archive.extract(bad, tmp_path / "out2")
