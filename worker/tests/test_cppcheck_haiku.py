"""The optional Haiku API pack: a cppcheck library file of ours, added to the cppcheck run."""

import xml.etree.ElementTree as ET  # noqa: S405 - parses our own file from the repository
from pathlib import Path

import pytest

from worker_app import catalog, scanner

LIBRARY_DIR = Path(__file__).resolve().parents[1] / "cppcheck-rules"
_LINE = (
    "{}/a.cpp|3|warning|ignoredReturnValue|252|"
    "Return value of function user_memcpy() is not used.\n"
)


def _library_packs():
    return {i: e["library"] for i, e in catalog.items().items() if e.get("library")}


def test_every_library_named_in_the_catalog_exists_and_is_a_cppcheck_library():
    packs = _library_packs()
    assert packs == {"cppcheck:haiku": "haiku.cfg"}
    for item_id, name in packs.items():
        assert catalog.items()[item_id]["tool"] == "cppcheck"
        assert "/" not in name and not name.startswith(".")
        root = ET.parse(LIBRARY_DIR / name).getroot()  # noqa: S314 - our own file
        assert root.tag == "def" and root.get("format") == "2"


def test_the_haiku_library_declares_what_its_sample_relies_on():
    root = ET.parse(LIBRARY_DIR / "haiku.cfg").getroot()  # noqa: S314 - our own file
    functions = {}
    for f in root.iter("function"):
        for name in f.get("name").split(","):
            assert name not in functions, f"{name} defined twice"
            functions[name] = f
    assert functions["user_memcpy"].find("use-retval") is not None
    assert functions["kprintf"].find("formatstr") is not None
    assert functions["panic"].findtext("noreturn") == "true"
    # left to posix.cfg, whose dprintf takes a file descriptor first
    assert "dprintf" not in functions
    allocs = {a.text for r in root.iter("resource") for a in r.iter("alloc")}
    assert {"create_sem", "create_area", "create_port"} <= allocs
    # a plain 0, so that cppcheck's leak check reads "x < B_OK" as "the allocation failed"
    defines = {d.get("name"): d.get("value") for d in root.iter("define")}
    assert defines["B_OK"] == "0" and defines["B_NO_ERROR"] == "0"
    sizes = {p.get("name"): p.get("size") for p in root.iter("podtype")}
    assert sizes["int32"] == "4" and sizes["status_t"] == "4" and sizes["bigtime_t"] == "8"


def test_the_haiku_pack_is_optional_and_planned_with_cppcheck():
    assert "cppcheck:haiku" not in catalog.defaults()
    plan = catalog.plan(["cppcheck:c-cpp", "cppcheck:haiku"], {"C++"})
    assert plan.cppcheck == ["cppcheck:c-cpp", "cppcheck:haiku"]
    plan = catalog.plan(["cppcheck:haiku"], {"Python"})
    assert plan.cppcheck == [] and plan.skipped == {"cppcheck:haiku": "no matching files"}


@pytest.fixture
def captured(monkeypatch, tmp_path):
    seen = {}

    def fake(cmd, env, limit):
        seen["cmd"] = cmd
        return 0, "", _LINE.format(tmp_path)

    monkeypatch.setattr(scanner, "run_in_own_group", fake)
    return seen


def test_without_the_pack_no_library_is_loaded(captured, tmp_path):
    found = scanner.run_cppcheck(tmp_path, tmp_path / "job", ["cppcheck:c-cpp"])
    assert not [a for a in captured["cmd"] if a.startswith("--library")]
    assert found[0]["tool"] == "cppcheck:c-cpp"


def test_the_pack_loads_posix_and_our_library_from_our_directory(captured, tmp_path):
    found = scanner.run_cppcheck(tmp_path, tmp_path / "job", ["cppcheck:c-cpp", "cppcheck:haiku"])
    libraries = [a for a in captured["cmd"] if a.startswith("--library")]
    haiku = scanner.CPPCHECK_LIBRARY_DIR / "haiku.cfg"
    assert libraries == ["--library=posix", f"--library={haiku}"]
    assert captured["cmd"][-1] == str(tmp_path)  # the tree is still the last argument
    # one run for both packs: findings go to the first one chosen
    assert found[0]["tool"] == "cppcheck:c-cpp"


def test_the_pack_alone_runs_cppcheck_and_owns_its_findings(captured, tmp_path):
    found = scanner.run_cppcheck(tmp_path, tmp_path / "job", ["cppcheck:haiku"])
    assert "--library=posix" in captured["cmd"]
    assert found[0]["tool"] == "cppcheck:haiku"
    assert found[0]["rule"] == "cppcheck.ignoredReturnValue"


def test_scan_passes_the_chosen_cppcheck_packs(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        scanner, "run_cppcheck", lambda root, scratch, packs=None: seen.append(packs) or []
    )
    (tmp_path / "a.cpp").write_text("int main() { return 0; }\n")
    result = scanner.scan(tmp_path, selection=["cppcheck:c-cpp", "cppcheck:haiku"])
    assert seen == [["cppcheck:c-cpp", "cppcheck:haiku"]]
    assert result.tools_run == ["cppcheck:c-cpp", "cppcheck:haiku"]
