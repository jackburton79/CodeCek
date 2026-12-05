from pathlib import Path

import pytest

from app import catalog

ROOT = Path(__file__).resolve().parents[2]


def test_api_and_worker_use_the_same_catalog_file():
    api = (ROOT / "api/app/catalog.json").read_bytes()
    worker = (ROOT / "worker/worker_app/catalog.json").read_bytes()
    assert api == worker, "api/app/catalog.json and worker/worker_app/catalog.json must be equal"


def test_ids_are_tool_and_pack_in_catalog_order():
    ids = catalog.all_ids()
    assert ids[0] == "semgrep:python" and "cppcheck:c-cpp" in ids
    # everything is on by default except Bandit, which overlaps with the Semgrep Python pack, and
    # the Haiku API pack for cppcheck, which only makes sense for code written for Haiku
    optional = {"bandit:python", "cppcheck:haiku"}
    assert catalog.default_ids() == [i for i in ids if i not in optional]


def test_a_valid_selection_comes_back_in_catalog_order_without_duplicates():
    assert catalog.parse(["cppcheck:c-cpp", "semgrep:python", "semgrep:python"]) == [
        "semgrep:python",
        "cppcheck:c-cpp",
    ]


@pytest.mark.parametrize(
    "bad, message",
    [
        ([], "Select at least one tool."),
        (["semgrep:nope"], "Unknown tool selected."),
        (["semgrep:python", "rm -rf"], "Unknown tool selected."),
        (["semgrep:python"] * 60, "Invalid tool selection."),
    ],
)
def test_an_invalid_selection_is_refused_with_a_message(bad, message):
    with pytest.raises(ValueError, match=message):
        catalog.parse(bad)


def test_a_stored_selection_ignores_unknown_ids_and_falls_back_to_the_defaults():
    assert catalog.from_stored("cppcheck:c-cpp,old:thing") == ["cppcheck:c-cpp"]
    assert catalog.from_stored("old:thing") == catalog.default_ids()
    assert catalog.from_stored(None) == catalog.default_ids()


def test_the_form_groups_mark_what_is_selected():
    groups = catalog.groups(["semgrep:python"])
    checked = {p["id"] for g in groups for p in g["packs"] if p["checked"]}
    assert checked == {"semgrep:python"}
    assert {g["id"] for g in groups} == {"semgrep", "gitleaks", "bandit", "cppcheck"}
    assert all(g["summary"] and g["cost"] for g in groups)
    assert all(p["languages"] for g in groups for p in g["packs"])
    everything = catalog.groups()
    unchecked = {p["id"] for g in everything for p in g["packs"] if not p["checked"]}
    assert unchecked == {"bandit:python", "cppcheck:haiku"}  # optional: only when asked for
    assert all(p["checked"] for g in catalog.groups(catalog.all_ids()) for p in g["packs"])


def test_labels_and_skipped_notes_are_readable():
    assert catalog.labels("semgrep:python,cppcheck:c-cpp") == [
        "Opengrep · Python",
        "cppcheck · C / C++",
    ]
    assert catalog.skipped("semgrep:javascript=no matching files,cppcheck:c-cpp=failed") == [
        ("Opengrep · JavaScript / TypeScript", "no matching files"),
        ("cppcheck · C / C++", "failed"),
    ]
    assert catalog.skipped("") == [] and catalog.labels(None) == []
