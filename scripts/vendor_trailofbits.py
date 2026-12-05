"""Vendor the Trail of Bits Semgrep rules into worker/rules/ (one file per catalog pack).

The rules come from https://github.com/trailofbits/semgrep-rules (AGPL-3.0, like CodeCek) at the
commit pinned below. This script never touches the network: clone the repository yourself, check
out the pinned commit and pass the checkout with --src.

    git clone https://github.com/trailofbits/semgrep-rules /tmp/tob
    git -C /tmp/tob checkout <PINNED_COMMIT>
    python scripts/vendor_trailofbits.py --src /tmp/tob   # writes worker/rules/trailofbits-*.yml
    python scripts/vendor_trailofbits.py --src /tmp/tob --check   # CI: the files are current
    python scripts/vendor_trailofbits.py --src /tmp/tob --test-dir /tmp/t   # for "opengrep test"

The only change made to a rule is its id, which gets the prefix "trailofbits.<pack>.": the
catalog maps findings to packs by that prefix, and it keeps the ids apart from CodeCek's own.
Ids must never change once published (ignored findings and scan comparisons depend on them).

To update: change PINNED_COMMIT, run "opengrep test" on the new checkout with the Opengrep of the
worker image, list in EXCLUDED the rules whose own tests fail, regenerate, and review the diff.
"""

import argparse
import shutil
import sys
from pathlib import Path

import yaml

PINNED_COMMIT = "31390b3a99c04c81522d1b37c8d1900aa2dd4094"
UPSTREAM = "https://github.com/trailofbits/semgrep-rules"
OUT_DIR = Path(__file__).resolve().parent.parent / "worker" / "rules"

# Upstream top-level directory -> (pack id segment, output file). None: deliberately left out.
PACKS: dict[str, tuple[str, str] | None] = {
    "python": ("python", "trailofbits-python.yml"),
    "javascript": ("js", "trailofbits-javascript.yml"),
    "go": ("go", "trailofbits-go.yml"),
    "ruby": ("ruby", "trailofbits-ruby.yml"),
    "jvm": ("jvm", "trailofbits-jvm.yml"),
    "swift": ("swift", "trailofbits-swift.yml"),
    "yaml": ("config", "trailofbits-config.yml"),
    "hcl": ("iac", "trailofbits-iac.yml"),
    "generic": ("generic", "trailofbits-generic.yml"),
    "rs": None,  # its only rule fails its own test under Opengrep (see EXCLUDED)
}

# Rules whose own upstream tests fail with the Opengrep of the worker image (2.1.0).
EXCLUDED = {
    "pandas-eval": "reports a line its test marks as safe",
    "panic-in-function-returning-result": "misses two of the lines its test expects",
    "rest-client-disable-verification": "misses every line its test expects",
}

REQUIRED_KEYS = ("id", "languages", "message", "severity")


def _head(src: Path) -> str:
    """The commit checked out in src, read from .git without running git (not in the image)."""
    git = src / ".git"
    head = (git / "HEAD").read_text(encoding="utf-8").strip()
    if not head.startswith("ref: "):
        return head  # detached HEAD, as after "git checkout <commit>"
    ref = head.removeprefix("ref: ")
    if (git / ref).is_file():
        return (git / ref).read_text(encoding="utf-8").strip()
    packed = git / "packed-refs"
    for line in packed.read_text(encoding="utf-8").splitlines() if packed.is_file() else []:
        sha, _, name = line.partition(" ")
        if name == ref:
            return sha
    return ""


def _rule_files(src: Path) -> list[Path]:
    """Upstream rule files (not the .test.yaml samples, not the repository's own workflows)."""
    files = []
    for path in sorted(src.rglob("*.yaml")):
        rel = path.relative_to(src)
        if rel.parts[0].startswith(".") or path.name.endswith(".test.yaml"):
            continue
        files.append(path)
    return files


def collect(src: Path) -> tuple[dict[str, list[dict]], dict[str, set[str]], list[Path]]:
    """The rules per output file, the upstream directories of each file, and the files used."""
    packs: dict[str, list[dict]] = {}
    dirs: dict[str, set[str]] = {}
    used: list[Path] = []
    seen: set[str] = set()
    for path in _rule_files(src):
        top = path.relative_to(src).parts[0]
        if top not in PACKS:
            sys.exit(f"{path}: directory {top!r} is not mapped in PACKS")
        target = PACKS[top]
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        rules = doc.get("rules") if isinstance(doc, dict) else None
        if not isinstance(rules, list) or not rules:
            sys.exit(f"{path}: no rules")
        kept = []
        for rule in rules:
            missing = [k for k in REQUIRED_KEYS if k not in rule]
            if missing:
                sys.exit(f"{path}: rule without {', '.join(missing)}")
            if rule["id"] in EXCLUDED or target is None:
                continue
            new_id = f"trailofbits.{target[0]}.{rule['id']}"
            if new_id in seen:
                sys.exit(f"{path}: duplicate id {new_id}")
            seen.add(new_id)
            kept.append({**rule, "id": new_id})
        if kept:
            packs.setdefault(target[1], []).extend(kept)
            dirs.setdefault(target[1], set()).add(top)
            used.append(path)
    upstream_ids = {
        r["id"]
        for p in _rule_files(src)
        for r in yaml.safe_load(p.read_text(encoding="utf-8"))["rules"]
    }
    unknown = set(EXCLUDED) - upstream_ids
    if unknown:
        sys.exit(f"EXCLUDED names rules that no longer exist: {', '.join(sorted(unknown))}")
    return packs, dirs, used


def render(rules: list[dict], upstream_files: str) -> str:
    header = (
        f"# Generated by scripts/vendor_trailofbits.py from {UPSTREAM}\n"
        f"# at commit {PINNED_COMMIT} ({upstream_files}). Do not edit by hand.\n"
        "# Copyright Trail of Bits, licensed under the GNU AGPL v3 "
        "(see worker/rules/THIRD_PARTY.md).\n"
        '# Modified: each rule id has the prefix "trailofbits.<pack>."; nothing else is changed.\n'
    )
    body = yaml.safe_dump(
        {"rules": rules}, sort_keys=False, allow_unicode=True, width=1000, default_flow_style=False
    )
    return header + body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--src", type=Path, required=True, help="checkout of semgrep-rules")
    parser.add_argument("--check", action="store_true", help="fail if worker/rules/ is stale")
    parser.add_argument("--test-dir", type=Path, help="copy the vendored rules and tests here")
    args = parser.parse_args()

    head = _head(args.src)
    if head != PINNED_COMMIT:
        sys.exit(f"{args.src} is at {head}, expected {PINNED_COMMIT}")
    packs, dirs, used = collect(args.src)

    if args.test_dir:
        for path in used:
            rel = path.relative_to(args.src)
            for sibling in path.parent.glob(path.stem + ".*"):
                dest = args.test_dir / rel.parent / sibling.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(sibling, dest)
        return 0

    stale = []
    expected = {
        name: render(rules, ", ".join(f"{d}/" for d in sorted(dirs[name])))
        for name, rules in packs.items()
    }
    existing = {p.name for p in OUT_DIR.glob("trailofbits-*.yml")}
    for name in sorted(existing | set(expected)):
        path = OUT_DIR / name
        current = path.read_text(encoding="utf-8") if path.exists() else None
        want = expected.get(name)
        if current == want:
            continue
        stale.append(name)
        if not args.check:
            if want is None:
                path.unlink()
            else:
                path.write_text(want, encoding="utf-8")
    total = sum(len(r) for r in packs.values())
    if args.check and stale:
        print(f"stale vendored rules: {', '.join(stale)}; run scripts/vendor_trailofbits.py")
        return 1
    updated = f", updated: {', '.join(stale)}" if stale and not args.check else ""
    print(f"{total} rules in {len(packs)} files{updated}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
