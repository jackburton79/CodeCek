# Adding an analyzer

Which tools a scan can use is described by one JSON file, kept in two identical copies:
`api/app/catalog.json` (the form) and `worker/worker_app/catalog.json` (the worker). A test fails
if they differ, so edit one and `cp` it over the other.

Each **tool** has an id, a name, a one-line `summary`, a `cost` (`low`, `medium`, `high`) and
**packs**. A pack is what the user ticks: `id`, `name`, `languages` (text shown in the form),
`applies_to` (language names as the worker detects them, see `LANGUAGES` in `scanner.py`, or
`"any"`) and `default` (ticked by default; keep it for tools that are cheap or useful almost
always). The selectable id is `<tool>:<pack>`, for example `semgrep:python`.

Steps for a new tool (for instance gitleaks):

1. Install the binary in `worker/Dockerfile` (pinned, from a trusted release, checksum verified).
2. Add a `run_<tool>(root, scratch)` in `worker/worker_app/scanner.py`: run it with
   `run_in_own_group`, parse its output into the finding schema, add `"tool": "<tool>:<pack>"` to
   each finding, never keep matched source text or secret values.
3. Register it in `scan()` (the `runners` list) and in `catalog.plan()` if it needs its own branch.
4. Add the tool to both catalog files and add tests (parsing, applicability, a failing run).
5. Semgrep rule packs: put the rules in `worker/rules/<file>.yml`, name them with the pack's
   `rule_prefix`; `worker/tests/test_catalog.py` checks the prefixes match the files.

6. cppcheck library packs: a pack with a `"library"` key (for instance `cppcheck:haiku`) does not
   add a second run; it adds `--library=posix` and `--library=<file>` from `worker/cppcheck-rules/` to
   the one cppcheck run, and its findings are attributed to the first cppcheck pack chosen. Add a
   sample to `worker/rule-samples/` and extend the CI step that checks the library loads, because
   cppcheck refuses a library file with elements its version does not know.

Results record which tools ran (`tools_run`) and which did not (`tools_skipped`). Comparing two
scans of a project only considers the tools both of them ran.
