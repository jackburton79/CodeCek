# CodeCek

Static analysis for source code repositories, in the spirit of Codacy or SonarQube. CodeCek clones a public repository, runs existing open-source analyzers on it inside isolated containers, and shows the findings ranked by severity.

It is designed to be secure by design: the code it analyzes is untrusted, so the service that downloads it, the service that scans it and the service that faces the user are separate containers with different privileges.

## Features

- Web UI with GitHub sign-in (anyone with a GitHub account), server-rendered (Jinja, no JavaScript). Each user sees only their own scans.
- Submit a public repository from **github.com**, **gitlab.com** or **codeberg.org** (HTTPS only), or a **private GitHub repository** you can read, once the CodeCek GitHub App is installed on it (read-only, see [docs/deployment.md](docs/deployment.md#private-github-repositories-optional)).
- Have a **CI pipeline send the code** (Forgejo Actions on Codeberg, GitHub Actions, GitLab CI) with a per-project upload token, for repositories CodeCek cannot clone itself (see [docs/ci-uploads.md](docs/ci-uploads.md)).
- Findings classified as high / medium / low, with rule, location, CWE and message, filterable by severity.
- On the scan page the issues can be filtered by severity, file path, tool and rule, and grouped by file or by rule (each group links to all the issues of that file or rule).
- The owner of a project can ignore issues as a false positive or an accepted risk, with a reason and an optional review date, for one issue, a rule in a file, a whole file or a rule. An entry applies to the scan it was made from and the ones after it; earlier scans are not changed, and it can be reactivated. Counts in the lists and in the API leave out what is ignored (`findings_ignored` says how many), and `/api/analyses/<id>/findings` skips it unless `?ignored=1` is given. It lives in the application only: `# nosec` comments or files in the scanned repository have no effect.
- **Excluded paths:** the owner of a project lists paths to leave out of every scan (`*.cpp`, `lib/`, `/src/generated`, `**/vendor/`: a small subset of the `.gitignore` syntax), and whoever starts a scan from the form can add more for that scan only. The fetcher deletes the matching files from the checkout before any analyzer runs, so they are not checked for secrets either, and they no longer count against the size limits. Each scan keeps the list it used and says how many paths matched; the comparison warns when two scans left out different paths. A `.semgrepignore` or similar file inside the repository has no effect.
- **Export** (Markdown): the *Export* button of a finished scan downloads the findings that count, with the filters of the page, grouped by file and worst first (`/analyses/<id>/export.md`), for reading or for handing to an assistant. Ignored issues are left out and counted; the text of each finding is put in code spans and the file warns that it is data from the scanned code.
- Coverage report on every analysis: how many files the rules can actually analyze, in which languages, and which extensions were skipped. A warning is shown when no file is in a supported language, since "no findings" would be meaningless.
- Scans are kept in the database (the last 100 per repository), with the commit each one saw, so a project's history survives restarts. Delete finished scans one by one or all at once.

## Analyzers

| Tool | Languages | Notes |
| --- | --- | --- |
| [Opengrep](https://github.com/opengrep/opengrep) | Python, JavaScript/TypeScript, C/C++, private keys in any file | Runs offline with the small rule set in `worker/rules/`. |
| [gitleaks](https://github.com/gitleaks/gitleaks) | any file | Secrets committed by mistake (API keys, tokens, private keys). Reads the files, not the Git history; the secret itself is never stored, only where it is. A `.gitleaks.toml`, `.gitleaksignore` or `gitleaks:allow` comment inside the repository is ignored, so a repository cannot hide its own secrets from the scan. |
| [Bandit](https://bandit.readthedocs.io) | Python | Security issues in Python code (dangerous calls, weak cryptography, hardcoded passwords, unsafe deserialization). Off by default, because it overlaps with the Opengrep Python pack; tick it in the form to add it. It matches patterns without following the data, so expect some false positives. `# nosec` comments and a Bandit configuration inside the repository are ignored; `assert` (B101) is not reported. |
| [cppcheck](https://cppcheck.sourceforge.io) | C, C++ | Runs only when the repository contains C/C++ files. The optional "Haiku API" pack (off by default) adds CodeCek's own library file `worker/cppcheck-rules/haiku.cfg`, so cppcheck knows the types, printf-like functions, resources and return values of the [Haiku](https://www.haiku-os.org) API. |

If one analyzer fails, the results of the others are kept and the scan page says the results are partial.

## Architecture

```
browser ──> api ──> redis ──> fetcher ──> workspaces volume ──> worker
         (web, login)       (git clone,                     (Opengrep, gitleaks, Bandit, cppcheck;
                             via egress-proxy)               no internet,
                                │                            read-only source)
                                └──> egress-proxy ──> github.com / gitlab.com / codeberg.org
```

| Service | Role |
| --- | --- |
| `api/` | FastAPI web app. Authenticates users, validates input, enqueues jobs. Users and the scan history (results and findings) are stored in SQLite (volume `appdata`), sessions and running scans in Redis. Never touches repository code. |
| `fetcher/` | Shallow-clones the repository without hooks or submodules, removes `.git` and symlinks, enforces size limits, never executes the cloned code. |
| `egress-proxy/` | The only service with a route to the internet. Allowlisting HTTPS CONNECT proxy: only the Git hosts on port 443, and only if they resolve to public addresses. The fetcher reaches nothing else. |
| `worker/` | Runs the analyzers on the source mounted read-only. No internet access. Stores normalized findings (matched source lines are discarded). |
| `redis` | Job queue and short-lived state. One ACL user per service with minimal permissions (`infra/redis/`). |

The queues deliver each job at least once. Fetcher and worker move a job (BLMOVE) into a processing list of their own and remove it only once its result is written. On a stop (`docker compose up` during a deploy) the job in progress may finish within `STOP_GRACE_SECONDS` (50 s, under `stop_grace_period`); otherwise it is handed back to the front of the queue. If a fetcher or worker is killed (out of memory, for example), the API notices within about 45 seconds that it is gone and puts its job back; a job that has crashed a service twice is failed instead of retried. A commit already scanned with the same tools, exclusions and release of the scanners is not scanned again: between fetcher and worker the API gives the new scan the earlier results, and the scan page offers "Scan again anyway" (the project page has the same option next to Rescan). Code sent by CI is always scanned. Several workers can run side by side (`docker compose up -d --scale worker=2`), on hosts with enough CPU and memory for them.

Only `api` is reachable from outside, bound to `127.0.0.1:8000`. Put a TLS reverse proxy in front of it. All containers run as non-root with a read-only filesystem and no capabilities. See [SECURITY.md](SECURITY.md) for the full security model.

## Quick start

Requires Docker with Compose.

```bash
cp .env.example .env
# Set a different strong value for each Redis password:
#   openssl rand -base64 32 | tr -d '=+/'

# Local development: fake sign-in (any name dev-xxx), no GitHub needed.
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
```

Production signs in with GitHub only: set `PUBLIC_URL`, `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` in `.env` and start with `docker compose up -d` (see `docs/deployment.md`). The fake login exists only in `docker-compose.dev.yml`; the API refuses to start in that mode with a non-local `PUBLIC_URL`.

**Who can sign in.** There are two modes, set by `SIGNUP_MODE` in `.env`:

- `invite` (default): only people who were invited can sign in. The logins listed in `ADMIN_LOGINS` can always sign in, and they are the administrators. An invitation is used up by its first sign-in.
- `open`: anyone with a GitHub account can sign in, for a public installation. It needs the privacy notice to be configured (see `docs/deployment.md`, "Open sign-up").

**Managing access** (administrators only). Use the **Admin** page in the web app, or the command line:

```bash
docker compose exec api python -m app.manage <command>
```

| Command | What it does |
| --- | --- |
| `invite <login\|id>` | allow someone to sign in |
| `revoke <login\|id>` | take the invitation or access away |
| `block <login\|id>` / `unblock <login\|id>` | stop or allow an account that has signed in |
| `invites` | list invitations not used yet |
| `accounts` | list accounts that have signed in |

`ADMIN_LOGINS` entries and the `<login\|id>` arguments can be GitHub logins or numeric GitHub ids; ids survive renames.

**Privacy notice**: every page links to `/privacy`. Set `PRIVACY_CONTROLLER_NAME` and `PRIVACY_CONTACT_EMAIL` in `.env` (see `docs/deployment.md`, "Privacy notice"); durations and services are filled in from the code.

**Deleting a project**: owners find **Delete this project** at the bottom of the project page. After a confirmation it deletes the project with all its scans, findings, ignored findings, excluded paths, upload tokens and members. It is refused while a scan of the project is running. Scans do not expire: they stay until an owner deletes them or the project.

**Deleting an account** (right to erasure): users can delete their own account from **Your account** (click your login in the top bar; they type their login to confirm). Administrators can use `docker compose exec -it api python -m app.manage delete-account <login|id>`, or **Delete** on the Admin page. Both show what will happen and ask for confirmation. The account and its invitations are deleted, and so are the projects where it is the only member, with their scans. In shared projects it leaves, its scans stay under `deleted-user` and its upload tokens are revoked. Its login is also replaced in the event log. A blocked account keeps only its numeric id, so the block holds. Administrators (`ADMIN_LOGINS`) and the only owner of a shared project are refused: remove the login from the list, or make another member owner, first. Database backups keep the data until they rotate out (14 days by default).

Before each scan you can choose which tools run (Opengrep rule packs per language, gitleaks, Bandit, cppcheck), with the languages and purpose of each shown next to it; tools that do not apply to the repository are skipped with a note. The comparison in a project only considers the tools both scans used. How to add a tool: [docs/adding-tools.md](docs/adding-tools.md).

The **Admin → Event log** page shows what happened in the application (sign-ins and refused sign-ins, admin actions, scans created or refused, rejected CSRF tokens, server errors), newest first. Events are stored in the same SQLite database, kept for 30 days and at most 10,000; they contain GitHub logins and short reasons, never tokens, IP addresses or scanned code. Logs of the other containers are still read with `docker logs`.

Then open <http://localhost:8000>, sign in, paste a repository URL such as `https://github.com/owner/repo` and start the scan.

### Configuration

Set in `.env` (see `.env.example`):

| Variable | Purpose |
| --- | --- |
| `REDIS_API_PASSWORD`, `REDIS_FETCHER_PASSWORD`, `REDIS_WORKER_PASSWORD` | One password per service, at least 16 characters, all different. |
| `PUBLIC_URL`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth App used for sign-in (production). Callback URL: `<PUBLIC_URL>/auth/github/callback`. |
| `COOKIE_SECURE` | Keep `true` behind TLS. Set `false` only for plain-http development (for example Safari on localhost). |
| `TRUSTED_PROXY_IPS` | Address of your reverse proxy. Only it may set `X-Forwarded-For`, which the sign-in rate limit relies on. Never use `*`. |

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r api/requirements-dev.txt
ruff check . && ruff format --check . && pytest
```

CI (GitHub Actions) also runs Bandit, `pip-audit`, gitleaks, builds each image and scans it with Trivy, checks the Redis ACLs against a container started with the production constraints, and runs both analyzers on the intentionally insecure files in `worker/rule-samples/` to prove every rule still fires.

Dependency updates arrive as grouped Dependabot pull requests.

## Limitations

- Public repositories only: the fetcher has no credentials.
- The bundled Opengrep rules are few and hand-written. They find common mistakes, not a full audit.
- Scans that are still queued or running live only in Redis: a Redis restart signs everyone out and the pending scans are marked as lost. Finished scans are in SQLite and are not affected.

The security audit register is in `.security-audit/`.

## License

CodeCek is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified version as a network service, the AGPL requires you to offer its users the source of your modifications.
