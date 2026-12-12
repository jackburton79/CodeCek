# CodeCek

Static analysis for source code repositories, in the spirit of Codacy or SonarQube. CodeCek fetches a repository, runs open-source analyzers on it inside isolated containers and shows the findings ranked by severity.

It is secure by design: the code it analyzes is untrusted, so the service that downloads it, the service that scans it and the service that faces the user are separate containers with different privileges. See [SECURITY.md](SECURITY.md).

## Features

**Sources**

- Public repositories on **github.com**, **gitlab.com** and **codeberg.org** (HTTPS only).
- **Private GitHub repositories** the user can read, once the CodeCek GitHub App is installed on them (read-only, see [docs/deployment.md](docs/deployment.md#private-github-repositories-optional)).
- **Code sent by a CI pipeline** (Forgejo Actions, GitHub Actions, GitLab CI) with a per-project upload token, for repositories CodeCek cannot clone itself (see [docs/ci-uploads.md](docs/ci-uploads.md)).

**Projects and scans**

- Each repository is a **project**, with its scan history, a comparison between scans (new, resolved and unchanged findings) and a **Rescan** button. Projects can be shared with other users as viewer, scanner or owner.
- Before each scan you choose which tools run; tools that do not apply to the repository are skipped with a note.
- A commit already scanned with the same tools, exclusions and scanner versions is not scanned again (the earlier results are reused); **Scan again anyway** forces it. Code sent by CI is always scanned.
- Scans are kept in SQLite with the commit they saw: they do not expire, but only the last 100 per project are kept. Owners can delete scans or the whole project.
- Every scan reports its **coverage**: which files and languages the analyzers could read, and which extensions were skipped. A scan with no file in a supported language says so, since "no findings" would be meaningless there.

**Findings**

- Classified as high / medium / low, with rule, location, CWE and message. They can be filtered by severity, path, tool and rule, and grouped by file or by rule.
- **Ignored findings**: owners mark a finding as a false positive or an accepted risk, with a reason and an optional review date. An entry can cover one finding, a rule in a file, a whole file or a rule. It applies to the scan it was made from and later ones; earlier scans do not change, and the entry can be reactivated. Counts leave ignored findings out (`findings_ignored` in the JSON API says how many), and `/api/analyses/<id>/findings` returns them only with `?ignored=1`. `# nosec` comments or configuration files inside the scanned repository have no effect.
- **Excluded paths**: owners list paths to leave out of every scan (`*.cpp`, `lib/`, `/src/generated`, `**/vendor/`: a subset of the `.gitignore` syntax), and a scan started from the form can add more for that scan only. Matching files are deleted from the checkout before any analyzer runs, so they are not checked for secrets either. Each scan records the list it used; the comparison warns when two scans excluded different paths.
- **Export**: a finished scan downloads as Markdown (`/analyses/<id>/export.md`) with the page's filters, grouped by file, worst first, for reading or for handing to an assistant. The text of each finding is in code spans and marked as data from the scanned code.

**Administration**

- GitHub sign-in, by invitation by default (see [Access](#access)).
- **Admin** page: invitations, accounts, and an **event log** (sign-ins and refused sign-ins, admin actions, scans, rejected CSRF tokens, server errors), kept 30 days and at most 10,000 events, with GitHub logins and short reasons but never tokens, IP addresses or scanned code.
- Users delete their own account from **Your account** (right to erasure); see [Deleting an account](#deleting-an-account).
- Privacy notice at `/privacy`, filled in from the configuration and the code.
- Server-rendered web interface (Jinja, no JavaScript).

## Analyzers

| Tool | Languages | Notes |
| --- | --- | --- |
| [Opengrep](https://github.com/opengrep/opengrep) | Python, JavaScript/TypeScript, C/C++, private keys in any file | Runs offline with CodeCek's own small hand-written rule set in `worker/rules/`. |
| Opengrep with the [Trail of Bits rules](https://github.com/trailofbits/semgrep-rules) | Python, JavaScript/TypeScript, Go, Ruby, Java/Kotlin, Swift, GitHub Actions/Docker Compose/Ansible (YAML), Terraform/Nomad (HCL), insecure commands and URLs in any file | 117 rules vendored from a pinned commit (AGPL-3.0, see `worker/rules/THIRD_PARTY.md`), one pack per language. They target specific libraries and mistakes (machine-learning model loading, Rails settings, Go concurrency, credentials in CI workflows, disabled TLS checks) rather than general web vulnerabilities. |
| [gitleaks](https://github.com/gitleaks/gitleaks) | any file | Secrets committed by mistake. Reads the files, not the Git history; only the location of a secret is stored, never the secret. A `.gitleaks.toml`, `.gitleaksignore` or `gitleaks:allow` comment in the repository is ignored, so a repository cannot hide its own secrets. |
| [Bandit](https://bandit.readthedocs.io) | Python | Off by default, because it overlaps with the Opengrep Python pack. Matches patterns without following the data, so expect some false positives. `# nosec` and a Bandit configuration in the repository are ignored; `assert` (B101) is not reported. |
| [cppcheck](https://cppcheck.sourceforge.io) | C, C++ | Runs only when the repository contains C/C++ files. The optional "Haiku API" pack (off by default) adds `worker/cppcheck-rules/haiku.cfg`, so cppcheck knows the types, printf-like functions, resources and return values of the [Haiku](https://www.haiku-os.org) API. |

If one analyzer fails, the results of the others are kept and the scan is marked as partial. Adding a tool: [docs/adding-tools.md](docs/adding-tools.md).

## Architecture

```
browser ──> api ──> redis ──> fetcher ──> workspaces volume ──> worker
         (web, login)  │      (git clone,                     (analyzers; no internet,
            │          │       CI archives)                    read-only source)
            │          │          │
            │          │          └──> egress-proxy ──────> github.com / gitlab.com / codeberg.org
            ├──> egress-proxy-auth ──> github.com / api.github.com (sign-in)
            └──> token-broker ───────> GitHub App tokens for private repositories
```

| Service | Role |
| --- | --- |
| `api/` | FastAPI web app. Authenticates users, validates input, enqueues jobs. Users, projects and scan results live in SQLite (volume `appdata`); sessions and running scans in Redis. Never touches repository code. |
| `fetcher/` | Shallow-clones the repository (no hooks, no submodules) or unpacks a CI archive, removes `.git` and symlinks, applies excluded paths and size limits. Never executes the code. |
| `worker/` | Runs the analyzers on the source mounted read-only, with no internet access. Stores normalized findings; matched source lines are discarded. |
| `egress-proxy/` | Allowlisting HTTPS CONNECT proxy, the fetcher's only way out: the Git hosts on port 443, and only if they resolve to public addresses. A second instance, `egress-proxy-auth`, lets the API and the token broker reach GitHub's sign-in and API hosts only. |
| `token-broker/` | Holds the GitHub App's private key and hands out short-lived, single-repository, read-only tokens. Only the API can reach it. |
| `redis` | Job queues and short-lived state, with one ACL user per service and minimal permissions (`infra/redis/`). Not persisted. |

Jobs are delivered at least once: fetcher and worker move a job into a processing list of their own and remove it only once its result is written. On a stop (a deploy) the job in progress may finish within 50 seconds, otherwise it goes back to the front of the queue. If a fetcher or worker dies, the API notices within about 45 seconds and requeues its job; a job that has crashed a service twice fails instead.

Only `api` is reachable from outside, bound to `127.0.0.1:8000`: put a TLS reverse proxy in front of it (production uses Caddy). All containers run as non-root, with a read-only filesystem and no capabilities.

## Quick start

Requires Docker with Compose.

```bash
cp .env.example .env
# Set a different strong value for each Redis password:
#   openssl rand -base64 32 | tr -d '=+/'

# Local development: fake sign-in (any name dev-xxx), no GitHub needed.
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
```

Open <http://localhost:8000>, sign in, paste a repository URL such as `https://github.com/owner/repo` and start the scan.

For production (GitHub sign-in, TLS, automatic deploys) see [docs/deployment.md](docs/deployment.md). The fake login exists only in `docker-compose.dev.yml`, and the API refuses to start in that mode with a non-local `PUBLIC_URL`.

### Configuration

Set in `.env`; `.env.example` lists every variable with its default.

| Variable | Purpose |
| --- | --- |
| `REDIS_API_PASSWORD`, `REDIS_FETCHER_PASSWORD`, `REDIS_WORKER_PASSWORD` | One password per service, at least 16 characters, all different. |
| `PUBLIC_URL`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth App used for sign-in. Callback URL: `<PUBLIC_URL>/auth/github/callback`. |
| `ADMIN_LOGINS` | Administrators (comma separated GitHub logins or numeric ids). They can always sign in. |
| `SIGNUP_MODE` | `invite` (default) or `open`, see [Access](#access). |
| `GITHUB_APP_ID`, `GITHUB_APP_SLUG` | Optional GitHub App for private repositories. |
| `WORKER_REPLICAS`, `WORKER_CPUS` | Workers running side by side (one scan each) and the CPUs each may use. |
| `LIMIT_*` | Quotas per user and for the queue; each has a ceiling in the code. |
| `PRIVACY_CONTROLLER_NAME`, `PRIVACY_CONTACT_EMAIL` | Who runs the service, for the privacy notice (required in production). |
| `COOKIE_SECURE` | Keep `true` behind TLS. Set `false` only for plain-http development. |
| `TRUSTED_PROXY_IPS` | Address of the reverse proxy, the only one allowed to set `X-Forwarded-For` (the sign-in rate limit relies on it). Never `*`. |

## Access

- `SIGNUP_MODE=invite` (default): only invited people can sign in. An invitation is used up by its first sign-in. The logins in `ADMIN_LOGINS` can always sign in and are the administrators.
- `SIGNUP_MODE=open`: anyone with a GitHub account can sign in, for a public installation. It requires the privacy notice to be configured (see [docs/deployment.md](docs/deployment.md#open-sign-up)).

Administrators manage access from the **Admin** page or the command line:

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
| `delete-account <login\|id>` | delete an account (asks for confirmation; run with `-it`) |

Logins and numeric GitHub ids are both accepted; ids survive renames.

### Deleting an account

Users delete their own account from **Your account** (click your login in the top bar, then type it to confirm); administrators use **Delete** on the Admin page or `manage delete-account`. The account and its invitations are deleted, and so are the projects where it is the only member. In shared projects its scans stay under `deleted-user` and its upload tokens are revoked. Its login is replaced in the event log; a blocked account keeps only its numeric id, so the block holds. Administrators and the only owner of a shared project are refused until they are removed from `ADMIN_LOGINS` or another member becomes owner. Backups keep the data until they rotate out (14 days by default).

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r api/requirements-dev.txt
ruff check . && ruff format --check . && pytest
```

CI (GitHub Actions) also runs Bandit, `pip-audit` and gitleaks, builds each image and scans it with Trivy, checks the Redis ACLs against a container started with the production constraints, and runs the analyzers on the intentionally insecure files in `worker/rule-samples/` to prove every rule still fires. Dependency updates arrive as grouped Dependabot pull requests.

The security audit register is in `.security-audit/`.

## Limitations

- CodeCek's own Opengrep rules are few and hand-written, and the Trail of Bits rules target specific libraries and settings: together they find common mistakes, not a full audit. Flows of user input into dangerous calls in web frameworks (SQL injection, XSS, SSRF) are not covered yet.
- Private repositories can be cloned only from GitHub. Private repositories elsewhere can be scanned by sending the code from CI.
- Redis is not persisted: a Redis restart signs everyone out and marks queued or running scans as lost. Finished scans are in SQLite and are not affected.

## License

CodeCek is licensed under the [GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified version as a network service, the AGPL requires you to offer its users the source of your modifications.
