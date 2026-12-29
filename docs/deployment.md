# Deployment (Oracle Cloud VM, ARM, Ubuntu)

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`:

1. `ci` – the full CI workflow (tests, scanners, image scans) must be green.
2. `build` – builds `api`, `worker`, `fetcher`, `egress-proxy` for `linux/arm64` and pushes them to `ghcr.io/<owner>/codecek-<service>:<tag>`.
3. `deploy` – waits for manual approval (GitHub Environment `production`), then connects to the VM over SSH. The VM accepts one command only: `deploy/deploy.sh`.

`deploy.sh` validates the tag and the bundle, pulls the images, swaps `app/` and `app.prev/`, runs `docker compose up -d`, waits until the services are healthy and stable, and rolls back to the previous release if they are not. Redis is not recreated unless its definition changes.

The copy of `deploy.sh` on the VM is installed by hand, so the pipeline cannot change it, and it does not follow the repository. It prints its own SHA-256 and the `deploy` job shows a warning when it differs from the one in the release: update it with `git pull` and `sudo deploy/setup-vm.sh` on the VM.

## One-time setup on the VM

**Shortcut:** after installing Docker, steps 1–2 and the authorized_keys line below are done by `sudo deploy/setup-vm.sh <deploy_key.pub>` from a checkout of the repository (safe to run again; it never touches `.env`). To update a VM that is already prepared (new units, new `deploy.sh`, the backup timer) run it with no arguments after a `git pull`: `sudo deploy/setup-vm.sh` keeps the deploy key and the GitHub App key as they are. The manual steps stay documented for reference.

To scan private GitHub repositories, add the GitHub App's private key (see [Private GitHub repositories](#private-github-repositories-optional)): `sudo deploy/setup-vm.sh --github-app-key <app.private-key.pem> <deploy_key.pub>`, or later, on its own, `sudo deploy/setup-vm.sh --github-app-key <app.private-key.pem>`.

```bash
# 1. Docker Engine + compose plugin from Docker's apt repository (arm64), then:
sudo useradd -m -s /bin/bash deploy
sudo usermod -aG docker deploy          # NOTE: docker group == root-equivalent, see "Residual risk"
sudo install -d -o deploy -g deploy -m 750 /opt/codecheck

# 2. The script. Owned by root, so the deploy user cannot modify it.
sudo install -o root -g root -m 755 deploy/deploy.sh /usr/local/bin/codecheck-deploy

# 3. Secrets and settings (never in the repository)
sudo -u deploy tee /opt/codecheck/.env >/dev/null <<'EOF'
IMAGE_PREFIX=ghcr.io/<github-owner-lowercase>
REDIS_API_PASSWORD=<random>
REDIS_FETCHER_PASSWORD=<random>
REDIS_WORKER_PASSWORD=<random>
WORKER_CPUS=1.0          # number of CPUs of the VM (check with `nproc`), at most
# WORKER_REPLICAS=1      # scans at the same time (one per worker); each worker takes up to 2 GB RAM
PUBLIC_URL=https://<your-host>   # exact public origin, no trailing slash
GITHUB_CLIENT_ID=<oauth app client id>
GITHUB_CLIENT_SECRET=<oauth app client secret>
PUBLIC_HOSTNAME=<name>.duckdns.org   # DNS name of the VM; the app's PUBLIC_URL becomes https://<it>
ACME_EMAIL=<your email>              # Let's Encrypt contact
# ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory   # first test only, then remove
EOF
sudo chmod 600 /opt/codecheck/.env
```

Generate the passwords with `openssl rand -base64 32 | tr -d '/+='`. Sign-in is GitHub only. Create an OAuth App (GitHub → Settings → Developers settings → OAuth Apps) with callback URL `<PUBLIC_URL>/auth/github/callback`, and put its client id and secret in `.env`. Access is **by invitation only**: put your own login in `ADMIN_LOGINS` in `.env` (comma separated for several), then invite others from the **Admin** page (or with `manage invite <login>`) (an invitation is used up by the first sign-in). `manage revoke <login>` and `manage block <login>` end their sessions on the next request. The app asks GitHub for no scopes (public identity only). **When upgrading from the open-registration version nobody is allowed any more**, including accounts that already signed in, until they are invited or listed in `ADMIN_LOGINS`: set it before deploying. After upgrading from the password version run `manage drop-legacy-users` once to delete the old `users` table.

The upgrade adds the `egress-proxy-auth` and `token-broker` services (the latter takes over the GitHub App key: if you already installed it, run `sudo deploy/setup-vm.sh --github-app-key <file>` again so it is owned by 10005, the broker's user): reinstall `deploy/deploy.sh` on the VM (step 2) so it is included in the update.

The API reaches GitHub only through `egress-proxy-auth` (allowlist `github.com`, `api.github.com`), but the `edge` network that publishes the port is a normal bridge, so the API container is not otherwise blocked from the internet. Add a host rule to close that (adapt the subnet if you changed it):

```bash
sudo iptables -I DOCKER-USER -s 172.30.0.0/24 -m conntrack --ctstate NEW -j DROP
# Caddy (172.30.0.250) must reach Let's Encrypt: insert this AFTER the rule above, so it sits first
sudo iptables -I DOCKER-USER -s 172.30.0.250 -m conntrack --ctstate NEW -j ACCEPT
```

`sudo deploy/setup-vm.sh <deploy_key.pub>` installs this rule as a systemd service (`codecheck-egress`, idempotent, applied after Docker starts), so you do not need to run the commands above by hand.

Verify it on the VM (`docker compose exec api python -c "import urllib.request as u; u.urlopen('https://example.com', timeout=5)"` must fail) before relying on it; the repository cannot enforce it.

SSH key (generate it on your machine, not on the VM):

```bash
ssh-keygen -t ed25519 -f deploy_key -N '' -C codecheck-deploy
# On the VM, in /home/deploy/.ssh/authorized_keys (one line):
command="/usr/local/bin/codecheck-deploy",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding,restrict <contents of deploy_key.pub>
```

Add the VM's host key for the pipeline: `ssh-keyscan -t ed25519 <ip>` and **verify the fingerprint** against `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` run on the VM.

Oracle Cloud: open TCP 22 in the VPC security list / NSG, ideally limited to your own IP and GitHub's Actions ranges are too broad to be useful, so rely on key-only auth (`PasswordAuthentication no`). Ubuntu images also ship an iptables ruleset: allow 22 there too.

## GitHub setup

- **Environment `production`** (Settings → Environments): required reviewers = you; deployment branches and tags = selected tags `v*`.
  - Secret `DEPLOY_SSH_KEY`: contents of `deploy_key` (private).
  - Secret `DEPLOY_KNOWN_HOSTS`: output of `ssh-keyscan`.
- **Repository variable** `DEPLOY_HOST` (Settings → Secrets and variables → Actions → Variables): VM IP or hostname. It must be a *repository* variable, not an environment one: the job's `if` is evaluated before the environment is entered, so it cannot see environment variables and the deploy job would be skipped.
- **Tag ruleset** (Settings → Rules): restrict creation of `v*` tags to admins.
- Settings → Actions → General: workflow permissions "Read repository contents" by default.

The first time a package is pushed to GHCR it is private and linked to the repository (via the `org.opencontainers.image.source` label), so the workflow's `GITHUB_TOKEN` can pull it. The VM never stores a registry credential: it receives the short-lived token for the duration of the deploy and logs out afterwards.

## Private GitHub repositories (optional)

CodeCek reads private GitHub repositories through a GitHub App. Its owner installs it on the repositories to scan; CodeCek gets a token for one repository at a time, read-only, valid at most one hour and revoked as soon as the clone is done. Before scanning a private repository it checks that the signed-in user can read it on GitHub, so installing the App on an organization does not open its repositories to every CodeCek user.

1. **Create the App** (GitHub → Settings → Developer settings → GitHub Apps → New GitHub App):
   - Homepage URL: your `PUBLIC_URL`. Callback URL, setup URL, webhook: none (untick *Webhook → Active*).
   - Repository permissions: **Contents: Read-only**, **Metadata: Read-only**. Nothing else, no account or organization permissions, no events.
   - *Where can this GitHub App be installed?* "Only on this account" is enough for your own repositories; choose "Any account" only if other people must install it.
2. **Generate a private key** on the App's page (*General → Private keys → Generate a private key*: GitHub downloads a `.pem` once and keeps only the public half), copy it to the VM and install it with the setup script, from the checkout of the repository:

   ```sh
   scp <app>.*.private-key.pem <you>@<vm>:/tmp/            # from your machine
   sudo deploy/setup-vm.sh --github-app-key /tmp/<app>.*.private-key.pem   # on the VM
   shred -u /tmp/<app>.*.private-key.pem                  # then delete both downloaded copies
   ```

   The script refuses anything that is not a readable PEM private key, and installs it as `/opt/codecheck/secrets/github-app.pem`, owner 10005 (the user the `token-broker` container runs as), mode 400, in a directory owned by root. The file is replaced atomically, so the broker never reads a half-written key. Only the `token-broker` container mounts this directory, read-only: the API, which faces the internet, never has the key and asks the broker for a read-only token for one repository at a time. Without the script:

   ```sh
   sudo install -d -o root -g root -m 755 /opt/codecheck/secrets
   sudo install -o 10005 -g 10005 -m 400 <app>.*.private-key.pem /opt/codecheck/secrets/github-app.pem
   ```
3. **Set in `/opt/codecheck/.env`** `GITHUB_APP_ID` (the numeric App ID) and `GITHUB_APP_SLUG` (the name in the App's URL, `github.com/apps/<slug>`), then deploy. `GITHUB_APP_ID` is read only by the `token-broker`; with it set and the key missing or unreadable the broker refuses to start. Optionally set `GITHUB_APP_ALLOWED_OWNERS` (comma separated GitHub accounts): the broker then issues tokens only for installations on those accounts.
4. **Install the App** on the repositories (the dashboard links to the installation page). Revoking access is uninstalling it, or removing a repository from it, on GitHub.

Order matters: install the key **before** setting `GITHUB_APP_ID`/`GITHUB_APP_SLUG` and deploying. With them set and no key the broker does not start, so the deploy fails its health check and rolls back to the previous release; `docker logs codecheck-token-broker-1` says why. Re-running `setup-vm.sh` warns about this case.

**Rotating or replacing the key** (for example if it leaks): generate a new key on the App's page, install it with `setup-vm.sh --github-app-key`, then delete the old key on GitHub, which invalidates it at once. The broker reads the file for every token it creates, so no restart is needed.

## Releasing

```bash
git tag v0.1.0 && git push origin v0.1.0
```

Approve the `deploy` job in the Actions tab. Manual rollback: `ls /opt/codecheck/app.prev` holds the previous release; re-run the workflow for the older tag.

## Accessing the application

Production includes Caddy (`deploy/docker-compose.prod.yml`, never the development setup): it listens on ports 80 and 443, obtains and renews the Let's Encrypt certificate for `PUBLIC_HOSTNAME`, and forwards to the API. Requirements:

- the DNS name points to the VM's (reserved) public IP;
- ports 80 and 443 are open both in the Oracle security list/NSG and in the VM's iptables;
- the GitHub OAuth app uses `https://<PUBLIC_HOSTNAME>` as homepage and `https://<PUBLIC_HOSTNAME>/auth/github/callback` as callback URL.

For the very first deployment set `ACME_CA` to the staging directory (the browser will warn about the certificate, which is expected), check that Caddy gets a certificate (`docker logs codecheck-caddy-1`), then remove the line and redeploy. The API also stays bound to `127.0.0.1:8000` on the VM for an SSH tunnel in emergencies.

## Quotas

Six per-user and system quotas can be changed in `.env` on the VM (names, defaults and ceilings in `.env.example`: scans per hour, scans running at once, queued scans, new projects per hour, CI uploads per token and per user). After editing, run `docker compose up -d api` in `/opt/codecheck/app` to apply them. A value that is not a whole number between 1 and the ceiling stops the API at start-up with a message in `docker compose logs api`; the ceilings are in the code and cannot be raised from `.env`. Everything else (request size, scan timeouts, container memory, history length) stays fixed in the code or in the compose file.

## Residual risk

- A key that can run `docker compose` is effectively root on the VM. The forced command, the root-owned script, the exact-content bundle check, the fixed registry (`IMAGE_PREFIX` lives on the VM) and the required approval limit what a compromised pipeline can do, but cannot remove the risk. Keep the VM dedicated to this application.
- The release workflow builds the arm64 images on a native `ubuntu-24.04-arm` runner (free for public repositories). If the repository ever goes private again, check that arm64 runners are available on your plan, or add `docker/setup-qemu-action` back (emulated arm64 builds are several times slower).
- The workflow has not run end to end until the first tag is pushed.
- Nothing limits how often anonymous visitors request public pages (`/login`, `/privacy`, static files): on a small VM a flood of requests can slow everything down. Only the GitHub sign-in itself is rate-limited per IP. An installation open to everyone should add a limit in front of the API (a Caddy build with a rate-limit module, or a WAF).

## Open sign-up

By default only invited people can sign in. `SIGNUP_MODE=open` lets in anyone with a GitHub account, for whoever wants to run CodeCek as a public service. Before turning it on, consider that:

- you become the controller of the data of people you do not know, so the API refuses to start unless the privacy notice is on and names the controller (`PRIVACY_CONTROLLER_NAME`, `PRIVACY_CONTACT_EMAIL`, or `PRIVACY_NOTICE_FILE`);
- every scan uses your machine: the quotas (`LIMIT_*` in `.env.example`) apply per user, and `LIMIT_QUEUED_SCANS` caps the queue for everyone together; nothing stops one person from opening several GitHub accounts;
- there is no rate limit on anonymous requests (see "Residual risk"); for a public service consider one in front of the API;
- invitations, **Allow** and **Revoke** have no effect: keep someone out with **Block** (Admin page or `manage block <login>`). Someone who deletes their account can sign in again and gets a new, empty one.

The value is checked at start-up: anything other than `invite` or `open` stops the API, so a typo neither opens the application nor leaves it closed by mistake.

## Privacy notice

Every page links to `/privacy`, which anyone can read without signing in. Whoever runs the installation is the controller of the users' data (GDPR art. 13), so set in `.env`:

- `PRIVACY_CONTROLLER_NAME`: your name, or your organisation's;
- `PRIVACY_CONTACT_EMAIL`: where users write about their data (it is shown publicly, so a dedicated address or alias is better than a personal one);
- `PRIVACY_HOSTING` (optional): the provider and region, for example `Oracle Cloud Infrastructure, Frankfurt (EU)`. If the region is outside the EU, the generated text is not enough: write your own (below);
- `PRIVACY_BACKUP_DAYS` (optional, default 14): the same number as `CODECHECK_BACKUP_KEEP` of the backup service.

The rest of the notice (what is kept and for how long, which services are involved, whether private repositories are enabled) comes from the code and the settings, so it changes when they do. Until the first two are set the page says the notice is not configured, and the API logs a warning at start-up and shows it on the **Admin** page; it starts anyway.

`PRIVACY_NOTICE_ENABLED=false` turns the notice off altogether: `/privacy` answers 404, no page links to it, and nothing is reported as missing. It is meant for an installation used only by the person who runs it. As soon as other people sign in, their data is processed and the notice is due again. Any value other than `false` (a typo included) keeps it on.

To use your own text instead (another language, other providers, a data protection officer), write an HTML fragment, mount it read-only into the `api` container with a compose override, and point `PRIVACY_NOTICE_FILE` at it, e.g. `/config/privacy.html`. It is shown as it is, inside the page layout.

## Logs

Every container writes to Docker's `json-file` driver with rotation: at most 3 files of 10 MB per service (`logging:` in `docker-compose.yml` and in `deploy/docker-compose.prod.yml` for Caddy), so old lines disappear on their own. Read them with `docker compose logs <service>`.

No service logs client IP addresses: the API runs uvicorn with `--no-access-log` and Caddy has no `log` directive. Rate limiting keeps IP addresses in Redis only for the length of its window. Who did what is in the event log on the **Admin** page, which records GitHub logins but no IP addresses and deletes entries after 30 days. To investigate an incident you can turn the access log on for a while (remove `--no-access-log` with a `command:` override for `api`), but turn it off again afterwards.

Logs written before this change (no rotation) stay until the containers are recreated; the next deploy recreates them. To clear them right away: `docker compose ... up -d --force-recreate`.

## Backups

The database (`/data/codecheck.db` in the `api` container, volume `appdata`) holds the accounts and the scan history. It runs in WAL mode, so copying the file while the app runs can give a broken copy: always use `app.manage backup`, which makes a consistent one.

### Automatic (installed by `setup-vm.sh`)

`setup-vm.sh` installs `/usr/local/sbin/codecheck-backup` and a systemd timer, `codecheck-backup.timer`, that runs it every night at about 03:17. Each run asks the `api` container for a copy, checks it (`PRAGMA integrity_check`), stores it in `/opt/codecheck/backups` (folder `700`, files `600`, root only) and keeps the newest 14. A run that fails exits with an error and leaves the existing copies alone. Every run also reports its outcome to the application's event log (kind `backup`): the **Administration** page shows the last copy and turns into a warning when the last run failed, when no copy was made for 36 hours, or when nothing has been reported at all (timer off, or the api unreachable at the time). The report is best effort and never makes the backup itself fail.

```sh
systemctl list-timers codecheck-backup.timer      # when it runs next
journalctl -u codecheck-backup.service -n 20      # what the last runs did
sudo systemctl start codecheck-backup.service     # one now
sudo systemctl disable --now codecheck-backup.timer   # switch it off (kept off when setup-vm.sh runs again)
sudo systemctl edit codecheck-backup.timer        # another time or frequency: override OnCalendar=
```

Settings, as environment variables of the service (`sudo systemctl edit codecheck-backup.service`, then `[Service]` and `Environment=...`): `CODECHECK_BACKUP_KEEP` (copies to keep, default 14), `CODECHECK_BACKUP_DIR` (default `/opt/codecheck/backups`), `CODECHECK_BACKUP_PASSFILE` (default `/opt/codecheck/backup.pass`).

**Encryption.** If `/opt/codecheck/backup.pass` exists (root, mode `600`, a long passphrase on one line), each copy is encrypted with `gpg --symmetric` (AES-256, with integrity check) and gets the extension `.db.gpg`. Without it the copies are plain files in the root-only folder, and the script says so. The copies list who has access and which repositories they scanned, with the findings: encrypt them before they leave the VM, and **keep the passphrase somewhere other than the VM** (a password manager). Without the passphrase an encrypted backup cannot be opened.

```sh
sudo install -m 600 /dev/null /opt/codecheck/backup.pass
openssl rand -base64 36 | sudo tee /opt/codecheck/backup.pass     # write this passphrase down elsewhere too
```

**Off the VM.** The timer does not send anything away: a backup that sits only on the machine it protects is lost with it. Fetch the folder from another machine (for example `rsync -a root@vm:/opt/codecheck/backups/ ./codecheck-backups/` from a cron job there) or copy it to storage you control. Do not give the VM credentials that can write to your other storage.

**Restore.** Decrypt if needed (`gpg --batch --pinentry-mode loopback --passphrase-file <file> -d codecheck-<date>.db.gpg > restored.db`), stop the app, put the copy in place of `/data/codecheck.db` in the `appdata` volume (remove any `codecheck.db-wal` and `codecheck.db-shm` next to it) and start the app again. Sessions are not in the backup: everybody signs in again.

### By hand

On the VM the stack runs as the compose project `codecheck` from `/opt/codecheck/app`, so a plain `docker compose` in another directory does not find it. Address the container directly (`docker ps` shows its name, `codecheck-api-1` by default):

```sh
f=backup-$(date +%F).db
docker exec codecheck-api-1 python -m app.manage backup /data/$f
docker cp codecheck-api-1:/data/$f ./$f && chmod 600 ./$f
docker exec codecheck-api-1 rm /data/$f
```

Locally (from the repository, with the dev compose files) the same steps are `docker compose exec api …` and `docker compose cp api:/data/$f .`.
