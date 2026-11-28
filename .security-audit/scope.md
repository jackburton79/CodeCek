# Security audit scope: CodeCheck

- **Audited by:** Claude Sonnet 5.5 (claude-sonnet-5-5), via Claude Code · **Date:** 2026-11-28 (R4) · **Commit:** 3c1f705
- **Purpose and users:** servizio web che analizza staticamente repository pubblici e, con la GitHub App, privati (Semgrep, gitleaks, cppcheck) e classifica i problemi; accesso solo con GitHub (OAuth) e solo su invito (pagina /admin, ADMIN_LOGINS); in locale login finto.
- **Stack:** Python (FastAPI, Jinja2 server-side, nessun JavaScript), Redis, SQLite, Docker Compose (api, fetcher, worker, redis), GitHub Actions.
- **Exposure:** Internet-facing (Caddy con TLS davanti all'API, rete edge con filtro di uscita sull'host)
- **Data handled:** id e login GitHub degli utenti (nessuna password, nessuna email); codice sorgente di repository pubblici e privati clonati (anche privati di terzi, se l'App è installata), la chiave privata della GitHub App e i token di installazione (1 ora, un repository, sola lettura) e risultati dell'analisi (24 ore). Dichiarato: anche codice sorgente privato di terzi, non ancora supportato dal codice.
- **Countries and sectors:** non chiesto; app in italiano, se in UE vale il GDPR.
- **Authorisation confirmed by:** proprietario del repository (dichiarato in chat), 2026-11-27
- **In scope:** api/, fetcher/, worker/, docker-compose.yml, .github/, Dockerfile, regole Semgrep · **Out of scope:** worker/rule-samples/ (codice insicuro di test), tests/
- **Repository:** private (jackburton79/CodeCheck). Register committed: no (scritto solo in locale; l'accesso alla sessione è in sola lettura).
- **Connectors and consent:** nessun connettore usato; nessun dato inviato a servizi esterni.
- **Gate:** default (nessun Critical/High aperto; ogni Medium corretto o accettato con approvazione; approvatore: Product Owner)
- **Coverage:** Reduced (segreti, codice, dipendenze, infrastruttura e CI solo da revisione manuale)

## Attack surface map

- **Entry points:** GET /login, GET /admin e POST /admin/*, GET /projects, GET /projects/{id}, POST /projects/{id}/rescan, GET /auth/github/login, GET /auth/github/callback, POST /logout, GET /, POST /analyses, GET /analyses/{id}, GET /api/analyses/{id}, GET /api/analyses/{id}/findings, POST /analyses/{id}/delete, POST /clear-finished, GET /health, GET /static; CLI `app.manage create-user`; code Redis (analysis:jobs, analysis:scan, analysis:cleanup).
- **Authentication:** GitHub OAuth (PKCE, state); sessione lato server in Redis, cookie __Host-session; applicata con la dipendenza `current_session` su ogni rotta tranne login, health e static.
- **Authorisation:** ownership per analisi (`owner == uid`, 404 altrimenti); un solo ruolo.
- **Data stores and external calls:** SQLite (account GitHub), GitHub (solo via egress-proxy-auth), Redis (sessioni, code, risultati), clone git HTTPS da github.com, gitlab.com, codeberg.org (solo fetcher).
- **Repository privati (R4):** l'API (con la chiave della App) chiede a GitHub l'installazione, crea un token per un solo repository, verifica che l'utente possa leggerlo (collaborators/{login}/permission) e lo passa al fetcher nel job; il fetcher lo manda a git solo nell'ambiente (header limitato a github.com) e l'API lo revoca a clone finito. Storico delle scansioni in SQLite, registro eventi in SQLite, catalogo degli strumenti selezionabili.
- **AI features:** nessuna.
- **Infrastructure and CI:** 3 Dockerfile, docker-compose.yml, workflow CI (test, gitleaks, build immagini, Trivy), Dependabot.
- **Size:** 48 file, circa 2000 righe (Python, HTML, YAML).

## Hotspots

1. Isolamento tra servizi che toccano codice non fidato (fetcher, worker) e dati degli utenti (Redis) → SEC-001, SEC-009
2. Accesso con GitHub (state, PKCE, sessioni) e rate limit → SEC-003, SEC-012
3. Richieste non autenticate e dimensione del body → SEC-004
4. Clone di repository esterni e disco → SEC-002, SEC-006
5. Supply chain di immagini, dipendenze e CI → SEC-007, SEC-008
