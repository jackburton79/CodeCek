# CodeCheck

Analisi statica del codice con classificazione dei punti critici, simile a Codacy o SonarQube. Gli analizzatori sono strumenti open source esistenti (es. Semgrep, Bandit), eseguiti in container isolati.

## Architettura

```
browser ──> api (web + login) ──> redis ──> fetcher (clone, unico con internet) ──> volume ──> worker (Semgrep, senza internet)
```

- `api/`: interfaccia web renderizzata dal server (Jinja, zero JavaScript) con login a sessione. Valida l'input e accoda i job. Gli utenti sono in SQLite sul volume `appdata`; le sessioni in Redis.
- `fetcher/`: clona il repository (shallow, senza hook né submodule), rimuove `.git` e symlink, applica limiti di dimensione. Non esegue mai il codice clonato.
- `worker/`: esegue Semgrep con regole locali (`worker/rules/`) sul sorgente montato in sola lettura, senza accesso a internet. Salva i risultati normalizzati (severità high/medium/low).
- Rete `backend` interna: solo `api` è raggiungibile dall'esterno, solo su `127.0.0.1:8000`.

Stato attuale: pipeline end-to-end con Semgrep e poche regole di base (Python, JS/TS, chiavi private). Il flusso non è ancora stato eseguito end-to-end in un ambiente con Docker.

## Avvio

```bash
cp .env.example .env        # imposta le tre password Redis, diverse tra loro (openssl rand -base64 32 | tr -d '=+/')
docker compose up --build -d
# non c'è registrazione pubblica: crea l'utente da riga di comando
docker compose run --rm api python -m app.manage create-user tu@example.com
```

Poi apri http://localhost:8000 e accedi. I cookie di sessione sono `Secure`: con Safari o senza TLS in sviluppo imposta `COOKIE_SECURE=false` nel `.env`.

## Sviluppo

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r api/requirements-dev.txt
ruff check . && pytest
```

Vedi [SECURITY.md](SECURITY.md) per il modello di sicurezza.
