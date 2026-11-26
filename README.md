# CodeCheck

Analisi statica del codice con classificazione dei punti critici, simile a Codacy o SonarQube. Gli analizzatori sono strumenti open source esistenti (es. Semgrep, Bandit), eseguiti in container isolati.

## Architettura

```
client ──> api ──> redis ──> fetcher (clone, unico con internet) ──> volume ──> worker (Semgrep, senza internet)
```

- `api/`: riceve le richieste, valida l'input, accoda i job.
- `fetcher/`: clona il repository (shallow, senza hook né submodule), rimuove `.git` e symlink, applica limiti di dimensione. Non esegue mai il codice clonato.
- `worker/`: esegue Semgrep con regole locali (`worker/rules/`) sul sorgente montato in sola lettura, senza accesso a internet. Salva i risultati normalizzati (severità high/medium/low).
- Rete `backend` interna: solo `api` è raggiungibile dall'esterno, solo su `127.0.0.1:8000`.

Stato attuale: pipeline end-to-end con Semgrep e poche regole di base (Python, JS/TS, chiavi private). Il flusso non è ancora stato eseguito end-to-end in un ambiente con Docker.

## Avvio

```bash
cp .env.example .env        # imposta REDIS_PASSWORD (openssl rand -base64 32)
docker compose up --build
curl -s localhost:8000/health
curl -s -X POST localhost:8000/analyses -H 'content-type: application/json' \
  -d '{"repo_url":"https://github.com/owner/repo"}'   # restituisce l'id
curl -s localhost:8000/analyses/<id>
curl -s localhost:8000/analyses/<id>/findings
```

## Sviluppo

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r api/requirements-dev.txt
ruff check . && pytest
```

Vedi [SECURITY.md](SECURITY.md) per il modello di sicurezza.
