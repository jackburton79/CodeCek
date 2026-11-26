# CodeCheck

Analisi statica del codice con classificazione dei punti critici, simile a Codacy o SonarQube. Gli analizzatori sono strumenti open source esistenti (es. Semgrep, Bandit), eseguiti in container isolati.

## Architettura

```
client ──> api (FastAPI) ──> redis (coda) ──> worker (analizzatori, senza internet)
```

- `api/`: riceve le richieste, valida l'input, accoda i job.
- `worker/`: consuma i job ed esegue gli analizzatori su codice non fidato.
- Rete `backend` interna: solo `api` è raggiungibile dall'esterno, solo su `127.0.0.1:8000`.

Stato attuale: scaffold. Il worker è un placeholder; gli analizzatori non sono ancora integrati.

## Avvio

```bash
cp .env.example .env        # imposta REDIS_PASSWORD (openssl rand -base64 32)
docker compose up --build
curl -s localhost:8000/health
curl -s -X POST localhost:8000/analyses -H 'content-type: application/json' \
  -d '{"repo_url":"https://github.com/owner/repo"}'
```

## Sviluppo

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r api/requirements-dev.txt
ruff check . && pytest
```

Vedi [SECURITY.md](SECURITY.md) per il modello di sicurezza.
