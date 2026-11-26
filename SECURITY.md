# Sicurezza

CodeCheck analizza codice **non fidato**: va trattato come ostile.

## Principi di progetto
- **Separazione dei privilegi**: l'API non clona né analizza codice; lo fa solo il worker.
- **Fetch separato dall'analisi**: solo il fetcher ha internet; rimuove symlink e `.git` (un symlink potrebbe far leggere al worker file che non appartengono al repo), limita dimensione e numero di file. Il worker monta il sorgente in sola lettura e non salva le righe di codice trovate (potrebbero contenere segreti).
- **Worker isolato**: rete `internal` (nessun accesso a internet), filesystem read-only, `cap_drop: ALL`, `no-new-privileges`, utente non-root, limiti di memoria e processi.
- **Input validato**: gli URL dei repository sono ammessi solo da una allowlist di host, solo HTTPS, senza credenziali/porte (anti-SSRF). Il worker deve rivalidare.
- **Segreti fuori dal repo**: `.env` è ignorato; la scansione con gitleaks gira in CI.
- **Supply chain**: dipendenze con versione fissata, `pip-audit`, Trivy sulle immagini, Dependabot.

## Da fare
- Quota disco sul volume `workspaces` (oggi limitato solo da timeout del clone) e pulizia periodica di workspace orfani.
- Regole Semgrep vendorizzate da un commit fissato (oggi poche regole scritte a mano).
- Autenticazione e autorizzazione sull'API, rate limiting.
- Pinning delle immagini base per digest e dipendenze con hash.
- Segreti via Docker secrets invece che variabili d'ambiente.
- Sandbox più forte per gli analizzatori (profilo seccomp, gVisor o simili) e limiti di tempo/risorse per job.
- TLS tramite reverse proxy davanti all'API.

## Segnalare una vulnerabilità
Usa "Report a vulnerability" nella scheda Security del repository (private vulnerability reporting). Non aprire issue pubbliche.
