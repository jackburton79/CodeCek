# Sicurezza

CodeCheck analizza codice **non fidato**: va trattato come ostile.

## Principi di progetto
- **Separazione dei privilegi**: l'API non clona né analizza codice; lo fa solo il worker.
- **Worker isolato**: rete `internal` (nessun accesso a internet), filesystem read-only, `cap_drop: ALL`, `no-new-privileges`, utente non-root, limiti di memoria e processi.
- **Input validato**: gli URL dei repository sono ammessi solo da una allowlist di host, solo HTTPS, senza credenziali/porte (anti-SSRF). Il worker deve rivalidare.
- **Segreti fuori dal repo**: `.env` è ignorato; la scansione con gitleaks gira in CI.
- **Supply chain**: dipendenze con versione fissata, `pip-audit`, Trivy sulle immagini, Dependabot.

## Da fare
- Autenticazione e autorizzazione sull'API, rate limiting.
- Pinning delle immagini base per digest e dipendenze con hash.
- Segreti via Docker secrets invece che variabili d'ambiente.
- Sandbox più forte per gli analizzatori (profilo seccomp, gVisor o simili) e limiti di tempo/risorse per job.
- TLS tramite reverse proxy davanti all'API.

## Segnalare una vulnerabilità
Usa "Report a vulnerability" nella scheda Security del repository (private vulnerability reporting). Non aprire issue pubbliche.
