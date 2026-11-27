# Sicurezza

CodeCheck analizza codice **non fidato**: va trattato come ostile.

## Principi di progetto
- **Separazione dei privilegi**: l'API non clona né analizza codice; lo fa solo il worker.
- **Fetch separato dall'analisi**: solo il fetcher ha internet; rimuove symlink e `.git` (un symlink potrebbe far leggere al worker file che non appartengono al repo), limita dimensione e numero di file. Il worker monta il sorgente in sola lettura e non salva le righe di codice trovate (potrebbero contenere segreti).
- **Worker isolato**: rete `internal` (nessun accesso a internet), filesystem read-only, `cap_drop: ALL`, `no-new-privileges`, utente non-root, limiti di memoria e processi.
- **Redis con un utente per servizio** (`infra/redis/entrypoint.sh`): `api`, `fetcher` e `worker` hanno password diverse e permessi minimi. Il worker e il fetcher possono solo scrivere stato e risultati delle analisi, senza leggerli, e non vedono sessioni, contatori di rate limit ed elenchi degli utenti; l'utente `default` è disabilitato. I permessi sono verificati da `infra/redis/test_acl.sh` (in CI, sul container con gli stessi vincoli di produzione). Limite residuo: un servizio compromesso può ancora sovrascrivere i risultati di un'analisi (non leggerli).
- **Rate limit di login per client reale**: uvicorn legge `X-Forwarded-For` solo dal proxy indicato in `TRUSTED_PROXY_IPS` (`FORWARDED_ALLOW_IPS`), quindi il limite per IP vale per il singolo client e non per il proxy. Il proxy deve sovrascrivere l'header, non accodarlo a quello ricevuto. I contatori sono atomici (INCR+EXPIRE in una transazione) e solo i tentativi falliti consumano il budget per IP. Se `TRUSTED_PROXY_IPS` è sbagliato tutti i client risultano un solo indirizzo: verificalo in staging.
- **Dimensione delle richieste**: l'API rifiuta body oltre 16 KiB prima di leggere i form (`api/app/limits.py`). Imposta lo stesso limite anche sul reverse proxy (per esempio `client_max_body_size 16k` in Nginx).
- **Autenticazione**: niente registrazione pubblica (utenti creati da CLI). Password con scrypt (N=2^16, r=8, p=2), verifica a tempo costante anche per utenti inesistenti, limite di tentativi per email e per IP. Sessioni lato server in Redis (nel DB solo l'hash del token), cookie `HttpOnly`, `SameSite=Lax`, `Secure` e prefisso `__Host-`, durata 8 ore.
- **Web**: protezione CSRF con controllo di `Origin`/`Referer` più token per sessione; CSP restrittiva (`default-src 'none'`, nessuno script), `X-Frame-Options`, `nosniff`, `no-store`. Ogni analisi appartiene a un utente: gli altri ricevono 404.
- **Input validato**: gli URL dei repository sono ammessi solo da una allowlist di host, solo HTTPS, senza credenziali/porte (anti-SSRF). Il worker deve rivalidare.
- **Segreti fuori dal repo**: `.env` è ignorato; la scansione con gitleaks gira in CI.
- **Supply chain**: dipendenze con versione fissata, `pip-audit`, Trivy sulle immagini, Dependabot.

## Da fare
- Quota disco sul volume `workspaces` (oggi limitato solo da timeout del clone) e pulizia periodica di workspace orfani.
- Regole Semgrep vendorizzate da un commit fissato (oggi poche regole scritte a mano).
- Token API per uso da CI/script (oggi le API JSON usano solo il cookie di sessione), 2FA, cambio/reset password.
- Se l'app sta dietro a un reverse proxy, il limite per IP vede l'IP del proxy: serve configurare gli header `X-Forwarded-For` fidati.
- Le sessioni vivono in Redis senza persistenza: un riavvio disconnette tutti.
- Pinning delle immagini base per digest e dipendenze con hash.
- Segreti via Docker secrets invece che variabili d'ambiente.
- Sandbox più forte per gli analizzatori (profilo seccomp, gVisor o simili) e limiti di tempo/risorse per job.
- TLS tramite reverse proxy davanti all'API.

## Segnalare una vulnerabilità
Usa "Report a vulnerability" nella scheda Security del repository (private vulnerability reporting). Non aprire issue pubbliche.
