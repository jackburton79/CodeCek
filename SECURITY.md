# Sicurezza

CodeCheck analizza codice **non fidato**: va trattato come ostile.

## Principi di progetto
- **Separazione dei privilegi**: l'API non clona né analizza codice; lo fa solo il worker.
- **Fetch separato dall'analisi**: il fetcher non ha una rotta verso internet: `git` passa da `egress-proxy`, l'unico servizio con accesso alla rete esterna (vedi sotto); rimuove symlink e `.git` (un symlink potrebbe far leggere al worker file che non appartengono al repo), limita dimensione e numero di file. Il worker monta il sorgente in sola lettura e non salva le righe di codice trovate (potrebbero contenere segreti).
- **Uscita filtrata** (`egress-proxy/`): proxy CONNECT che accetta solo `github.com`, `gitlab.com` e `codeberg.org` sulla porta 443, risolve il nome da sé, rifiuta se anche un solo indirizzo non è pubblico (loopback, rete privata, link-local come il metadata del cloud, riservati) e si collega all'indirizzo controllato, non al nome. Un fetcher compromesso non raggiunge né la LAN né il metadata del cloud; resta il traffico TLS verso i tre host consentiti (il proxy non vede percorsi né contenuto). Limiti: 8 tunnel contemporanei, 300 s per tunnel, header di 8 KiB. Aggiungere un host richiede di cambiare sia `ALLOWED_HOSTS` del fetcher sia `EGRESS_ALLOWED_HOSTS` del proxy.
- **Worker isolato**: rete `internal` (nessun accesso a internet), ogni scansione ha una directory privata (HOME e TMPDIR) rimossa alla fine e ogni analizzatore gira in un gruppo di processi che viene ucciso a fine corsa; nell'immagine, dopo ogni job, il worker uccide anche i processi rimasti fuori dal gruppo e svuota `/tmp` (se non ci riesce si ferma e riparte pulito; non è l'isolamento di un container per job), filesystem read-only, `cap_drop: ALL`, `no-new-privileges`, utente non-root, limiti di memoria e processi.
- **Redis con un utente per servizio** (`infra/redis/entrypoint.sh`): `api`, `fetcher` e `worker` hanno password diverse e permessi minimi. Il worker e il fetcher possono solo scrivere stato e risultati delle analisi, senza leggerli, e non vedono sessioni, contatori di rate limit ed elenchi degli utenti; l'utente `default` è disabilitato. I permessi sono verificati da `infra/redis/test_acl.sh` (in CI, sul container con gli stessi vincoli di produzione). Limite residuo: un servizio compromesso può ancora sovrascrivere i risultati di un'analisi (non leggerli).
- **Rate limit di accesso per client reale**: uvicorn legge `X-Forwarded-For` solo dal proxy indicato in `TRUSTED_PROXY_IPS` (`FORWARDED_ALLOW_IPS`), quindi il limite per IP vale per il singolo client e non per il proxy. Il proxy deve sovrascrivere l'header, non accodarlo a quello ricevuto. I contatori sono atomici (INCR+EXPIRE in una transazione) e solo i tentativi falliti consumano il budget per IP. Se `TRUSTED_PROXY_IPS` è sbagliato tutti i client risultano un solo indirizzo: verificalo in staging.
- **Dimensione delle richieste**: l'API rifiuta body oltre 16 KiB prima di leggere i form (`api/app/limits.py`). Imposta lo stesso limite anche sul reverse proxy (per esempio `client_max_body_size 16k` in Nginx).
- **Disco dei clone**: il fetcher ferma `git` (e i suoi processi figli) se il clone supera 400 MB o 100.000 file mentre scrive, rifiuta nuovi job quando il volume `workspaces` supera 2 GiB o il disco ha meno di 1 GiB liberi, ed elimina ogni ora le directory di job più vecchie di 2 ore (`ORPHAN_MAX_AGE_SECONDS`) rimaste dopo un arresto a metà job. Non è una quota del filesystem: per un tetto rigido a livello di kernel metti `/var/lib/docker` (o il volume) su un filesystem dedicato con quota o project quota.
- **Capacità**: al massimo 2 analisi attive per utente e 20 in coda in totale (503 oltre); i servizi hanno un limite di CPU. I limiti sono per utente, non per IP.
- **Autenticazione**: solo GitHub OAuth (code flow con PKCE S256, `state` legato al browser da cookie e monouso in Redis, nessuno scope; il token di accesso è usato una volta e scartato). L'identità è l'id numerico GitHub, non il login. Chiunque abbia un account GitHub può entrare; `manage block` blocca un account e chiude le sessioni aperte. Nessuna password nel sistema. Sessioni lato server in Redis (nel DB solo l'hash), cookie `__Host-` Secure/HttpOnly/SameSite. Il login finto (`AUTH_MODE=dev`) esiste solo con `docker-compose.dev.yml` e l'API non parte se `PUBLIC_URL` non è locale. GitHub è raggiunto solo via `egress-proxy-auth` (allowlist `github.com`, `api.github.com`).
- **Web**: protezione CSRF con controllo di `Origin`/`Referer` più token per sessione; CSP restrittiva (`default-src 'none'`, nessuno script), `X-Frame-Options`, `nosniff`, `no-store`. Ogni analisi appartiene a un utente: gli altri ricevono 404.
- **Input validato**: gli URL dei repository sono ammessi solo da una allowlist di host, solo HTTPS, senza credenziali/porte (anti-SSRF). Il worker deve rivalidare.
- **Segreti fuori dal repo**: `.env` è ignorato; la scansione con gitleaks gira in CI.
- **Supply chain**: dipendenze con versione fissata, `pip-audit`, Trivy sulle immagini, Dependabot.

## Da fare
- Regole Semgrep vendorizzate da un commit fissato (oggi poche regole scritte a mano).
- Token API per uso da CI/script (oggi le API JSON usano solo il cookie di sessione), 2FA.
- L'API ha ancora uscita non filtrata verso internet via rete `edge` (serve a pubblicare la porta): chiuderla con una regola firewall sull'host, vedi `docs/deployment.md` (non applicabile dal repository).
- Le sessioni vivono in Redis senza persistenza: un riavvio disconnette tutti.
- Pinning delle immagini base per digest e dipendenze con hash.
- Segreti via Docker secrets invece che variabili d'ambiente.
- Sandbox più forte per gli analizzatori (profilo seccomp, gVisor o simili) e limiti di tempo/risorse per job.
- TLS tramite reverse proxy davanti all'API.

## Segnalare una vulnerabilità
Usa "Report a vulnerability" nella scheda Security del repository (private vulnerability reporting). Non aprire issue pubbliche.
