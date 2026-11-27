# Security findings: CodeCheck

Last run R2 (quick) · commit 98b9166 · 2026-11-27 · Gate: FAILED · Coverage: Reduced (nessuno scanner disponibile: segreti, codice, dipendenze, infrastruttura e CI coperti solo dalla revisione manuale)

|            | Critical | High | Medium | Low | Info |
|------------|----------|------|--------|-----|------|
| Open | 0 | 0 | 0 | 4 | 1 |
| Fixed, awaiting verify | 0 | 0 | 1 | 0 | 1 |
| Verified | 0 | 1 | 2 | 3 | 1 |

## Open

### SEC-005 · Low · Nessun log di sicurezza applicativo (login falliti, blocchi per rate limit, rifiuti CSRF)
- **Where:** api/app/web.py:124 (login), api/app/main.py:58 (security_middleware)
- **Category:** A09:2025 · CWE-778 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Nel codice dell'API non c'è nessuna chiamata a logging (fetcher e worker invece loggano). Restano solo gli access log di uvicorn (metodo, percorso, stato), con l'IP del proxy: non dicono quale account è stato attaccato né da chi, e non c'è modo di allertare su picchi di 401/429/403.
- **Impact:** Un attacco di brute force o spraying non lascia tracce utilizzabili e non si può ricostruire cosa è successo dopo un incidente.
- **How to fix:** Registrare in JSON, senza password né token: login riusciti e falliti (hash dell'email e IP reale), blocchi di rate limit, rifiuti CSRF/Origin, creazione ed eliminazione di analisi. Inviare i log fuori dal container e impostare un allarme su picchi di 401 e 429.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R1
- **Compliance:** Dati personali (GDPR, se in UE): definire retention dei log (da verificare con il responsabile)

### SEC-007 · Low · Immagini base e dipendenze non fissate per digest/hash; la CI controlla requirements.txt, non l'immagine che va in produzione
- **Where:** api/Dockerfile:3 (FROM.builder), worker/Dockerfile:2 (FROM.builder), fetcher/Dockerfile:2 (FROM.builder), docker-compose.yml:60 (services.redis.image), .github/workflows/ci.yml:29 (jobs.test.pip-audit)
- **Category:** A03:2025 · CWE-1104 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** I tre Dockerfile hanno il TODO di fissare il digest dell'immagine; anche redis:7.4-alpine è solo per tag. pip installa da requirements.txt senza --require-hashes. Il worker sovrascrive mcp con mcp==1.30.0 dopo l'installazione (worker/Dockerfile:9), ma la CI esegue pip-audit sul file requirements.txt (ci.yml:29), che non contiene quella correzione: il risultato dell'audit può non coincidere con ciò che gira davvero. Trivy sulle immagini copre in parte la lacuna. Non ho potuto controllare gli advisory delle dipendenze (nessuno scanner disponibile, rete spenta): i pacchetti sono tutti con versione fissata. La scelta di lasciare gli advisory transitivi di Semgrep non ignorati nel pip-audit del worker resta da riesaminare prima dell'esposizione.
- **Impact:** Un tag spostato o un pacchetto sostituito sul registry cambia ciò che viene eseguito senza che il repository cambi; l'audit può dare un esito non rappresentativo dell'immagine rilasciata.
- **How to fix:** Fissare le immagini per digest (Dependabot le aggiorna) e le dipendenze con --require-hashes (pip-compile --generate-hashes). Eseguire pip-audit sull'ambiente installato nell'immagine (pip freeze dal container) oltre che su requirements.txt.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R1

### SEC-008 · Low · Le GitHub Actions sono richiamate per tag e non per commit SHA
- **Where:** .github/workflows/ci.yml:37 (jobs.secrets.uses.gitleaks-action), .github/workflows/ci.yml:79 (jobs.images.uses.trivy-action), .github/workflows/ci.yml:19 (jobs.test.uses.checkout)
- **Category:** A08:2025 · CWE-829 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Tutte le action (checkout, setup-python, gitleaks-action, trivy-action) usano un tag mutabile. Mitigazioni presenti: permissions: contents: read a livello di workflow, persist-credentials: false, trigger pull_request (non pull_request_target) e Dependabot per github-actions.
- **Impact:** Se un tag venisse spostato su codice malevolo, la CI eseguirebbe quel codice con accesso al contenuto del repository e a GITHUB_TOKEN.
- **How to fix:** Usare lo SHA completo del commit seguito dal tag in commento; Dependabot lo aggiorna già.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R1

### SEC-011 · Info · Il .dockerignore nella radice non si applica ai contesti di build ./api, ./worker, ./fetcher
- **Where:** .dockerignore:3 (build-context), docker-compose.yml:14 (services.api.build)
- **Category:** A02:2025 · CWE-538 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Docker legge .dockerignore dalla radice del contesto di build, che qui è la sottocartella del servizio, non la radice del repository. Nessun COPY porta file indesiderati nelle immagini oggi (si copiano solo app/, worker_app/, fetcher_app/ e rules/), quindi non c'è un'esposizione attuale.
- **Impact:** Un futuro COPY più ampio potrebbe includere .env, test o file temporanei dentro l'immagine.
- **How to fix:** Aggiungere un .dockerignore in ciascuna cartella di servizio.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R1

### SEC-013 · Low · L'API ha uscita non filtrata verso internet attraverso la rete edge
- **Where:** docker-compose.yml:38 (services.api.networks.edge)
- **Category:** A02:2025 · CWE-284 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** La rete edge è una bridge normale (serve a pubblicare la porta 8000), quindi il container api può aprire connessioni verso qualunque host, anche se per GitHub usa egress-proxy-auth. Con l'accesso GitHub l'API tratta input di chiunque abbia un account, ma non esegue codice dei repository. Non verificato su un host reale.
- **Impact:** Un'API compromessa potrebbe portare fuori dati (sessioni, codice) o raggiungere servizi interni e il metadata del cloud.
- **How to fix:** Regola sull'host nella catena DOCKER-USER che scarta le connessioni NEW in uscita dalla subnet edge (172.30.0.0/24), documentata in docs/deployment.md; non applicabile dal repository. Alternativa: mettere il reverse proxy in un container sulla rete edge e rendere internal il resto.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R1

## Fixed, awaiting verification

### SEC-003 · Medium · Il limite di tentativi di login per IP usa l'IP del reverse proxy: 20 richieste bloccano il login a tutti
- **Where:** api/app/web.py:120 (login), api/app/web.py:52 (_allow), api/Dockerfile:22 (CMD.uvicorn)
- **Category:** A07:2025 · CWE-307 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** login() conta ogni tentativo (riusciti e falliti) su rl:login:ip:<request.client.host>, soglia 20 ogni 15 minuti (web.py:120). Il compose pubblica l'API solo su 127.0.0.1 e chiede un proxy TLS davanti: l'app vede l'IP del proxy o del gateway Docker, non quello del client, e uvicorn si fida di X-Forwarded-For solo da 127.0.0.1 (impostazione predefinita, nessun --forwarded-allow-ips). SECURITY.md lo elenca tra le cose da fare. Inoltre _allow() fa INCR ed EXPIRE in due comandi: se il processo si ferma in mezzo, la chiave resta senza scadenza. Anche il limite per email (5 ogni 15 minuti) permette a chiunque conosca l'email di un utente di bloccargli l'accesso.
- **Impact:** Chiunque su internet, senza credenziali, può impedire il login a tutti gli utenti con 20 richieste ogni 15 minuti. Il limite per IP non protegge dal password spraying distribuito.
- **How to fix:** Dietro al proxy: avviare uvicorn con --proxy-headers e --forwarded-allow-ips con l'IP esatto del proxy (o leggere l'header dal proxy con un meccanismo fidato). Separare il contatore per IP dai login riusciti. Rendere atomico INCR+EXPIRE (pipeline o script Lua). Valutare un ritardo progressivo per email al posto del blocco duro.
- **Fix:** uvicorn si fida di X-Forwarded-For solo da TRUSTED_PROXY_IPS (FORWARDED_ALLOW_IPS, predefinito: gateway della subnet fissa `edge` 172.30.0.1), quindi il limite per IP vale per il client reale. Contatori atomici (INCRBY + EXPIRE NX in transazione: nessuna chiave senza scadenza) e il login riuscito restituisce il tentativo, così solo i fallimenti consumano il budget per IP. ACL Redis dell'api aggiornate (+incrby +multi +exec). Test aggiunti in api/tests/test_api.py (non eseguiti in locale: mancano fastapi e fakeredis; li esegue la CI) e controlli in infra/redis (eseguiti in locale). Da verificare in staging: che l'IP del proxy visto dal container sia davvero 172.30.0.1; se è diverso, imposta TRUSTED_PROXY_IPS (altrimenti resta il comportamento di prima). Limite residuo: chi conosce l'email di un utente può ancora bloccargli il login per 15 minuti (5 tentativi falliti per account): scelta voluta contro il brute force su un singolo account. AGGIORNAMENTO (login GitHub): il codice del login con password e il suo rate limit sono stati rimossi; i contatori atomici sono in api/app/ratelimit.py e limitano ora i passaggi /auth/github/* per IP (rl:oauth:ip:*). Il rilevamento dell'IP reale via TRUSTED_PROXY_IPS resta valido.
- **Fix commit:** ec231ec (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

### SEC-014 · Info · Una richiesta di ritorno da GitHub con state non ASCII provoca un errore 500
- **Where:** api/app/auth_routes.py:150 (github_callback)
- **Category:** A10:2025 · CWE-248 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** hmac.compare_digest tra due str solleva TypeError se contengono caratteri non ASCII (verificato con Python). Il parametro state della query o il cookie possono contenerne: la rotta risponde 500 invece di 400.
- **Impact:** Solo una pagina di errore per chi segue un link costruito apposta; nessun accesso né esposizione di dati.
- **How to fix:** Confrontare i byte (state.encode() e cookie_state.encode()), oppure rifiutare con 400 gli state che non sono ASCII.
- **Root cause (dichiarata):** hmac.compare_digest su str con caratteri non ASCII (state dalla query o dal cookie, controllati dal client) solleva TypeError.
- **Fix:** Il confronto avviene sui byte (_same_state in auth_routes.py, utf-8 con surrogatepass): uno state non ASCII dà 400 come qualunque altro non valido. Test parametrizzato in api/tests/test_auth_routes.py (query e cookie; solo in CI: fastapi assente in locale).
- **Fix commit:** 7aa57f2 (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R2

## Accepted risks (with expiry dates)

Nessuno.

## False positives

Nessuno.

## Verified (closed)

SEC-001 · High · Una sola credenziale Redis condivisa da tutti i servizi, compresi quelli che toccano codice non fidato; Redis contiene anche le sessioni · verified R2
SEC-002 · Medium · Nessun limite effettivo sul disco dei clone; workspace orfani se un servizio si ferma a metà job · verified R2
SEC-004 · Medium · Nessun tetto alla dimensione complessiva del body delle richieste POST, esposte senza autenticazione · verified R2
SEC-006 · Low · Il fetcher ha accesso a internet senza filtri di destinazione · verified R2
SEC-009 · Low · Lo stesso container worker serve tutti gli utenti, con /tmp persistente tra un job e l'altro · verified R2
SEC-010 · Low · Un solo utente può occupare a lungo l'unico worker; nessun limite di CPU e nessun tetto alla coda · verified R2
SEC-012 · Info · Al logout il cookie __Host-session viene cancellato senza l'attributo Secure · verified R2

## Triage dismissals (for human review)

Nessuno (nessuno scanner eseguito).
