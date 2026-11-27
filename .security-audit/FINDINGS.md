# Security findings: CodeCheck

Last run R1 · commit a2beb85 · 2026-11-27 · Gate: FAILED · Coverage: Reduced (nessuno scanner disponibile: segreti, codice, dipendenze, infrastruttura e CI coperti solo dalla revisione manuale)

|            | Critical | High | Medium | Low | Info |
|------------|----------|------|--------|-----|------|
| Open | 0 | 0 | 0 | 4 | 1 |
| Fixed, awaiting verify | 0 | 1 | 3 | 3 | 1 |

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

### SEC-001 · High · Una sola credenziale Redis condivisa da tutti i servizi, compresi quelli che toccano codice non fidato; Redis contiene anche le sessioni
- **Where:** docker-compose.yml:49 (services.worker.environment.REDIS_PASSWORD), docker-compose.yml:35 (services.fetcher.environment.REDIS_PASSWORD), docker-compose.yml:64 (services.redis.command.requirepass), api/app/sessions.py:18 (create_session)
- **Category:** A06:2025 · CWE-653 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** worker e fetcher ricevono la stessa REDIS_PASSWORD dell'API (docker-compose.yml, ambiente di ciascun servizio). Redis ha un solo utente (--requirepass, nessuna ACL) e contiene le sessioni (session:<sha256> con uid, email, csrf: sessions.py:18), le code e i risultati di tutti gli utenti. Il worker lancia Semgrep e cppcheck su codice non fidato: l'ambiente passato al sottoprocesso è filtrato (scanner.py:104-109), ma un analizzatore compromesso gira con lo stesso utente del processo padre, quindi può leggere /proc/<padre>/environ o aprire direttamente una connessione alla rete backend, dove Redis è raggiungibile. Il fetcher ha in più accesso a internet. Il rischio dipende da una vulnerabilità negli analizzatori o in git: il codice dell'app non ne contiene una.
- **Impact:** Chi prende il controllo di un analizzatore può scrivere una sessione valida per qualunque utente (account takeover), leggere e cancellare le analisi di tutti, alterare le code e, dal fetcher, far uscire i dati verso internet.
- **How to fix:** Dare a ogni servizio un utente Redis con ACL minime (worker: solo BLPOP analysis:scan, RPUSH analysis:cleanup, HSET/SET su analysis:*; fetcher: solo le sue code e HSET analysis:*; API: tutto). Ancora meglio, tenere le sessioni e i contatori di rate limit in un'istanza Redis separata che worker e fetcher non raggiungono. Passare le password come Docker secrets, non come variabili d'ambiente. Far girare Semgrep/cppcheck con un utente diverso dal processo Python che ha le credenziali.
- **Root cause (dichiarata):** Redis ha un solo utente e una sola password: worker e fetcher, che trattano codice non fidato, hanno gli stessi permessi dell'API e quindi possono scrivere le sessioni (session:*).
- **Fix:** Redis parte da infra/redis/entrypoint.sh, che genera le ACL (solo hash delle password): utente default disabilitato e tre utenti api, fetcher, worker, ciascuno con password e permessi propri. Worker e fetcher sono in sola scrittura sui dati delle analisi e non vedono sessioni, rate limit ed elenchi utente. Test aggiunti: infra/redis/test_acl.sh (38 controlli, passati in locale su Redis 7.0.15 e verificato che falliscano se al worker si ridà accesso alle sessioni), infra/redis/test_client.py e job CI redis-acl su redis:7.4-alpine con i vincoli di produzione (questi due non ancora eseguiti). Limite residuo: un servizio compromesso può ancora sovrascrivere i risultati di un'analisi, non leggerli; Semgrep resta con lo stesso utente del processo Python del worker.
- **Fix commit:** 555162e (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1
- **Compliance:** Dati personali (GDPR, se in UE) (da verificare con il responsabile)

### SEC-002 · Medium · Nessun limite effettivo sul disco dei clone; workspace orfani se un servizio si ferma a metà job
- **Where:** fetcher/fetcher_app/git_ops.py:102 (clone), fetcher/fetcher_app/git_ops.py:18, worker/worker_app/main.py:60 (process), docker-compose.yml:76 (volumes.workspaces)
- **Category:** A06:2025 · CWE-770 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** I limiti di dimensione (200 MB, 50.000 file) sono controllati da sanitize_tree() dopo che il clone è finito (git_ops.py:102 e :63): durante i 120 secondi del clone non c'è nessun tetto sui byte scritti sul volume workspaces. La pulizia è richiesta dal worker nel blocco finally (main.py:60) e fatta dal fetcher: se il worker o il fetcher vengono terminati (OOM, riavvio) a metà job, la directory resta. SECURITY.md riconosce entrambe le lacune.
- **Impact:** Un utente autenticato (fino a 10 analisi/ora) può riempire il disco dell'host con repository enormi, bloccando anche API e database utenti, che usano lo stesso disco. Le directory orfane si accumulano e conservano codice di terzi oltre il tempo previsto.
- **How to fix:** Montare workspaces su un volume con quota (driver tmpfs con size=, o filesystem con project quota). Controllare la dimensione mentre git gira (Popen + polling della directory, kill oltre il limite) e usare --filter=blob:limit. Aggiungere una pulizia periodica nel fetcher che elimina le directory più vecchie di N minuti.
- **Fix:** Il fetcher esegue git in un gruppo di processi proprio e lo termina (con i figli) se il clone supera 400 MB o 100.000 file mentre scrive o i 120 s; prima di ogni job rifiuta se il volume workspaces supera 2 GiB o il disco ha meno di 1 GiB liberi; ogni 60 s elimina le directory di job (solo nomi UUID, senza seguire symlink) più vecchie di 2 ore, anche all'avvio. Test in fetcher/tests/test_fetcher.py, 18 passati in locale con un git finto, tra cui: clone fermato durante la scrittura, figli terminati al timeout, sweep che non tocca symlink e nomi non UUID. Limite residuo: non c'è una quota del filesystem, solo controlli applicativi (un utente autenticato può ancora occupare fino a 2 GiB per volta); per un tetto rigido serve un filesystem dedicato con quota. Non verificato end-to-end con git reale e container (la CI non lo fa).
- **Fix commit:** b927c76 (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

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

### SEC-004 · Medium · Nessun tetto alla dimensione complessiva del body delle richieste POST, esposte senza autenticazione
- **Where:** api/app/main.py:57 (security_middleware), api/app/web.py:113 (login), docker-compose.yml:27 (services.api.mem_limit)
- **Category:** A02:2025 · CWE-770 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** FastAPI legge e analizza tutto il form prima di applicare max_length: Starlette limita ogni campo a 1 MB ma ammette fino a 1000 campi (verificato nei sorgenti di Starlette 1.7.0 installato qui; la versione risolta da fastapi 0.165.0 non è stata controllata), cioè circa 1 GB per richiesta. Il controllo Origin del middleware (main.py:55-58) è aggirabile da qualunque client non browser, che può impostare Origin uguale a Host. /login è raggiungibile senza sessione e l'API ha mem_limit 512m. Non esiste un limite sul Content-Length né in uvicorn né nell'app.
- **Impact:** Poche richieste grandi dall'esterno possono far terminare il container api per memoria (OOM), interrompendo il servizio per tutti.
- **How to fix:** Limitare il body a livello di reverse proxy (per esempio 16 KB sulle rotte di form) e aggiungere un middleware ASGI che rifiuta Content-Length oltre soglia e interrompe lo stream. Passare max_fields basso dove possibile. Verificare con una richiesta di prova in staging.
- **Fix:** Nuovo middleware ASGI api/app/limits.py: rifiuta con 413 i body oltre 16 KiB prima di leggere i form (Content-Length dichiarato) e interrompe quelli senza Content-Length man mano che arrivano (FastAPI può trasformare quel caso in un 400). Test in api/tests/test_limits.py: 6 passati in locale. Resta da impostare lo stesso limite sul reverse proxy (indicato in SECURITY.md).
- **Fix commit:** ec231ec (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

### SEC-006 · Low · Il fetcher ha accesso a internet senza filtri di destinazione
- **Where:** docker-compose.yml:38 (services.fetcher.networks.egress)
- **Category:** A02:2025 · CWE-284 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** La rete egress è una bridge predefinita: il fetcher può raggiungere qualunque host, compresa la LAN dell'host, altri container e l'endpoint metadata del cloud (169.254.169.254). La validazione dell'URL (host in allowlist, solo https, niente porte né credenziali) è stretta e ripetuta nel fetcher, quindi oggi non c'è un percorso SSRF noto. Il problema è la difesa in profondità se git o il fetcher venissero compromessi.
- **Impact:** Un fetcher compromesso potrebbe raggiungere servizi interni o il metadata del cloud e portare fuori dati.
- **How to fix:** Limitare l'uscita del fetcher ai soli host consentiti: regole nella catena DOCKER-USER, oppure un proxy di uscita con allowlist (github.com, gitlab.com, codeberg.org), e bloccare gli intervalli privati e 169.254.0.0/16.
- **Fix:** Il fetcher ora sta solo su reti interne: git passa da un nuovo servizio egress-proxy (solo libreria standard, immagine propria) che accetta CONNECT unicamente verso github.com, gitlab.com e codeberg.org sulla porta 443, risolve il nome da sé, rifiuta se anche un solo indirizzo non è pubblico (loopback, privati, link-local/metadata, riservati, IPv4 mappati in IPv6) e si collega all'indirizzo controllato. Limiti su header, tempi, tunnel e connessioni. 52 test in egress-proxy/tests (passati in locale; con tre mutazioni del codice i test falliscono) e uno smoke test in CI con i vincoli di produzione. Immagine aggiunta a release, deploy, Dependabot e Trivy. Limiti residui: un fetcher compromesso può ancora parlare in TLS con i tre host consentiti; la modifica a deploy.sh va reinstallata a mano sulla VM per includere il proxy nel controllo di salute. Non verificato: un clone reale attraverso il proxy dentro i container (nessuna rete né Docker in questo ambiente); provalo in staging.
- **Fix commit:** ef143fb (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

### SEC-009 · Low · Lo stesso container worker serve tutti gli utenti, con /tmp persistente tra un job e l'altro
- **Where:** worker/worker_app/main.py:80 (main), docker-compose.yml:52 (services.worker.tmpfs)
- **Category:** A06:2025 · CWE-653 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** Il worker è un processo unico a lunga durata che esegue i job in sequenza; HOME=/tmp (scanner.py) e il tmpfs vengono conservati finché il container resta attivo. Un analizzatore compromesso durante un job potrebbe lasciare file (per esempio configurazione in $HOME/.semgrep) che influenzano i job di altri utenti.
- **Impact:** Contaminazione tra utenti diversi se un singolo job riesce a eseguire codice nel worker.
- **How to fix:** Svuotare /tmp a ogni job, oppure lanciare un container effimero per job (docker run --rm con gli stessi vincoli), con rete none e solo il sorgente montato in sola lettura.
- **Fix:** Due livelli. Sempre: ogni scansione ha una directory privata con nome casuale (HOME e TMPDIR degli analizzatori) rimossa alla fine, e ogni analizzatore gira in un proprio gruppo di processi che viene ucciso a fine corsa o al timeout (prima, al timeout restavano vivi i processi figli di Semgrep); toccano solo ciò che hanno creato, quindi sono sicuri anche su un portatile. Solo nell'immagine (WORKER_ISOLATED=1): dopo ogni job il worker uccide tutti gli altri processi del suo utente, anche quelli usciti dal gruppo, e svuota /tmp; se non ci riesce esce e il container riparte pulito. Il container ha un init come PID 1. Test in worker/tests/test_scratch.py, passati sia come root sia come utente non privilegiato. ATTENZIONE: la PR #27 era stata mergiata nel branch del proxy dopo #26, quindi il fix non era in main; riportato in main con la PR #29. Limiti residui: non è l'isolamento di un container per job (la memoria del processo worker e ciò che gli analizzatori raggiungono fuori da /tmp e dai loro processi non vengono azzerati); non provato in un container reale con `init: true`, read-only e senza capability: provalo in staging con due scansioni di fila.
- **Fix commit:** 8b5f534, ac98d72 (PR #29) (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

### SEC-010 · Low · Un solo utente può occupare a lungo l'unico worker; nessun limite di CPU e nessun tetto alla coda
- **Where:** api/app/web.py:182 (create_analysis), worker/worker_app/scanner.py:17, docker-compose.yml:56 (services.worker.mem_limit)
- **Category:** A06:2025 · CWE-770 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** Il worker legge una sola coda in sequenza; un job può durare fino a 600 s (Semgrep) più 900 s (cppcheck) e un utente può accodarne 10 all'ora. Non c'è un tetto di job in coda per utente né in totale, e i servizi non hanno limite di CPU (solo memoria e PID). Il tmpfs da 512 MB conta sulla memoria del container insieme ai 1500 MB concessi a Semgrep, con mem_limit 2g.
- **Impact:** Gli altri utenti restano in attesa per ore e un job pesante può far terminare il worker per memoria. Solo disponibilità, serve un account valido.
- **How to fix:** Limitare i job attivi per utente e la lunghezza della coda, aggiungere cpus: ai servizi e riportare il tmpfs e --max-memory dentro mem_limit.
- **Fix:** Ogni utente può avere al massimo 2 analisi in coda o in esecuzione (quelle ferme da oltre un'ora non contano, per non bloccare chi ha un job rimasto a metà); le nuove richieste sono rifiutate con 503 quando 20 job attendono già il fetcher o il worker, e un rifiuto non consuma il budget orario. Aggiunti limiti di CPU ai servizi e tmpfs del worker ridotto a 256m, così Semgrep (1500 MB) e lo spazio temporaneo stanno nei 2g. ACL: api con +llen (test_acl.sh passato in locale). Test in api/tests/test_api.py non eseguiti in locale (mancano fastapi e fakeredis): li esegue la CI. Limiti residui: il controllo non è atomico (sotto raffica può passare qualche job in più); la coda resta FIFO con un solo worker, quindi 20 job pesanti possono ancora far attendere a lungo; i limiti sono per utente, non per IP (serve con l'accesso anonimo); i limiti di CPU e il tmpfs ridotto non sono stati provati con scansioni reali.
- **Fix commit:** 00991d7 (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

### SEC-012 · Info · Al logout il cookie __Host-session viene cancellato senza l'attributo Secure
- **Where:** api/app/web.py:155 (logout)
- **Category:** A07:2025 · CWE-613 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** I browser rifiutano un Set-Cookie con prefisso __Host- privo di Secure: la cancellazione può non avvenire e il cookie resta nel browser fino alla scadenza. La sessione lato server viene distrutta comunque (destroy_session), quindi il cookie residuo non dà accesso.
- **Impact:** Nessun accesso non autorizzato; solo un cookie inutile che resta nel browser.
- **How to fix:** Passare secure=True, httponly=True, samesite="lax" a delete_cookie (in produzione).
- **Fix:** Corretto di passaggio nella migrazione al login GitHub: il cookie di sessione e quello dello stato OAuth si cancellano con l'helper clear_cookie, con gli stessi attributi usati per crearli (Secure, HttpOnly, SameSite, prefisso __Host-). Test in api/tests/test_auth_routes.py (solo in CI).
- **Fix commit:** 963fe97 (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R1

## Accepted risks (with expiry dates)

Nessuno.

## False positives

Nessuno.

## Verified (closed)

Nessuno.

## Triage dismissals (for human review)

Nessuno (nessuno scanner eseguito).
