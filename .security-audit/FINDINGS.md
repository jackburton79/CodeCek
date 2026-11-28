# Security findings: CodeCheck

Last run R6 (audit, delta since R5) · commit c69680a · 2026-11-28 · Gate: FAILED · Coverage: Reduced (nessuno scanner disponibile: segreti, codice, dipendenze, infrastruttura e CI coperti solo dalla revisione manuale)

|            | Critical | High | Medium | Low | Info |
|------------|----------|------|--------|-----|------|
| Open | 0 | 0 | 0 | 8 | 6 |
| Fixed, awaiting verify | 0 | 0 | 2 | 2 | 0 |
| Verified | 0 | 1 | 3 | 3 | 2 |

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
- **Where:** api/Dockerfile:3 (FROM.builder), worker/Dockerfile:2 (FROM.builder), fetcher/Dockerfile:2 (FROM.builder), docker-compose.yml:60 (services.redis.image), .github/workflows/ci.yml:29 (jobs.test.pip-audit), worker/Dockerfile:25 (FROM.gitleaks)
- **Category:** A03:2025 · CWE-1104 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** I tre Dockerfile hanno il TODO di fissare il digest dell'immagine; anche redis:7.4-alpine è solo per tag. pip installa da requirements.txt senza --require-hashes. Il worker sovrascrive mcp con mcp==1.30.0 dopo l'installazione (worker/Dockerfile:9), ma la CI esegue pip-audit sul file requirements.txt (ci.yml:29), che non contiene quella correzione: il risultato dell'audit può non coincidere con ciò che gira davvero. Trivy sulle immagini copre in parte la lacuna. Non ho potuto controllare gli advisory delle dipendenze (nessuno scanner disponibile, rete spenta): i pacchetti sono tutti con versione fissata. La scelta di lasciare gli advisory transitivi di Semgrep non ignorati nel pip-audit del worker resta da riesaminare prima dell'esposizione. R4: la nuova immagine del worker compila gitleaks dal sorgente: clona il tag v8.30.1 (un tag è mobile, non un commit) e fa 'go get' di tre moduli e 'go mod tidy' a ogni build, quindi ciò che entra nell'immagine dipende da rete e registry al momento della build; go.sum verifica solo i moduli già noti. Trivy sull'immagine copre in parte il rischio.
- **Impact:** Un tag spostato o un pacchetto sostituito sul registry cambia ciò che viene eseguito senza che il repository cambi; l'audit può dare un esito non rappresentativo dell'immagine rilasciata.
- **How to fix:** Fissare le immagini per digest (Dependabot le aggiorna) e le dipendenze con --require-hashes (pip-compile --generate-hashes). Eseguire pip-audit sull'ambiente installato nell'immagine (pip freeze dal container) oltre che su requirements.txt. Per gitleaks: clonare per commit SHA (git checkout <sha>) e committare go.mod/go.sum già aggiornati invece di eseguire 'go get' e 'go mod tidy' nella build.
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

### SEC-015 · Low · Gli amministratori (ADMIN_LOGINS) e gli inviti possono essere indicati per login GitHub, che può essere riassegnato
- **Where:** api/app/db.py:38 (is_admin)
- **Category:** A01:2025 · CWE-639 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** is_admin e access_allowed accettano un login come identificativo (ADMIN_LOGINS=nome). Un login GitHub non è permanente: se l'amministratore rinomina o cancella l'account, chiunque lo registri poi accede come amministratore (e lo stesso vale per un invito per login non ancora consumato). L'id numerico è supportato ma non è l'unica forma accettata, e non l'ho trovato imposto né segnalato nella documentazione.
- **Impact:** Chi riprende il login di un amministratore ottiene la pagina /admin: può invitare account e bloccare o revocare gli altri. Non vede analisi o codice di altri utenti. Serve che l'amministratore abbandoni il login.
- **How to fix:** Documentare e preferire gli id numerici in ADMIN_LOGINS; meglio, rifiutare i login nelle voci di amministratore (solo id) oppure registrare l'id al primo accesso e ignorare il login da quel momento. Per gli inviti per login, consumarli al primo accesso (già fatto) e mostrarne la scadenza.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R3

### SEC-017 · Low · Il registro eventi mescola le azioni degli amministratori con eventi che qualunque account GitHub può generare, ed è potato per numero di righe
- **Where:** api/app/events.py:24 (_prune), api/app/auth_routes.py:172 (github_callback)
- **Category:** A09:2025 · CWE-779 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Ogni accesso con GitHub di un account non invitato scrive un evento 'login_denied' (auth_routes), e ogni eccezione non gestita un 'server_error'. Il registro tiene al massimo 10.000 righe e 30 giorni (events.py): oltre il tetto vengono cancellate le più vecchie, comprese le azioni 'admin.*' (inviti, blocchi). Il limite di 60 passi OAuth ogni 10 minuti per IP rallenta ma non impedisce di riempire il registro da più indirizzi o più giorni. La documentazione del modulo afferma che il traffico anonimo non può riempire il registro: vale per le richieste senza accesso a GitHub, non per chi ha un account.
- **Impact:** Un attaccante con un account GitHub qualsiasi può spingere fuori dal registro le tracce delle azioni amministrative recenti, cioè rendere meno utile l'audit dopo un incidente.
- **How to fix:** Dare al registro amministrativo una conservazione propria (le righe 'admin.*' non si potano per numero, solo per età) e limitare gli eventi che un account non fidato può causare (un solo 'login_denied' per login nell'ora, contatore invece di riga). Valutare anche l'invio dei log fuori dal container (vedi SEC-005).
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R4

### SEC-018 · Info · Il rifiuto immediato per un repository privato con l'App installata rivela a un utente invitato che quel repository esiste
- **Where:** api/app/web.py:134 (_private_token)
- **Category:** A01:2025 · CWE-204 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Se l'App è installata sul repository e questo è privato, un utente senza accesso riceve subito 'Repository not found, or your GitHub account cannot read it' (404). Se l'App non è installata, o il repository non esiste, l'analisi viene creata e fallisce dopo, al clone. La differenza di comportamento permette a un utente invitato di scoprire se un repository privato esiste ed è coperto dall'App, provando URL.
- **Impact:** Fuga del solo nome di repository privati con l'App installata, a utenti già invitati; il limite di 10 scansioni all'ora rallenta l'enumerazione.
- **How to fix:** Uniformare: per i repository privati senza accesso creare comunque l'analisi e farla fallire con lo stesso messaggio del repository inesistente (senza consumare chiamate a GitHub), oppure rifiutare allo stesso modo anche quando l'App non è installata.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R4

### SEC-019 · Info · L'accesso ai repository privati è controllato con il login GitHub della sessione, non con l'id dell'account
- **Where:** api/app/github_app.py:206 (private_repo_token)
- **Category:** A01:2025 · CWE-639 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** private_repo_token chiede a GitHub i permessi di /collaborators/{login}, con il login salvato nella sessione (fino a 8 ore). Un login GitHub può essere liberato e riassegnato. Se un utente invitato rinomina il proprio account e un secondo account (di un complice) prende il vecchio login, la sessione ancora aperta supera il controllo con i permessi del complice. Serve la collusione di due titolari di account; l'identità interna usa invece l'id numerico.
- **Impact:** Un utente invitato può far scansionare il repository privato che legge un complice, senza averne diritto con il proprio account. Solo con collusione; il complice avrebbe potuto comunque condividere i risultati.
- **How to fix:** Prima del controllo risolvere l'id numerico in login attuale (GET /user/{id}) e rifiutare se non coincide con quello in sessione, oppure verificare il permesso con un percorso basato sull'id.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R4

### SEC-020 · Info · Gli URL dei repository privati restano nel registro eventi (30 giorni) e i risultati nello storico senza scadenza, anche nei backup
- **Where:** api/app/web.py:130 (submit_analysis), api/app/history.py:31 (MAX_SCANS_PER_PROJECT)
- **Category:** A02:2025 · CWE-532 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** submit_analysis scrive in events l'URL del repository per ogni scansione, anche privata, e la pagina /admin/log lo mostra agli amministratori per 30 giorni. Lo storico (SQLite) conserva risultati e commit fino a 100 scansioni per progetto senza scadenza temporale; l'utente può cancellarli uno a uno. I comandi di backup della guida copiano il database intero. I risultati non contengono codice sorgente né valori dei segreti (gitleaks è eseguito con --redact e il valore non è letto), ma contengono nomi di repository, percorsi di file e regole.
- **Impact:** I nomi dei repository privati e cosa vi è stato trovato restano a disposizione degli amministratori e dei backup oltre il necessario.
- **How to fix:** Non scrivere l'URL dei repository privati nel registro eventi (usare l'id del progetto), prevedere una scadenza configurabile dello storico e dichiarare retention e finalità. Cifrare i backup (già consigliato nella guida).
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R4
- **Compliance:** Dati personali (GDPR, se in UE): definire retention e informativa (da verificare con il responsabile) (da verificare con il responsabile)

### SEC-024 · Info · I link ai sorgenti delle scansioni da CI usano il commit dichiarato dalla CI, non verificato
- **Where:** api/app/store.py:42 (source_url)
- **Category:** A08:2025 · CWE-345 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** source_url() costruisce il link alla riga del risultato all'host del repository con lo SHA del commit; la docstring dice che è letto dal fetcher, ma per le scansioni da CI (source=ci) è l'header X-Commit inviato dal chiamante, validato solo nella forma. Chi ha il token può fare puntare i link a un commit diverso dal codice scansionato. L'interfaccia scrive '(reported)' e 'from CI' ma il link ai file è presentato come per le altre scansioni.
- **Impact:** Link fuorvianti nei risultati; nessun accesso a dati. Il rischio è di fiducia, non di riservatezza.
- **How to fix:** Per source=ci non generare i link ai sorgenti (o mostrarli con un'etichetta esplicita) e correggere la docstring.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R5

### SEC-025 · Info · Un progetto alimentato solo da CI non è marcato privato: i membri vedono i risultati senza avere accesso al repository su GitHub
- **Where:** api/app/ci.py:87 (_queue)
- **Category:** A01:2025 · CWE-863 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** La protezione dei repository privati (ogni membro deve poter leggere il repository su GitHub) scatta solo se il progetto ha private=1, che è impostato quando una scansione dal sito ottiene un token dell'App. Un progetto che riceve solo upload da CI (per esempio per un repository privato su Codeberg o su GitHub senza l'App) non è mai marcato privato: l'owner decide chi aggiungere, ma Code Check non verifica che i membri abbiano diritto di leggere il codice.
- **Impact:** Elenco di debolezze di un repository privato visibile a chi l'owner ha aggiunto, anche se non ha accesso al repository. Scelta dell'owner, ma non c'è un modo di imporre il vincolo.
- **How to fix:** Dare all'owner un'opzione esplicita 'progetto privato' (solo owner e membri scelti, nessun controllo su GitHub) e dichiarare nella documentazione che per le scansioni da CI l'accesso ai risultati dipende solo dall'elenco dei membri.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R5

### SEC-026 · Low · Aggiungere un membro per login può scegliere l'account sbagliato se due account hanno lo stesso login memorizzato
- **Where:** api/app/membership.py:216 (add)
- **Category:** A01:2025 · CWE-639 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** add() cerca l'account per login in accounts, dove login non è univoco e si aggiorna solo al successivo accesso di quell'account. Se un utente rinomina il proprio account GitHub e qualcun altro riprende il vecchio login ed entra, restano due righe con lo stesso login; la query usa fetchone senza ordinamento e restituisce in pratica la più vecchia, cioè l'ex titolare. L'owner pensa di aggiungere il nuovo titolare e dà accesso al progetto all'altro account. Per i repository privati il controllo su GitHub con il login della sessione resta, quindi il danno è limitato ai progetti pubblici o da CI.
- **Impact:** Un account non voluto vede lo storico dei risultati di un progetto.
- **How to fix:** Se la ricerca per login trova più account, rifiutare e chiedere l'id numerico (come per gli inviti), oppure preferire l'accesso più recente (last_login_at); mostrare all'owner l'id dell'account scelto.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R5

### SEC-027 · Low · I token di upload della CI restano validi quando chi li ha creati viene bloccato o lascia il progetto
- **Where:** api/app/uploads.py:140 (authenticate)
- **Category:** A01:2025 · CWE-613 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** authenticate() accetta un token se l'hash c'è e non è revocato, senza controllare che l'account che lo ha creato (created_by) sia ancora attivo né che sia ancora membro del progetto. Bloccare un account (manage block, pagina admin) chiude le sessioni ma non tocca i suoi token; lo stesso vale per la rimozione dal progetto o l'uscita (leave). Dopo la correzione di SEC-022 le scansioni di quel token contano pure contro i limiti dell'account bloccato. Verificato leggendo uploads.py, ci.py, projects.py e db.py: nessun codice revoca i token in questi casi.
- **Impact:** Un account bloccato per abuso, o un ex membro, può continuare a far partire scansioni (con le sue quote) finché un owner non revoca i token a mano; chi non sa che esistono non lo fa.
- **How to fix:** In authenticate() rifiutare se l'account creatore è bloccato o non è più membro (con ruolo almeno scanner) del progetto; oppure revocare i suoi token in blocco quando viene bloccato, rimosso o esce. Mostrare agli owner chi ha creato ogni token.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R6

## Fixed, awaiting verification

### SEC-022 · Low · I limiti sulle scansioni da CI sono per token, non per utente: chi crea più token aggira l'equità e il budget orario
- **Where:** api/app/ci.py:47 (_check), api/app/uploads.py:44 (MAX_TOKENS_PER_PROJECT)
- **Category:** A06:2025 · CWE-770 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** Dopo il fix di SEC-010 un utente ha al massimo 2 scansioni attive e 10 all'ora. Il percorso CI usa invece come proprietario 'ci-<id token>' (owner_key) e conta attive e upload per token: 2 attive e 20 all'ora ciascuno. Ogni progetto ammette 10 token attivi e un utente può avere più progetti (uno per repository scansionato), quindi un solo utente invitato può avere centinaia di upload all'ora e riempire da solo MAX_QUEUED_TOTAL (20 in coda) e il worker, a scapito degli altri. Anche il budget orario per utente di _enqueue non si applica.
- **Impact:** Un utente invitato può occupare la coda e l'unico worker (come in SEC-010, verificato per il percorso web) e rendere il servizio lento o 503 per gli altri.
- **How to fix:** Contare attive e upload per utente che ha creato il token (created_by) o per progetto, oltre che per token; limitare i token attivi per utente e il numero di progetti con token; includere le scansioni CI nel budget orario dell'owner.
- **Root cause (dichiarata):** Le scansioni da CI risultavano avviate da 'ci-<id token>' e i limiti (scansioni in corso, upload orari) erano per token: più token e più progetti moltiplicavano le quote di un solo utente.
- **Fix:** Il proprietario di una scansione da CI è l'utente che ha creato il token (uploads.owner_key), quindi condivide con il web il limite di 2 scansioni in corso; budget orario per utente (30 upload/h su tutti i token) oltre al limite per token (20/h); tetto di 10 token attivi per utente in tutti i progetti. Test in api/tests/test_ci_uploads.py (girano in CI). Mergiato in #68.
- **Fix commit:** cc3bb7a (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R5

### SEC-023 · Low · Upload interrotti o lenti: file temporanei che restano fino a 2 ore, nessun tetto allo spazio del volume uploads e nessun timeout complessivo
- **Where:** api/app/ci.py:116 (upload), api/app/uploads.py:50 (clean)
- **Category:** A06:2025 · CWE-400 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** upload() cancella il file temporaneo per OverflowError, ValueError e OSError, ma non se il client si disconnette a metà (starlette solleva ClientDisconnect, che esce dal try): .tmp-<id> resta finché clean() non lo elimina dopo ORPHAN_SECONDS (2 ore). Il contatore di upload per token è già consumato, ma con 10 token per progetto e più progetti si arriva a molti GB; il volume uploads non ha quota e condivide il disco dell'host con il database. Non c'è un tempo massimo per la lettura del body né un controllo dello spazio libero prima di accettarlo. Non provato su un host reale.
- **Impact:** Un utente invitato può riempire il disco dell'host con upload interrotti: il database SQLite e gli altri volumi smettono di scrivere, e il servizio si ferma per tutti.
- **How to fix:** Gestire ClientDisconnect (e ogni eccezione) con un finally che elimina il temporaneo; tetto alla dimensione totale della cartella uploads (rifiuto 503 oltre soglia) e controllo dello spazio libero; timeout totale e velocità minima per il body; abbreviare ORPHAN_SECONDS per i .tmp.
- **Root cause (dichiarata):** upload() cancellava il temporaneo solo per alcuni errori (non per ClientDisconnect o annullamento), non c'era un tempo massimo per il body né un tetto allo spazio della cartella uploads.
- **Fix:** _store() elimina il temporaneo in ogni caso (finally), asyncio.timeout di 600 s (408), has_room() rifiuta con 503 oltre 1 GiB nella cartella o con meno di 2 GiB liberi, i .tmp orfani sono tolti dopo 15 minuti. Test in api/tests/test_ci_uploads.py (girano in CI); la logica di _store è stata provata in isolamento. Mergiato in #69. Non provato su un host reale.
- **Fix commit:** 200fd75 (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R5

### SEC-021 · Medium · Un archivio caricato dalla CI può far esaurire la memoria del fetcher (header tar GNU/PAX senza limite) e fermare le scansioni di tutti
- **Where:** fetcher/fetcher_app/archive.py:52 (extract)
- **Category:** A06:2025 · CWE-770 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** extract() apre l'archivio con tarfile in streaming e limita membri, file, byte scritti e tempo, ma tarfile legge per intero in memoria gli header di tipo GNU longname/longlink e PAX, la cui dimensione dichiarata non ha alcun tetto. Ho provato un archivio .tar.gz di 400 KB con un solo header longname dichiarato da 400 MiB: extract() ha raggiunto un picco di circa 1 GB di memoria prima di fallire. Il fetcher ha mem_limit 512m, quindi il kernel lo uccide. Il limite di 25 MiB sull'upload è sul file compresso: lo stesso schema comprime a ~1000:1. Il limite di tempo è controllato solo tra un membro e l'altro. Il percorso del clone con git non è interessato.
- **Impact:** Chi ha un token di upload (qualunque utente invitato può crearne uno: basta scansionare un repository per diventare owner di un progetto) può ripetere l'invio, 20 volte all'ora per token, e tenere il fetcher, unico e condiviso, in crash-loop: le scansioni di tutti gli utenti restano ferme o falliscono. Nessuna lettura di dati altrui.
- **How to fix:** Contare i byte decompressi con un lettore che interrompe oltre MAX_TOTAL_BYTES più un margine per gli header, ed eseguire l'estrazione in un processo figlio con RLIMIT_AS (per esempio 256 MiB) e timeout totale, così un MemoryError o un overrun uccide solo il figlio. In alternativa analizzare gli header con un parser proprio che rifiuta i tipi L, K, x, g oltre 64 KiB. Aggiungere un test con l'archivio descritto (dimensione dichiarata grande, archivio piccolo).
- **Root cause (dichiarata):** tarfile legge per intero in memoria gli header GNU longname/PAX e la dimensione che dichiarano non è limitata; il limite di 25 MiB era sul file compresso, quindi un archivio piccolo poteva far allocare gigabyte al fetcher (limite 512 MB).
- **Fix:** extract() esegue l'estrazione in un processo figlio (fetcher_app.unpack) con RLIMIT_AS di 320 MiB e limite di tempo di 330 s: l'allocazione fallisce con MemoryError nel figlio, che esce con codice 2 e un motivo breve; il fetcher (29 MiB nella prova) non è toccato. Provato con l'archivio di 600 MiB dichiarati: picco del figlio 290 MiB. Test in fetcher/tests/test_archive.py (archivio ostile, uscita del figlio, motivo del rifiuto). Non provato: il container reale con il suo limite di memoria; il test del fetcher che richiede redis gira solo in CI.
- **Fix commit:** c5a096a (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R5

### SEC-016 · Medium · La chiave privata della GitHub App sta nel container API, quello esposto a internet: chi lo compromette legge tutti i repository privati su cui l'App è installata
- **Where:** docker-compose.yml:43 (services.api.volumes), api/app/github_app.py:116 (app_jwt)
- **Category:** A02:2025 · CWE-522 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** L'API monta in sola lettura /run/codecheck-secrets/github-app.pem e firma con essa i JWT che chiedono a GitHub token di installazione. Chi ottiene esecuzione di codice o lettura di file nell'API (l'unico componente raggiungibile da internet) può usare la chiave, da dentro il container, per creare token con permesso Contents: read su qualunque repository in cui l'App è installata, non solo su quelli richiesti dagli utenti. L'uscita verso api.github.com è consentita proprio all'API (egress-proxy-auth), quindi il filtro di rete non lo impedisce. La chiave è letta a ogni chiamata e non è protetta da altro che dai permessi del file (mode 400, utente 10001, lo stesso del processo). Il resto è fatto bene: fetcher e worker non la vedono, il token è per un solo repository e di sola lettura.
- **Impact:** Compromesso l'API, il codice privato di chiunque abbia installato l'App (con 'Any account' anche di terzi) è leggibile fino a quando la chiave non viene revocata.
- **How to fix:** Separare chi firma da chi è esposto: un piccolo servizio interno (nessuna porta pubblicata, solo sulla rete backend, utente Redis o canale proprio) che tiene la chiave e dà all'API un token per un solo repository, dopo che l'API ha fatto il controllo dell'accesso; il servizio rifiuta ogni richiesta che non sia (owner, repo) con installazione presente e limita la frequenza. In alternativa o in aggiunta: installare l'App solo su repository scelti e 'Only on this account', ruotare la chiave a scadenza fissa e valutare l'accettazione del rischio con queste misure.
- **Root cause (dichiarata):** La chiave privata della App era montata nel container API (esposto a internet) e l'API stessa firmava i JWT: chi comprometteva l'API poteva usare la chiave per creare token su qualunque installazione.
- **Fix:** Nuovo servizio token-broker (rete internal condivisa solo con l'API, nessuna porta pubblicata, utente 10005) che solo lui monta la chiave e ha GITHUB_APP_ID: emette token di sola lettura per un solo repository, rivalida owner/repo, allowlist opzionale (GITHUB_APP_ALLOWED_OWNERS), 60 token/min, mai chiave o JWT nelle risposte. L'API non ha più chiave, id App, PyJWT né cryptography e fa solo il controllo collaboratore e la revoca. Test: token-broker/tests/test_broker.py (22) e api/tests/test_github_app.py (test_the_api_holds_no_app_key); smoke test del container in CI. Limite residuo: un'API compromessa può chiedere token al broker per i repository con l'App installata finché dura la compromissione; non può più esfiltrare né usare offline la chiave. Non verificato: flusso reale con GitHub e container in esecuzione.
- **Fix commit:** 55d0b8d (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R4
- **Compliance:** Dati personali o riservati di terzi (codice privato): da verificare con il responsabile (da verificare con il responsabile)

## Accepted risks (with expiry dates)

Nessuno.

## False positives

Nessuno.

## Verified (closed)

SEC-001 · High · Una sola credenziale Redis condivisa da tutti i servizi, compresi quelli che toccano codice non fidato; Redis contiene anche le sessioni · verified R2
SEC-002 · Medium · Nessun limite effettivo sul disco dei clone; workspace orfani se un servizio si ferma a metà job · verified R2
SEC-003 · Medium · Il limite di tentativi di login per IP usa l'IP del reverse proxy: 20 richieste bloccano il login a tutti · verified R3
SEC-004 · Medium · Nessun tetto alla dimensione complessiva del body delle richieste POST, esposte senza autenticazione · verified R2
SEC-006 · Low · Il fetcher ha accesso a internet senza filtri di destinazione · verified R2
SEC-009 · Low · Lo stesso container worker serve tutti gli utenti, con /tmp persistente tra un job e l'altro · verified R2
SEC-010 · Low · Un solo utente può occupare a lungo l'unico worker; nessun limite di CPU e nessun tetto alla coda · verified R2
SEC-012 · Info · Al logout il cookie __Host-session viene cancellato senza l'attributo Secure · verified R2
SEC-014 · Info · Una richiesta di ritorno da GitHub con state non ASCII provoca un errore 500 · verified R3

## Triage dismissals (for human review)

Nessuno (nessuno scanner eseguito).
