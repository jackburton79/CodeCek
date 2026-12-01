# Security findings: CodeCheck

Last run R8 (full verify, revisione manuale) · commit 1a3c403 · 2026-11-29 · Gate: PASSED · Sign-off: jackburton79 (Product Owner), 2026-11-29, copertura ridotta · Coverage: Reduced

|            | Critical | High | Medium | Low | Info |
|------------|----------|------|--------|-----|------|
| Open | 0 | 0 | 0 | 8 | 7 |
| Fixed, awaiting verify | 0 | 0 | 0 | 1 | 0 |
| Verified | 0 | 1 | 5 | 5 | 2 |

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

### SEC-028 · Low · Il repository analizzato può escludere il proprio codice dall'analisi con i suoi file di configurazione e i commenti di soppressione (Semgrep, Bandit)
- **Where:** worker/worker_app/scanner.py:103 (run_semgrep); worker/worker_app/scanner.py:293 (run_bandit)
- **Category:** A06:2025 · CWE-693 · Confidence: Likely
- **Found by:** AI review
- **What's wrong:** run_semgrep non passa --disable-nosem né ignora .semgrepignore: un '# nosemgrep' nel codice analizzato spegne la regola su quella riga e un .semgrepignore nella radice esclude interi file. run_bandit passa -c, --ignore-nosec e usa un config proprio, ma non passa --ini: Bandit cerca da solo un file .bandit dentro la cartella analizzata e ne usa skips/exclude (da verificare sulla versione 1.9.4: Bandit non è installabile qui). Gitleaks invece è già blindato (--ignore-gitleaks-allow, --gitleaks-ignore-path vuoto) e il commento in scanner.py (riga 253) dichiara che un repository non deve poter spegnere lo scanner: la protezione è incompleta.
- **Impact:** Chi controlla il repository (un repo di terzi analizzato da un utente invitato, o un contributore) può far risultare pulito codice che non lo è. Il proprietario del repository può comunque ignorare i risultati; il rischio è per chi legge l'esito senza essere l'autore del codice.
- **How to fix:** Semgrep: aggiungere --disable-nosem e non leggere .semgrepignore (--x-ignore-semgrepignore-files, da verificare per versione) oppure passare un --exclude controllato da noi; Bandit: passare --ini con un file vuoto nostro (o -c e controllare che .bandit non venga letto). Aggiungere nei test del worker un repository con '# nosemgrep', .semgrepignore e .bandit che deve produrre comunque i risultati.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R8

### SEC-029 · Info · Input non validato in due rotte nuove: cifre Unicode in 'seq' del form di esclusione danno un errore 500; 'cwe' e 'tool' entrano nell'export Markdown fuori da un code span
- **Where:** api/app/ignore_routes.py:48 (_target); api/app/export.py:58 (_line)
- **Category:** A10:2025 · CWE-20 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** _target usa seq.isdigit() e poi int(seq): str.isdigit() è vero anche per '²' e simili, int('²') solleva ValueError e la pagina risponde 500 (verificato in locale con Python). Serve la sessione del proprietario del progetto. In export._line i campi 'tool' e 'cwe' sono scritti come testo semplice tra parentesi, mentre rule, file e messaggio sono in un code span; oggi i valori vengono dai nostri normalizzatori e dalle nostre regole, non dal repository, quindi non è sfruttabile.
- **Impact:** Solo un errore 500 per un utente già autorizzato, e un'incoerenza che un cambiamento futuro del worker potrebbe rendere un problema di Markdown nel file esportato.
- **How to fix:** Usare seq.isascii() and seq.isdigit() (o try/except ValueError su int) e mettere tool e cwe nel code span dell'export.
- **Owner:** n/d · **Ticket:** n/d · **First seen:** R8

## Fixed, awaiting verification

### SEC-027 · Low · I token di upload della CI restano validi quando chi li ha creati viene bloccato o lascia il progetto
- **Where:** api/app/uploads.py:140 (authenticate)
- **Category:** A01:2025 · CWE-613 · Confidence: Confirmed
- **Found by:** AI review
- **What's wrong:** authenticate() accetta un token se l'hash c'è e non è revocato, senza controllare che l'account che lo ha creato (created_by) sia ancora attivo né che sia ancora membro del progetto. Bloccare un account (manage block, pagina admin) chiude le sessioni ma non tocca i suoi token; lo stesso vale per la rimozione dal progetto o l'uscita (leave). Dopo la correzione di SEC-022 le scansioni di quel token contano pure contro i limiti dell'account bloccato. Verificato leggendo uploads.py, ci.py, projects.py e db.py: nessun codice revoca i token in questi casi.
- **Impact:** Un account bloccato per abuso, o un ex membro, può continuare a far partire scansioni (con le sue quote) finché un owner non revoca i token a mano; chi non sa che esistono non lo fa.
- **How to fix:** In authenticate() rifiutare se l'account creatore è bloccato o non è più membro (con ruolo almeno scanner) del progetto; oppure revocare i suoi token in blocco quando viene bloccato, rimosso o esce. Mostrare agli owner chi ha creato ogni token.
- **Fix:** authenticate() e is_active() (uploads.py) rifiutano il token se chi lo ha creato è bloccato o non è più owner/scanner del progetto (rimosso, uscito, retrocesso a viewer): una sola condizione SQL condivisa, stessa risposta 401 di un token sconosciuto. Test aggiunti in api/tests/test_ci_uploads.py (5); la condizione SQL è provata in isolamento su sqlite, ma la suite dell'API non è stata eseguita nell'ambiente di lavoro (mancano fakeredis e fastapi): da eseguire in CI/locale.
- **Fix commit:** 78b63be (in attesa di verifica con security-verify)
- **Owner:** jackburton79 · **Ticket:** n/d · **First seen:** R6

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
SEC-016 · Medium · La chiave privata della GitHub App sta nel container API, quello esposto a internet: chi lo compromette legge tutti i repository privati su cui l'App è installata · verified R7
SEC-021 · Medium · Un archivio caricato dalla CI può far esaurire la memoria del fetcher (header tar GNU/PAX senza limite) e fermare le scansioni di tutti · verified R7
SEC-022 · Low · I limiti sulle scansioni da CI sono per token, non per utente: chi crea più token aggira l'equità e il budget orario · verified R7
SEC-023 · Low · Upload interrotti o lenti: file temporanei che restano fino a 2 ore, nessun tetto allo spazio del volume uploads e nessun timeout complessivo · verified R7

## Triage dismissals (for human review)

Nessuno (nessuno scanner eseguito).
