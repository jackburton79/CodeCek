# Rapporto di verifica di sicurezza: CodeCek

**Sign-off confermato il 2026-11-29 dal Product Owner (jackburton79), al commit 1a3c403, con copertura ridotta.**

- **Commit:** 1a3c403 (origin/main) · **Data:** 2026-11-29 · **Run:** R8, verify completa per revisione manuale
- **Eseguita da:** Claude Sonnet 5.5 (claude-sonnet-5-5), via Claude Code
- **Approvatore:** Product Owner, jackburton79 (conferma data in chat il 2026-11-29)
- **Perimetro:** api/, fetcher/, worker/, token-broker/, infra/, deploy/, docker-compose, .github/, regole Semgrep. Fuori perimetro: worker/rule-samples/, tests/.
- **Esposizione e dati:** servizio su internet, accesso con GitHub su invito; tratta codice sorgente (anche privato di terzi, con la GitHub App), id e login GitHub, risultati delle analisi.

## Esito

**Gate: superato sul perimetro e sui controlli indicati, al commit 1a3c403.** Non ci sono finding Critical o High aperti e tutti i Medium sono Verified. Questo non significa che l'applicazione sia sicura: significa che i controlli elencati non hanno trovato altro bloccante.

| | Critical | High | Medium | Low | Info |
|---|---|---|---|---|---|
| Aperti | 0 | 0 | 0 | 9 | 7 |
| Verified | 0 | 1 | 5 | 5 | 2 |

## Copertura (Reduced)

- Nessuno scanner eseguito dall'auditor (rete spenta): solo `ruff` (nessun rilievo) e i test di deploy e backup. Segreti, codice, dipendenze, infrastruttura e CI sono coperti dalla **revisione manuale**.
- La CI su main (test, secrets/gitleaks, redis-acl, compose-config, deploy-script, build e scansione immagini con Trivy) è verde sul commit; l'auditor ha letto gli esiti, non rieseguito gli strumenti.
- **Non verificato:** flusso reale con GitHub e CI, comportamento di Bandit con un `.bandit` nel repository (SEC-028), dipendenze nuove (bandit 1.9.4, semgrep 1.187.0) con uno scanner dedicato.

## Finding aperti (non bloccano il gate)

| ID | Severità | Titolo |
|---|---|---|
| SEC-005 | Low | Nessun log di sicurezza applicativo (login falliti, blocchi per rate limit, rifiuti CSRF) |
| SEC-007 | Low | Immagini base e dipendenze non fissate per digest/hash; la CI controlla requirements.txt, non l'immagine che va in produzione |
| SEC-008 | Low | Le GitHub Actions sono richiamate per tag e non per commit SHA |
| SEC-013 | Low | L'API ha uscita non filtrata verso internet attraverso la rete edge |
| SEC-015 | Low | Gli amministratori (ADMIN_LOGINS) e gli inviti possono essere indicati per login GitHub, che può essere riassegnato |
| SEC-017 | Low | Il registro eventi mescola le azioni degli amministratori con eventi che qualunque account GitHub può generare, ed è potato per numero di righe |
| SEC-026 | Low | Aggiungere un membro per login può scegliere l'account sbagliato se due account hanno lo stesso login memorizzato |
| SEC-027 | Low | I token di upload della CI restano validi quando chi li ha creati viene bloccato o lascia il progetto |
| SEC-028 | Low | Il repository analizzato può escludere il proprio codice dall'analisi con i suoi file di configurazione e i commenti di soppressione (Semgrep, Bandit) |
| SEC-011 | Info | Il .dockerignore nella radice non si applica ai contesti di build ./api, ./worker, ./fetcher |
| SEC-018 | Info | Il rifiuto immediato per un repository privato con l'App installata rivela a un utente invitato che quel repository esiste |
| SEC-019 | Info | L'accesso ai repository privati è controllato con il login GitHub della sessione, non con l'id dell'account |
| SEC-020 | Info | Gli URL dei repository privati restano nel registro eventi (30 giorni) e i risultati nello storico senza scadenza, anche nei backup |
| SEC-024 | Info | I link ai sorgenti delle scansioni da CI usano il commit dichiarato dalla CI, non verificato |
| SEC-025 | Info | Un progetto alimentato solo da CI non è marcato privato: i membri vedono i risultati senza avere accesso al repository su GitHub |
| SEC-029 | Info | Input non validato in due rotte nuove: cifre Unicode in 'seq' del form di esclusione danno un errore 500; 'cwe' e 'tool' entrano nell'export Markdown fuori da un code span |

## Finding chiusi (Verified)

| SEC-001 | High | Una sola credenziale Redis condivisa da tutti i servizi, compresi quelli che toccano codice non fidato; Redis contiene anche le sessioni |
| SEC-002 | Medium | Nessun limite effettivo sul disco dei clone; workspace orfani se un servizio si ferma a metà job |
| SEC-003 | Medium | Il limite di tentativi di login per IP usa l'IP del reverse proxy: 20 richieste bloccano il login a tutti |
| SEC-004 | Medium | Nessun tetto alla dimensione complessiva del body delle richieste POST, esposte senza autenticazione |
| SEC-016 | Medium | La chiave privata della GitHub App sta nel container API, quello esposto a internet: chi lo compromette legge tutti i repository privati su cui l'App è installata |
| SEC-021 | Medium | Un archivio caricato dalla CI può far esaurire la memoria del fetcher (header tar GNU/PAX senza limite) e fermare le scansioni di tutti |
| SEC-006 | Low | Il fetcher ha accesso a internet senza filtri di destinazione |
| SEC-009 | Low | Lo stesso container worker serve tutti gli utenti, con /tmp persistente tra un job e l'altro |
| SEC-010 | Low | Un solo utente può occupare a lungo l'unico worker; nessun limite di CPU e nessun tetto alla coda |
| SEC-022 | Low | I limiti sulle scansioni da CI sono per token, non per utente: chi crea più token aggira l'equità e il budget orario |
| SEC-023 | Low | Upload interrotti o lenti: file temporanei che restano fino a 2 ore, nessun tetto allo spazio del volume uploads e nessun timeout complessivo |
| SEC-012 | Info | Al logout il cookie __Host-session viene cancellato senza l'attributo Secure |
| SEC-014 | Info | Una richiesta di ritorno da GitHub con state non ASCII provoca un errore 500 |

## Raccomandazioni

1. Eseguire una verify con scanner reali (Semgrep sul codice dell'applicazione, Trivy/Checkov su compose e Dockerfile, pip-audit) e un test del flusso reale con GitHub e CI; poi aggiornare questo rapporto.
2. Correggere SEC-028 (un repository analizzato non deve poter spegnere Semgrep e Bandit) e SEC-027 (token di upload dopo blocco o uscita di un membro), i due Low che toccano la fiducia nei risultati e nell'accesso.
3. Rieseguire l'audit dopo modifiche significative; tenere la CI con gli scanner attivi.
4. Un test di penetrazione prima di aprire il servizio a utenti esterni, dato che tratta codice di terzi.

## Approvazione

jackburton79, Product Owner, ha confermato in chat il 2026-11-29: "Confermo il sign-off di R8 al commit 1a3c403, con copertura ridotta". Nome come dichiarato; la conferma non è verificata da un sistema esterno.
