# Changelog — Auxilia Sentinel Backup Agent

## 0.4.1
- **Correzione "Esegui ora"**: lo sblocco della richiesta ora avviene tramite il report del backup
  (il `runRequestId` viaggia nel report "in esecuzione" e finale), quindi lo stato in console si
  riarma da solo senza bisogno di riavviare il servizio. Rimossi lo stato locale e la chiamata di
  conferma separata, meno fragili.


## 0.4.0
- **Esecuzione manuale immediata ("Esegui ora")**: l'agent rileva la richiesta nella configurazione
  (campo `runNow`), esegue subito il job ignorando la pianificazione e conferma con `run-ack`.
  La pianificazione resta invariata. Protezione anti-doppia-esecuzione con stato locale
  (`jobs/_runnow-state.json`).


## 0.3.0
- **Configurazione centralizzata dalla console**: l'agent scarica i job gestiti da
  `/v1/agent/backup/config` sul canale mTLS, scrive i job in locale con la **password SMB
  protetta DPAPI** (mai in chiaro a riposo) ed esegue quelli dovuti secondo la pianificazione.
- **Pianificatore** integrato nel servizio: `daily` (orario), `every_hours` (ogni N ore),
  `manual` (nessuna esecuzione automatica). Stato per-job in `jobs/_schedule-state.json`.
- Nuovo comando CLI `sync` per forzare la sincronizzazione della configurazione in collaudo.


## 0.2.0
- Installer **MSI grafico** (WiX v4) con interfaccia di installazione standard.
- App **Auxilia Sentinel Backup Agent Manager** (menu Start): registrazione guidata
  (server, token, nome dispositivo, verifica connessione, registrazione reale confermata dal server)
  e diagnostica locale (stato servizio, ultimo backup, log, esporta diagnostica, riavvia servizio).
- **Self-contained**: runtime .NET e **rclone** inclusi (rclone verificato via SHA256 in pipeline).
- **Compilazione automatica** via GitHub Actions su runner Windows: artifact e Release scaricabili.
- Servizio Windows con **riavvio automatico** su arresto anomalo; avvio automatico.
- Installazione **silenziosa** per RMM; collegamento nel menu Start.
- Offuscamento password rclone con `Reveal` e test di round-trip.

## 0.1.0
- Prima versione dell'agent: servizio Windows, arruolamento mTLS, inventario/heartbeat,
  backup SMB con rclone (copy + versioning), report a Sentinel.
- Scelta **incrementale / completo (ex novo)**; stato **in esecuzione** oltre a riuscito/fallito.
- Lato server (2.3.0): stato "in esecuzione" in console; ticket automatico su fallimento.
