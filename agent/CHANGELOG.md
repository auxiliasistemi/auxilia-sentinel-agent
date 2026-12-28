# Changelog — Auxilia Sentinel Backup Agent

## 0.5.0 — Security Center (Fase 1b)
- **Architettura modulare**: l'agent legge dal server i moduli abilitati per il singolo endpoint
  (`/v1/agent/security/config`). Il modulo **Backup** resta invariato; nessuna configurazione di
  backup, segreto o pianificazione viene toccata dall'aggiornamento (compatibilità con 0.4.x).
- **Modulo Antivirus**: monitoraggio nativo di **Microsoft Defender** (`Get-MpComputerStatus`,
  `Get-MpThreat`/`Get-MpThreatDetection`): presenza, servizio, protezione in tempo reale, versione
  motore e definizioni, ultime scansioni, minacce con stato (rilevata/attiva/in quarantena/
  neutralizzata/rimozione fallita) e categoria dedotta dal nome originale Defender.
- **Rilevazione antivirus di terze parti** via Windows Security Center (`root/SecurityCenter2`):
  presenza e nome del prodotto. Dove lo stato non è determinabile con certezza si segnala
  "stato non verificabile" — mai "non protetto" (onestà sul dato).
- Invio periodico (ogni 15 min) a `/v1/agent/security/report`. Il modulo sicurezza è **isolato**:
  un suo errore non ferma backup né heartbeat.
- Nuovo verbo di collaudo `security [--dry]` per verificare la raccolta su una macchina reale.
- Unit test dei parser Defender/Security Center eseguiti dalla pipeline. Build/MSI reali via GitHub
  Actions (nessun compilatore richiesto in locale).
- Lato server (2.11.0): Security Center, ticket intelligenti, dashboard e sezione sicurezza nei report.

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
