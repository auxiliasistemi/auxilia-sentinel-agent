# Changelog — Auxilia Sentinel Backup Agent

## 0.6.0 — Monitoraggio ransomware (Fase 3)
- **Modulo Ransomware** (abilitabile per endpoint): rilevazione comportamentale a cadenza (ogni ciclo
  di sicurezza), senza hashing continuo di tutti i file (§901). Confronta uno snapshot dei metadati
  (nome/estensione/dimensione/data) delle cartelle sorvegliate con quello precedente e segnala:
  modifiche/cancellazioni massive, comparsa di molte estensioni sospette (lista ransomware nota +
  euristica), e alterazione/cancellazione dei **file sentinella**.
- **File sentinella** (§20): creati solo se l'amministratore abilita l'opzione; contenuto innocuo,
  nessun dato personale. Una loro modifica è un segnale forte.
- Cartelle sorvegliate: quelle configurate dal server o, in mancanza, le **sorgenti di backup** già
  note all'agent (sola lettura, nessuna azione sui file dell'utente).
- I segnali vengono inviati come eventi `ransom_*`; è **il server a correlarli** e a decidere se aprire
  un incidente (un singolo episodio non è ransomware, §618). In questa fase **solo segnalazione**:
  nessun blocco automatico dei backup.
- Unit test della logica (confronto snapshot, euristica estensioni, sentinella) eseguiti dalla CI.
- Lato server (2.12.0): correlazione, incidenti critici, stato ransomware nel Security Center e §41 dei report.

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
