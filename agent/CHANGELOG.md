# Changelog — Auxilia Sentinel Backup Agent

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
