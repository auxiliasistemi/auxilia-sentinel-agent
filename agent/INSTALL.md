# Auxilia Sentinel Backup Agent — Manuale di installazione

## Ottenere l'installer (compilazione automatica)

L'installer **non è un binario già compilato**: viene prodotto automaticamente da GitHub Actions
su runner Windows. Una volta, serve collegare un repository GitHub:

1. Crea un repository GitHub (anche privato) e caricaci il contenuto di questo pacchetto.
2. Apri **Actions** → il workflow **Build Windows Backup Agent** parte da solo (o avvialo con *Run workflow*).
3. A build finita, apri la run → sezione **Artifacts** → scarica **AuxiliaSentinel-BackupAgent**.
   Dentro trovi `AuxiliaSentinel-BackupAgent-x64.msi` e `SHA256.txt`.
4. Creando un **tag** `v0.2.0` (git tag + push), lo stesso MSI viene pubblicato come **Release** GitHub.

Il workflow compila l'agent e il Manager (self-contained, runtime .NET incluso), scarica **rclone**
e ne **verifica lo SHA256**, costruisce l'MSI e genera i checksum.

## Installare presso un cliente

1. In console Sentinel: **Clienti → (cliente) → Token di registrazione → Genera**.
2. Sul server Windows: esegui **AuxiliaSentinel-BackupAgent-x64.msi** (doppio clic o
   tasto destro → *Esegui come amministratore*). Procedura grafica guidata.
3. Dal menu **Start → Auxilia Sentinel → Auxilia Sentinel Backup Agent Manager**:
   - Server già precompilato, nome dispositivo automatico;
   - incolla il **token**, premi **Verifica connessione**, poi **Registra**.
   - A conferma del server, l'agent compare nella console, associato al cliente.

Il servizio **AuxiliaSentinelBackupAgent** parte da solo, in automatico, anche senza utente
connesso, e si riavvia da solo in caso di arresto anomalo.

## Installazione silenziosa (RMM: Tactical, MeshCentral, ecc.)

```cmd
msiexec /i AuxiliaSentinel-BackupAgent-x64.msi /qn
"C:\Program Files\Auxilia Sentinel\Backup Agent\AuxiliaSentinelBackupAgent.exe" enroll --server https://sentinel.auxiliasistemi.it --token <TOKEN>
```
Il token è **monouso e temporaneo**: generane uno per server. Disinstallazione:
`msiexec /x AuxiliaSentinel-BackupAgent-x64.msi /qn`.

## Requisito sul NAS (qualsiasi marca, SMB 2/3)

Una **cartella condivisa** e un **utente dedicato** al backup con permessi di scrittura. Nessun
software, container o SSH sul NAS. La destinazione e le credenziali si impostano dalla console.

## Cosa è incluso in questa versione (0.2.0)

- Agent come servizio Windows, arruolamento mTLS, inventario/heartbeat, backup SMB con rclone
  (incrementale o completo), report a Sentinel (in esecuzione / riuscito / fallito), ticket su fallimento.
- App grafica Manager (registrazione + diagnostica).
- MSI grafico + installazione silenziosa + compilazione automatica (GitHub Actions).

## Prossimo passo (non ancora incluso)

- **Configurazione dei backup interamente dalla console** (origini, destinazione SMB, pianificazione,
  tipologia, retention) con consegna automatica all'agent. È in sviluppo come incremento successivo,
  verificato dalla stessa pipeline.
