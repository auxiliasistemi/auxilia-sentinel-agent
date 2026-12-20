# Auxilia Sentinel Backup Agent (Windows) — Fase 1

Agent universale per Windows: si arruola su Sentinel col token del cliente, esegue backup
verso una destinazione **SMB** con **Rclone** (copy + versioning) e invia l'esito a Sentinel.
Un solo prodotto per tutti i NAS (QNAP, Synology, TrueNAS, Windows, Samba…): sul NAS serve
solo una condivisione SMB e un utente dedicato. Nessun Docker, nessun SSH, nessun software per marca.

> **Fase 1** copre: arruolamento, inventario/heartbeat, un backup SMB via Rclone copy con
> report a Sentinel, servizio Windows, MSI. La configurazione dei job dalla console, lo
> scheduling, la dashboard, VSS, retention con manifest e i ticket arrivano nelle fasi successive.

## Prerequisiti di build (sul tuo PC di sviluppo Windows)

- **.NET 8 SDK** — https://dotnet.microsoft.com/download/dotnet/8.0
- **WiX Toolset v4** — `dotnet tool install --global wix`
- **rclone.exe** per Windows x64 — https://rclone.org/downloads/ (versione stabile; verifica lo SHA256).

## 1. Compilare l'agent (eseguibile unico, senza dipendenze runtime)

```powershell
cd agent
dotnet publish AuxiliaSentinel.BackupAgent.csproj -c Release -r win-x64 `
  --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -o publish
```
Risultato: `agent\publish\AuxiliaSentinelBackupAgent.exe` (eseguibile autonomo).

## 2. Costruire l'MSI

```powershell
wix build installer\Product.wxs `
  -d PublishDir="%CD%\publish" `
  -d RclonePath="C:\percorso\a\rclone.exe" `
  -o AuxiliaSentinelBackupAgent.msi
```
L'MSI installa l'agent + rclone.exe in `C:\Program Files\Auxilia Sentinel\Backup Agent` e
registra il servizio `AuxiliaSentinelBackupAgent` (avvio automatico, account LocalSystem).

Installazione:
- **Grafica**: doppio clic sull'MSI.
- **Silenziosa** (RMM): `msiexec /i AuxiliaSentinelBackupAgent.msi /qn`

## 3. Arruolare il server (una volta per macchina)

In console Sentinel: **Clienti → (cliente) → Token di registrazione → Genera**. Poi, sul server Windows (prompt amministratore):

```powershell
cd "C:\Program Files\Auxilia Sentinel\Backup Agent"
.\AuxiliaSentinelBackupAgent.exe enroll --server https://sentinel.auxiliasistemi.it --token <TOKEN>
.\AuxiliaSentinelBackupAgent.exe status
```

## 4. Configurare un backup (Fase 1: file di job locale)

1. Cifra la password SMB (non viene mai scritta in chiaro):
   ```powershell
   .\AuxiliaSentinelBackupAgent.exe protect-password
   ```
   Copia il valore prodotto.
2. Copia `examples\job.example.json` in `C:\ProgramData\AuxiliaSentinel\BackupAgent\jobs\documentale.json`,
   imposta origini, destinazione SMB (host, share, path, user) e incolla il valore cifrato in `passwordEnc`.
3. Esegui il backup e invia il report:
   ```powershell
   # Incrementale (predefinito): solo file nuovi/modificati, con versioni storiche
   .\AuxiliaSentinelBackupAgent.exe backup --job "...\jobs\documentale.json"

   # Completo / ex novo: copia integrale e autonoma in full\<data>
   .\AuxiliaSentinelBackupAgent.exe backup --job "...\jobs\documentale.json" --full
   ```
   Il tipo predefinito si imposta anche nel job con `"backupType": "incremental"` o `"full"`.
   Durante l'esecuzione l'agent segnala a Sentinel lo stato **in esecuzione**; a fine corsa
   invia **riuscito/avvisi/fallito**. Se **fallisce**, il server apre una segnalazione critica
   e un **ticket** in automatico.

La destinazione risulterà così:
```
\\host\share\<path>\current\...        ← ultimo stato
\\host\share\<path>\versions\<data>\... ← versioni dei file modificati
```

## Note oneste (da validare insieme sul campo)

- **Non ho potuto compilare qui** (niente .NET in questo ambiente): il codice è scritto con
  cura ma va compilato e provato su Windows. Se un file non compila, incollami l'errore.
- **La VPS deve essere aggiornata** alla serie con Backup Center (ingest report + schema). Ora è
  alla 1.8.0: finché non è aggiornata, l'invio report risponderà errore e il backup resterà solo locale.
- **Verifica dell'offuscamento rclone**: prima di fidarti, confronta una volta
  `AuxiliaSentinelBackupAgent.exe check-obscure --text prova` con `rclone obscure prova`.
  Entrambi i valori, reimmessi in rclone, devono dare la stessa password. Se non coincidono, dimmelo
  e passo a un metodo alternativo.
- **ACL cartella segreti**: se la build segnala tipi ACL mancanti, aggiungi il pacchetto
  `System.IO.FileSystem.AccessControl` al progetto.

## Struttura dati locale (ProgramData\AuxiliaSentinel\BackupAgent)

- `config\identity.json`, `config\server.json`
- `secrets\agent.pfx` (+ password DPAPI) — accessibile solo a SYSTEM e Amministratori
- `jobs\*.json`, `logs\*`, `bin\`, `cache\`, `work\`
