using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

public sealed class SmbDestination
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 445;
    public string Share { get; set; } = "";
    public string Path { get; set; } = "";          // sottocartella dedicata, es. SERVER01/Documentale
    public string User { get; set; } = "";
    public string? Domain { get; set; }
    public string? PasswordEnc { get; set; }         // DPAPI (base64, ambito macchina). Mai in chiaro.
}

public sealed class JobConfig
{
    public string JobId { get; set; } = "";
    public string? JobName { get; set; }
    public string OrgId { get; set; } = "";
    public string? ServerId { get; set; }
    public List<string> Sources { get; set; } = new();
    public List<string> Excludes { get; set; } = new();
    public SmbDestination Destination { get; set; } = new();
    public string BackupType { get; set; } = "incremental";  // incremental (predefinito) | full (ex novo)
    public string Mode { get; set; } = "copy";       // copy (predefinito) | mirror (richiede conferma)
    public int RpoHours { get; set; } = 24;
    public int Transfers { get; set; } = 4;
    public int BwLimitKiB { get; set; } = 0;

    public static JobConfig Load(string path) =>
        JsonSerializer.Deserialize<JobConfig>(File.ReadAllText(path))
        ?? throw new InvalidDataException($"Job non valido: {path}");
}

/// <summary>Replica l'offuscamento password di rclone (AES-CTR, chiave fissa) senza passare
/// mai la password sulla riga di comando di 'rclone obscure'.</summary>
public static class RcloneObscure
{
    private static readonly byte[] CryptKey =
    {
        0x9c,0x93,0x5b,0x48,0x73,0x0a,0x55,0x4d, 0x6b,0xfd,0x7c,0x63,0xc8,0x86,0xa9,0x2b,
        0xd3,0x90,0x19,0x8e,0xb8,0x12,0x8a,0xfb, 0xf4,0xde,0x16,0x2b,0x8b,0x95,0xf6,0x38
    };

    public static string Obscure(string plain)
    {
        var pt = Encoding.UTF8.GetBytes(plain);
        var iv = RandomNumberGenerator.GetBytes(16);
        var ct = AesCtr(iv, pt);
        var outb = new byte[iv.Length + ct.Length];
        Buffer.BlockCopy(iv, 0, outb, 0, iv.Length);
        Buffer.BlockCopy(ct, 0, outb, iv.Length, ct.Length);
        return Convert.ToBase64String(outb).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static string Reveal(string obscured)
    {
        var b64 = obscured.Replace('-', '+').Replace('_', '/');
        b64 = b64.PadRight(b64.Length + (4 - b64.Length % 4) % 4, '=');
        var raw = Convert.FromBase64String(b64);
        var iv = raw[..16];
        var ct = raw[16..];
        return Encoding.UTF8.GetString(AesCtr(iv, ct));
    }

    private static byte[] AesCtr(byte[] iv, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = CryptKey; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.None;
        using var enc = aes.CreateEncryptor();
        var counter = (byte[])iv.Clone();
        var keystream = new byte[16];
        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += 16)
        {
            enc.TransformBlock(counter, 0, 16, keystream, 0);
            int block = Math.Min(16, data.Length - i);
            for (int j = 0; j < block; j++) output[i + j] = (byte)(data[i + j] ^ keystream[j]);
            for (int k = 15; k >= 0; k--) { if (++counter[k] != 0) break; }
        }
        return output;
    }
}

public sealed class RcloneResult
{
    public int ExitCode { get; set; }
    public long BytesTotal { get; set; }
    public long FilesTotal { get; set; }
    public string Errors { get; set; } = "";
}

/// <summary>Motore di backup basato su rclone (copy + versioning con --backup-dir).</summary>
public static class RcloneEngine
{
    public static void EnsureAvailable()
    {
        if (!File.Exists(AgentPaths.RcloneExe))
            throw new FileNotFoundException($"rclone.exe non trovato in {AgentPaths.Bin}. L'installer deve averlo copiato.");
    }

    private static string DecryptSmbPassword(SmbDestination d)
    {
        if (string.IsNullOrEmpty(d.PasswordEnc)) return "";
        var plain = ProtectedData.Unprotect(Convert.FromBase64String(d.PasswordEnc), null, DataProtectionScope.LocalMachine);
        return Encoding.UTF8.GetString(plain);
    }

    private static string WriteConfig(SmbDestination d)
    {
        var pass = DecryptSmbPassword(d);
        var sb = new StringBuilder();
        sb.AppendLine("[dest]");
        sb.AppendLine("type = smb");
        sb.AppendLine($"host = {d.Host}");
        sb.AppendLine($"user = {d.User}");
        sb.AppendLine($"port = {d.Port}");
        if (!string.IsNullOrWhiteSpace(d.Domain)) sb.AppendLine($"domain = {d.Domain}");
        if (!string.IsNullOrEmpty(pass)) sb.AppendLine($"pass = {RcloneObscure.Obscure(pass)}");
        var confPath = Path.Combine(AgentPaths.Work, $"rclone-{Guid.NewGuid():N}.conf");
        File.WriteAllText(confPath, sb.ToString());
        return confPath;
    }

    private static string Label(string source)
        => source.Replace(":", "").Replace("\\", "/").Replace("//", "/").Trim('/');

    private static string DestBase(SmbDestination d)
    {
        var p = string.IsNullOrWhiteSpace(d.Path) ? d.Share : $"{d.Share}/{d.Path.Replace('\\', '/').Trim('/')}";
        return $"dest:{p}";
    }

    public static RcloneResult RunBackup(JobConfig job, bool full)
    {
        EnsureAvailable();
        var conf = WriteConfig(job.Destination);
        var result = new RcloneResult();
        var stamp = DateTime.UtcNow.ToString("yyyyMMddTHHmmssZ");
        var baseRemote = DestBase(job.Destination);
        var errors = new StringBuilder();
        // Incrementale: 'current' vivo + 'versions' storiche (trasferisce solo i file nuovi/modificati).
        // Completo (ex novo): copia autonoma e integrale in 'full/<data>', indipendente dalle altre.
        var destRoot = full ? $"{baseRemote}/full/{stamp}" : $"{baseRemote}/current";
        try
        {
            foreach (var src in job.Sources)
            {
                if (!Directory.Exists(src)) { errors.AppendLine($"Origine inesistente: {src}"); result.ExitCode = 2; continue; }
                var label = Label(src);
                var args = new List<string>
                {
                    "copy", src, $"{destRoot}/{label}",
                    "--config", conf,
                    "--transfers", job.Transfers.ToString(),
                    "--low-level-retries", "10", "--retries", "3",
                    "--stats", "0",
                };
                if (!full)   // il versioning ha senso solo nel backup incrementale
                {
                    args.Add("--backup-dir");
                    args.Add($"{baseRemote}/versions/{stamp}/{label}");
                }
                if (job.BwLimitKiB > 0) { args.Add("--bwlimit"); args.Add($"{job.BwLimitKiB}k"); }
                foreach (var ex in job.Excludes) { args.Add("--exclude"); args.Add(ex); }

                var (code, _, stderr) = RunProcess(AgentPaths.RcloneExe, args, 720);
                if (code != 0) { result.ExitCode = code; if (!string.IsNullOrWhiteSpace(stderr)) errors.AppendLine(stderr.Trim()); }
            }

            // Metriche reali: dimensione effettiva della cartella appena scritta.
            var (sc, sout, _) = RunProcess(AgentPaths.RcloneExe,
                new List<string> { "size", destRoot, "--config", conf, "--json" }, 30);
            if (sc == 0)
            {
                try
                {
                    using var doc = JsonDocument.Parse(sout);
                    if (doc.RootElement.TryGetProperty("count", out var c)) result.FilesTotal = c.GetInt64();
                    if (doc.RootElement.TryGetProperty("bytes", out var b)) result.BytesTotal = b.GetInt64();
                }
                catch { }
            }
        }
        finally
        {
            try { File.Delete(conf); } catch { }
        }
        result.Errors = errors.ToString().Trim();
        return result;
    }

    private static (int code, string stdout, string stderr) RunProcess(string exe, List<string> args, int timeoutMinutes)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);   // niente concatenazione: nessun segreto negli argomenti
        using var p = new Process { StartInfo = psi };
        var so = new StringBuilder(); var se = new StringBuilder();
        p.OutputDataReceived += (_, e) => { if (e.Data != null) so.AppendLine(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data != null) se.AppendLine(e.Data); };
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        if (!p.WaitForExit(timeoutMinutes * 60 * 1000))
        {
            try { p.Kill(true); } catch { }
            return (124, so.ToString(), se.ToString() + "\n[timeout]");
        }
        p.WaitForExit();
        return (p.ExitCode, so.ToString(), se.ToString());
    }
}

/// <summary>Esegue un job (incrementale o completo) e invia a Sentinel i report di avvio ed esito.</summary>
public static class BackupRunner
{
    public static async Task<int> RunAsync(string jobPath, bool full, string? runRequestId = null)
    {
        AgentPaths.EnsureAll();
        var job = JobConfig.Load(jobPath);
        bool isFull = full || string.Equals(job.BackupType, "full", StringComparison.OrdinalIgnoreCase);
        var started = DateTime.UtcNow;
        var runId = Guid.NewGuid();
        var kind = isFull ? "completo (ex novo)" : "incrementale";
        Log.Info($"Backup {kind} avviato: job={job.JobId} run={runId}");

        // 1) Report "in esecuzione": rende visibile lo stato su Sentinel mentre il backup gira.
        //    Se è un'esecuzione manuale, il runRequestId azzera la richiesta "Esegui ora" sul server.
        var running = BaseReport(job, runId, started, isFull, "running", 0, 0, 0, "Backup in esecuzione.");
        if (!string.IsNullOrWhiteSpace(runRequestId)) running["runRequestId"] = runRequestId!;
        await TrySend(running, reliable: false);

        // 2) Esecuzione.
        RcloneResult res;
        try { res = RcloneEngine.RunBackup(job, isFull); }
        catch (Exception ex) { Log.Error($"Backup fallito: {ex.Message}"); res = new RcloneResult { ExitCode = 1, Errors = ex.Message }; }

        var ended = DateTime.UtcNow;
        var status = res.ExitCode == 0 ? (string.IsNullOrEmpty(res.Errors) ? "success" : "warning") : "failed";
        var summary = status switch
        {
            "success" => $"Backup {kind} riuscito: {res.FilesTotal} file, {Human(res.BytesTotal)}.",
            "warning" => $"Backup {kind} riuscito con avvisi: {res.FilesTotal} file, {Human(res.BytesTotal)}.",
            _ => $"Backup {kind} fallito (codice {res.ExitCode}).",
        };

        var report = BaseReport(job, runId, started, isFull, status, res.ExitCode, res.FilesTotal, res.BytesTotal, summary, res.Errors);
        report["endedAt"] = ended.ToString("yyyy-MM-ddTHH:mm:ssZ");
        report["durationSeconds"] = (int)(ended - started).TotalSeconds;
        report["repositoryAvailable"] = res.ExitCode != 2;
        report["repositoryStatus"] = res.ExitCode == 2 ? "destinazione non raggiungibile" : "ok";
        if (!string.IsNullOrWhiteSpace(runRequestId)) report["runRequestId"] = runRequestId!;

        // 3) Report finale: scritto in locale e inviato a Sentinel (se fallito, il server apre segnalazione + ticket).
        var local = Path.Combine(AgentPaths.Logs, $"report-{started:yyyyMMddTHHmmssZ}-{job.JobId}.json");
        try { File.WriteAllText(local, JsonSerializer.Serialize(report, Json.Pretty)); } catch { }
        await TrySend(report, reliable: true);

        Log.Info(summary);
        return res.ExitCode == 0 ? 0 : 1;
    }

    private static Dictionary<string, object?> BaseReport(JobConfig job, Guid runId, DateTime started, bool isFull,
        string status, int exitCode, long files, long bytes, string summary, string? errors = null)
        => new()
        {
            ["type"] = "backup",
            ["runId"] = runId.ToString(),
            ["status"] = status,
            ["backupType"] = isFull ? "full" : "incremental",
            ["jobId"] = job.JobId,
            ["jobName"] = job.JobName ?? job.JobId,
            ["serverId"] = job.ServerId ?? Environment.MachineName,
            ["host"] = Environment.MachineName,
            ["startedAt"] = started.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["exitCode"] = exitCode,
            ["summary"] = summary,
            ["filesTotal"] = files,
            ["bytesTotal"] = bytes,
            ["rpoHours"] = job.RpoHours,
            ["engine"] = "rclone",
            ["errors"] = string.IsNullOrEmpty(errors) ? Array.Empty<string>()
                : errors.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        };

    private static async Task TrySend(object report, bool reliable)
    {
        try
        {
            var srv = ServerConfig.Load();
            using var client = new SentinelClient(srv);
            await client.SendReportAsync(report);
        }
        catch (Exception ex)
        {
            if (reliable) Log.Warn($"Report non inviato a Sentinel (resta in locale): {ex.Message}");
            else Log.Info($"Stato 'in esecuzione' non inviato: {ex.Message}");
        }
    }

    private static string Human(long bytes)
    {
        string[] u = { "B", "KB", "MB", "GB", "TB" };
        double v = bytes; int i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return $"{v:0.#} {u[i]}";
    }
}
