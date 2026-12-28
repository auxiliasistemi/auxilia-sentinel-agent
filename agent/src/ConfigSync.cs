using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>
/// Scarica dal server i job di backup gestiti dalla console, li scrive in locale (password SMB
/// protetta con DPAPI, mai in chiaro a riposo) ed esegue quelli dovuti secondo la pianificazione.
/// </summary>
public static class ConfigSync
{
    private static string StateFile => Path.Combine(AgentPaths.Jobs, "_schedule-state.json");

    /// <summary>Cartelle sorgente dei backup configurati su questo endpoint: usate come default dal
    /// modulo ransomware per sorvegliare (in sola lettura) i dati che proteggiamo.</summary>
    public static List<string> KnownBackupSources()
    {
        var sources = new List<string>();
        try
        {
            if (!Directory.Exists(AgentPaths.Jobs)) return sources;
            foreach (var f in Directory.EnumerateFiles(AgentPaths.Jobs, "*.json"))
            {
                if (Path.GetFileName(f).StartsWith("_")) continue;
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(f));
                    if ((doc.RootElement.TryGetProperty("Sources", out var s) ||
                         doc.RootElement.TryGetProperty("sources", out s)) && s.ValueKind == JsonValueKind.Array)
                        foreach (var x in s.EnumerateArray())
                            if (x.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(x.GetString()))
                                sources.Add(x.GetString()!);
                }
                catch { /* job illeggibile: ignora */ }
            }
        }
        catch { /* nessun job */ }
        return sources.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static async Task SyncAndRunAsync()
    {
        AgentPaths.EnsureAll();
        var srv = ServerConfig.Load();
        using var client = new SentinelClient(srv);
        var root = await client.GetBackupConfigAsync();

        if (!root.TryGetProperty("jobs", out var jobsEl) || jobsEl.ValueKind != JsonValueKind.Array) return;

        var state = LoadState(StateFile);
        var now = DateTime.Now;                // ora locale del server Windows

        foreach (var je in jobsEl.EnumerateArray())
        {
            var jobId = GetStr(je, "jobId");
            if (string.IsNullOrWhiteSpace(jobId)) continue;
            var jobPath = WriteLocalJob(je);

            // 1) Esecuzione immediata richiesta dalla console ("Esegui ora"): ignora la pianificazione.
            //    Il requestId viaggia nel report del backup: appena il backup parte, il server azzera la
            //    richiesta, quindi al ciclo successivo non risulta più e non viene rieseguito.
            var runNow = GetStr(je, "runNow");
            if (!string.IsNullOrWhiteSpace(runNow))
            {
                Log.Info($"Esecuzione manuale richiesta: avvio del job {jobId}.");
                try { await BackupRunner.RunAsync(jobPath, full: false, runRequestId: runNow); }
                catch (Exception ex) { Log.Error($"Esecuzione manuale job {jobId}: {ex.Message}"); }
                continue;   // in questo ciclo non valutare anche la pianificazione
            }

            // 2) Pianificazione ordinaria.
            var sched = je.TryGetProperty("schedule", out var s) ? s : default;
            if (IsDue(jobId!, sched, state, now))
            {
                Log.Info($"Pianificazione: avvio del job {jobId}.");
                try { await BackupRunner.RunAsync(jobPath, full: false); }
                catch (Exception ex) { Log.Error($"Esecuzione job {jobId}: {ex.Message}"); }
                state[jobId!] = now.ToUniversalTime().ToString("o");
                SaveState(StateFile, state);
            }
        }
    }

    private static string WriteLocalJob(JsonElement je)
    {
        var jobId = GetStr(je, "jobId")!;
        var dest = je.GetProperty("destination");
        var pwd = GetStr(dest, "password");
        string? pwdEnc = null;
        if (!string.IsNullOrEmpty(pwd))
            pwdEnc = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(pwd), null, DataProtectionScope.LocalMachine));

        var job = new JobConfig
        {
            JobId = jobId,
            JobName = GetStr(je, "jobName"),
            OrgId = "",
            ServerId = GetStr(je, "serverId"),
            Sources = GetArray(je, "sources"),
            Excludes = GetArray(je, "excludes"),
            BackupType = GetStr(je, "backupType") ?? "incremental",
            RpoHours = GetInt(je, "rpoHours", 24),
            Transfers = GetInt(je, "transfers", 4),
            BwLimitKiB = GetInt(je, "bwLimitKiB", 0),
            Destination = new SmbDestination
            {
                Host = GetStr(dest, "host") ?? "",
                Port = GetInt(dest, "port", 445),
                Share = GetStr(dest, "share") ?? "",
                Path = GetStr(dest, "path") ?? "",
                User = GetStr(dest, "user") ?? "",
                Domain = dest.TryGetProperty("domain", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null,
                PasswordEnc = pwdEnc,
            },
        };
        var path = Path.Combine(AgentPaths.Jobs, $"{jobId}.json");
        File.WriteAllText(path, JsonSerializer.Serialize(job, Json.Pretty));
        return path;
    }

    private static bool IsDue(string jobId, JsonElement sched, Dictionary<string, string> state, DateTime now)
    {
        if (sched.ValueKind != JsonValueKind.Object) return false;
        var type = sched.TryGetProperty("type", out var t) ? t.GetString() : "manual";
        DateTime? last = null;
        if (state.TryGetValue(jobId, out var ls) &&
            DateTime.TryParse(ls, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var lp))
            last = lp.ToLocalTime();

        switch (type)
        {
            case "daily":
            {
                var time = sched.TryGetProperty("time", out var tv) ? tv.GetString() ?? "02:00" : "02:00";
                if (!TimeSpan.TryParse(time, out var hm)) hm = TimeSpan.FromHours(2);
                var todaySched = now.Date + hm;
                return now >= todaySched && (last == null || last < todaySched);
            }
            case "every_hours":
            {
                int h = sched.TryGetProperty("hours", out var hv) && hv.TryGetInt32(out var hi) ? hi : 24;
                return last == null || (now - last.Value) >= TimeSpan.FromHours(Math.Max(1, h));
            }
            default:
                return false;   // manual: nessuna esecuzione automatica
        }
    }

    private static string? GetStr(JsonElement e, string k)
        => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static int GetInt(JsonElement e, string k, int def)
        => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) ? i : def;

    private static List<string> GetArray(JsonElement e, string k)
    {
        var list = new List<string>();
        if (e.TryGetProperty(k, out var a) && a.ValueKind == JsonValueKind.Array)
            foreach (var it in a.EnumerateArray())
                if (it.ValueKind == JsonValueKind.String) list.Add(it.GetString()!);
        return list;
    }

    private static Dictionary<string, string> LoadState(string file)
    {
        try
        {
            if (File.Exists(file))
                return new Dictionary<string, string>(
                    JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(file)) ?? new(),
                    StringComparer.OrdinalIgnoreCase);
        }
        catch { }
        return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    }

    private static void SaveState(string file, Dictionary<string, string> s)
    {
        try { File.WriteAllText(file, JsonSerializer.Serialize(s)); } catch { }
    }
}
