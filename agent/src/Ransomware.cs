using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

// Security Center — modulo Ransomware dell'agent (capitolato §19, §20, §41).
//
// Rilevazione comportamentale a cadenza (non continua): a ogni ciclo di sicurezza l'agent fa uno
// "snapshot" dei METADATI dei file nelle cartelle sorvegliate (nome, estensione, dimensione, data) e
// lo confronta con lo snapshot precedente. NON calcola l'hash di tutti i file (§901): hash solo sui
// pochi file sentinella. Segnali inviati al server come security events `ransom_*`; è il server a
// correlarli e decidere se aprire un incidente (§618: un singolo episodio non è ransomware).
//
// In questa fase: SOLO SEGNALAZIONE. Nessuna azione sui file dell'utente, nessun blocco dei backup.
// I file sentinella vengono creati solo se l'amministratore li abilita (§639).

public sealed class RansomwareConfig
{
    public List<string> Folders { get; init; } = new();
    public bool Sentinel { get; init; }
    public int MaxFilesPerFolder { get; init; } = 50_000;
    public int MassChangeThreshold { get; init; } = 100;   // file cambiati/cancellati dall'ultimo scan
    public int NewExtensionThreshold { get; init; } = 25;   // file con la stessa nuova estensione sospetta

    public static RansomwareConfig From(string? rawJson, IEnumerable<string> fallbackFolders)
    {
        var folders = new List<string>();
        bool sentinel = false;
        int maxFiles = 50_000, mass = 100, ext = 25;
        using var doc = string.IsNullOrWhiteSpace(rawJson) ? null : JsonDocument.Parse(rawJson);
        if (doc is not null && doc.RootElement.ValueKind == JsonValueKind.Object)
        {
            var e = doc.RootElement;
            if (e.TryGetProperty("folders", out var f) && f.ValueKind == JsonValueKind.Array)
                foreach (var x in f.EnumerateArray())
                    if (x.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(x.GetString()))
                        folders.Add(x.GetString()!);
            if (e.TryGetProperty("sentinel", out var s) && s.ValueKind == JsonValueKind.True) sentinel = true;
            maxFiles = IntOr(e, "max_files", maxFiles);
            mass = IntOr(e, "mass_change_threshold", mass);
            ext = IntOr(e, "new_extension_threshold", ext);
        }
        if (folders.Count == 0)   // nessuna cartella configurata: sorveglia (sola lettura) le sorgenti di backup
            folders.AddRange(fallbackFolders.Where(p => !string.IsNullOrWhiteSpace(p)));
        return new RansomwareConfig { Folders = folders.Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            Sentinel = sentinel, MaxFilesPerFolder = maxFiles, MassChangeThreshold = mass, NewExtensionThreshold = ext };
    }

    private static int IntOr(JsonElement e, string n, int def)
        => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i) && i > 0 ? i : def;
}

public readonly record struct FileMeta(string Ext, long Size, long MTime);

public sealed class DiffResult
{
    public int ChangedOrDeleted { get; init; }
    public int Created { get; init; }
    public Dictionary<string, int> NewExtensions { get; init; } = new();
}

// ------------------------------------------------------------------ logica pura (testabile)

public static class SuspiciousExtensions
{
    // Estensioni tipicamente aggiunte dai ransomware noti. Non esaustiva: serve a rafforzare il segnale,
    // non a decidere da sola (la decisione è del server, per correlazione).
    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        ".locked", ".crypt", ".crypto", ".encrypted", ".enc", ".crypted", ".cry", ".locky", ".zepto",
        ".cerber", ".osiris", ".odin", ".wncry", ".wcry", ".wannacry", ".conti", ".ryk", ".ryuk",
        ".lockbit", ".abcd", ".clop", ".djvu", ".kraken", ".phobos", ".makop", ".mado", ".id-", ".pay",
        ".R5A", ".RDM", ".RRK", ".encryptedRSA", ".vault", ".petya", ".cry0l0ck", ".darkside", ".hive",
    };

    public static bool IsKnown(string ext) => !string.IsNullOrEmpty(ext) && Known.Contains(ext);

    // Estensioni comuni (documenti/media/sistema): non devono mai essere considerate sospette.
    private static readonly HashSet<string> Common = new(StringComparer.OrdinalIgnoreCase)
    {
        ".docx", ".xlsx", ".pptx", ".jpeg", ".tiff", ".json", ".html", ".htm", ".mp4", ".mp3", ".avi",
        ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".rtf", ".csv", ".xml", ".yaml", ".yml",
        ".heic", ".webp", ".mkv", ".mov", ".wav", ".flac", ".epub", ".mobi", ".pages", ".numbers",
        ".sqlite", ".config", ".lock", ".cache", ".class", ".java", ".cpp", ".dll", ".pdb", ".nupkg",
    };

    // Estensione "insolita": almeno 4 caratteri dopo il punto, non comune e non già nota come sospetta,
    // tipica di quelle aggiunte in massa dai ransomware. Da sola non decide: serve la correlazione.
    public static bool IsUnusual(string ext)
    {
        if (string.IsNullOrEmpty(ext) || ext.Length < 5 || ext.Length > 12) return false;  // "." + >=4 caratteri
        return !Common.Contains(ext) && !IsKnown(ext);
    }
}

public static class RansomwareScanner
{
    public static DiffResult Diff(Dictionary<string, FileMeta> prev, Dictionary<string, FileMeta> cur)
    {
        int changedOrDeleted = 0, created = 0;
        var newExt = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var (path, m) in prev)
        {
            if (!cur.TryGetValue(path, out var c)) { changedOrDeleted++; continue; }
            if (c.Size != m.Size || c.MTime != m.MTime) changedOrDeleted++;
        }
        foreach (var (path, m) in cur)
        {
            if (prev.ContainsKey(path)) continue;
            created++;
            var ext = m.Ext;
            if (SuspiciousExtensions.IsKnown(ext) || SuspiciousExtensions.IsUnusual(ext))
                newExt[ext] = newExt.TryGetValue(ext, out var n) ? n + 1 : 1;
        }
        return new DiffResult { ChangedOrDeleted = changedOrDeleted, Created = created, NewExtensions = newExt };
    }

    public static List<(string code, string severity, string detail)> Detect(DiffResult d, RansomwareConfig cfg)
    {
        var sig = new List<(string, string, string)>();
        if (d.ChangedOrDeleted >= cfg.MassChangeThreshold)
            sig.Add(("ransom_mass_change", "medium",
                $"{d.ChangedOrDeleted} file modificati o cancellati dall'ultima verifica."));
        foreach (var (ext, n) in d.NewExtensions)
            if (n >= cfg.NewExtensionThreshold)
            {
                var known = SuspiciousExtensions.IsKnown(ext);
                sig.Add(("ransom_extensions", known ? "high" : "medium",
                    $"{n} file con estensione {(known ? "ransomware nota" : "insolita")} «{ext}»."));
            }
        return sig;
    }
}

public static class Sentinel
{
    public const string FileName = "_auxilia_sentinel_NON_cancellare.txt";
    public const string Content =
        "File sentinella di Auxilia Sentinel. Serve a rilevare attività ransomware. Non modificare, non cancellare.";

    public static string Hash(string content)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    public static bool Intact(string currentContent) => Hash(currentContent) == Hash(Content);
}

// ------------------------------------------------------------------ monitor con stato (ciclo di sicurezza)

public sealed class RansomwareMonitor
{
    private Dictionary<string, FileMeta>? _prev;   // snapshot del ciclo precedente
    private readonly List<string> _sentinelPaths = new();

    /// <summary>Esegue uno scan e restituisce gli eventi da inviare al server (incluso l'heartbeat di
    /// monitoraggio). Non lancia: ogni errore IO è gestito e non blocca gli altri moduli.</summary>
    public List<object> Collect(SecurityConfig cfg, IEnumerable<string> backupSources)
    {
        var events = new List<object>();
        if (!OperatingSystem.IsWindows() || !cfg.Enabled("ransomware")) return events;
        var rc = RansomwareConfig.From(cfg.ModuleConfigRaw("ransomware"), backupSources);
        if (rc.Folders.Count == 0)
        {
            events.Add(Monitoring(0, 0, "nessuna cartella da sorvegliare configurata"));
            return events;
        }

        if (rc.Sentinel) EnsureSentinels(rc, events);
        CheckSentinels(events);

        var cur = Snapshot(rc);
        if (_prev is not null)
        {
            var diff = RansomwareScanner.Diff(_prev, cur);
            foreach (var (code, sev, detail) in RansomwareScanner.Detect(diff, rc))
                events.Add(new { event_code = code, severity = sev, detail,
                    occurred_at = DateTimeOffset.UtcNow.ToString("o") });
        }
        _prev = cur;

        events.Add(Monitoring(rc.Folders.Count, _sentinelPaths.Count, null));
        return events;
    }

    private static object Monitoring(int folders, int sentinels, string? note) => new
    {
        event_code = "ransom_monitoring",
        watched_folders = folders,
        sentinels,
        detail = note,
        occurred_at = DateTimeOffset.UtcNow.ToString("o"),
    };

    private Dictionary<string, FileMeta> Snapshot(RansomwareConfig rc)
    {
        var snap = new Dictionary<string, FileMeta>(StringComparer.OrdinalIgnoreCase);
        foreach (var folder in rc.Folders)
        {
            if (!Directory.Exists(folder)) continue;
            try
            {
                int n = 0;
                foreach (var path in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
                {
                    if (n++ >= rc.MaxFilesPerFolder) break;
                    try
                    {
                        var fi = new FileInfo(path);
                        snap[path] = new FileMeta(fi.Extension, fi.Length, fi.LastWriteTimeUtc.Ticks);
                    }
                    catch { /* file sparito o non accessibile: ignora */ }
                }
            }
            catch (Exception ex) { Log.Warn($"Ransomware: cartella '{folder}' non leggibile: {ex.Message}"); }
        }
        return snap;
    }

    private void EnsureSentinels(RansomwareConfig rc, List<object> events)
    {
        _sentinelPaths.Clear();
        foreach (var folder in rc.Folders)
        {
            if (!Directory.Exists(folder)) continue;
            var path = Path.Combine(folder, Sentinel.FileName);
            try
            {
                if (!File.Exists(path)) File.WriteAllText(path, Sentinel.Content);
                _sentinelPaths.Add(path);
            }
            catch (Exception ex) { Log.Warn($"Ransomware: sentinella non creata in '{folder}': {ex.Message}"); }
        }
    }

    private void CheckSentinels(List<object> events)
    {
        foreach (var path in _sentinelPaths.ToArray())
        {
            try
            {
                if (!File.Exists(path))
                {
                    events.Add(new { event_code = "ransom_sentinel", severity = "high",
                        detail = $"File sentinella cancellato: {path}", occurred_at = DateTimeOffset.UtcNow.ToString("o") });
                    continue;
                }
                if (!Sentinel.Intact(File.ReadAllText(path)))
                    events.Add(new { event_code = "ransom_sentinel", severity = "high",
                        detail = $"File sentinella modificato: {path}", occurred_at = DateTimeOffset.UtcNow.ToString("o") });
            }
            catch (Exception ex) { Log.Warn($"Ransomware: sentinella '{path}' non verificabile: {ex.Message}"); }
        }
    }
}
