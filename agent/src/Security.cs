using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

// Security Center — modulo di sicurezza dell'agent (capitolato §2, §5-§11).
//
// L'agent è ora modulare: il server decide per ogni endpoint quali moduli attivare
// (/v1/agent/security/config). In questa versione è implementato il modulo "antivirus":
//   - monitoraggio nativo di Microsoft Defender (Get-MpComputerStatus, Get-MpThreat/Detection);
//   - rilevamento della presenza/stato di antivirus di terze parti (Windows Security Center).
// I dati raccolti vengono inviati a /v1/agent/security/report. Gli altri moduli dichiarati dal
// server ma non ancora implementati vengono semplicemente ignorati (nessun dato inventato).
//
// I PARSER (DefenderParser, SecurityCenterParser) sono funzioni pure su JsonElement: sono coperti
// da unit test (SecurityTests) ed eseguiti dalla CI, perché la raccolta reale richiede Windows.

public sealed class SecurityConfig
{
    public Dictionary<string, bool> Modules { get; init; } = new(StringComparer.OrdinalIgnoreCase);
    // Configurazione per-modulo conservata come testo JSON (indipendente dal JsonDocument d'origine).
    private readonly Dictionary<string, string> _config = new(StringComparer.OrdinalIgnoreCase);

    public bool Enabled(string m) => Modules.TryGetValue(m, out var v) && v;
    public string? ModuleConfigRaw(string m) => _config.TryGetValue(m, out var v) ? v : null;

    public static SecurityConfig Parse(JsonElement root)
    {
        var cfg = new SecurityConfig();
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("modules", out var mods)
            && mods.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in mods.EnumerateObject())
                cfg.Modules[p.Name] = p.Value.ValueKind == JsonValueKind.True
                    || (p.Value.ValueKind == JsonValueKind.String && bool.TryParse(p.Value.GetString(), out var b) && b);
        }
        if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("config", out var conf)
            && conf.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in conf.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.Object)
                    cfg._config[p.Name] = p.Value.GetRawText();
        }
        return cfg;
    }
}

/// <summary>Stato di protezione di un endpoint, nel formato atteso dal server.</summary>
public sealed class ProtectionInfo
{
    public bool Present { get; set; }
    public string? ProductName { get; set; }
    public string ProductKind { get; set; } = "unknown";   // defender | third_party | unknown
    public bool? RealtimeEnabled { get; set; }             // null = non determinabile (§6)
    public string? ServiceState { get; set; }              // running | stopped | null
    public string? EngineVersion { get; set; }
    public string? SignatureVersion { get; set; }
    public string? SignatureDate { get; set; }             // ISO 8601
    public string? LastQuickScan { get; set; }
    public string? LastFullScan { get; set; }
    public bool ConfirmedAbsent { get; set; }              // accertata assenza di protezione (§250)
    public string? Detail { get; set; }

    public object ToPayload() => new
    {
        present = Present,
        product_name = ProductName,
        product_kind = ProductKind,
        realtime_enabled = RealtimeEnabled,
        service_state = ServiceState,
        engine_version = EngineVersion,
        signature_version = SignatureVersion,
        signature_date = SignatureDate,
        last_quick_scan = LastQuickScan,
        last_full_scan = LastFullScan,
        confirmed_absent = ConfirmedAbsent,
        detail = Detail,
        reported_at = DateTimeOffset.UtcNow.ToString("o"),
    };
}

/// <summary>Una minaccia rilevata, nel formato atteso dal server (§9).</summary>
public sealed class ThreatInfo
{
    public string ThreatName { get; set; } = "";
    public string Category { get; set; } = "unclassified";
    public string Severity { get; set; } = "medium";
    public string State { get; set; } = "detected";
    public string? FilePath { get; set; }
    public string? Process { get; set; }
    public string? AvAction { get; set; }
    public string Engine { get; set; } = "Microsoft Defender";

    public object ToPayload() => new
    {
        threat_name = ThreatName,
        category = Category,
        severity = Severity,
        state = State,
        file_path = FilePath,
        process = Process,
        av_action = AvAction,
        engine = Engine,
        source = "defender",
    };
}

// ------------------------------------------------------------------ parser Defender (puri)

public static class DefenderParser
{
    public static ProtectionInfo ParseStatus(JsonElement e)
    {
        var p = new ProtectionInfo { ProductName = "Microsoft Defender Antivirus", ProductKind = "defender" };
        bool amService = Bool(e, "AMServiceEnabled") ?? false;
        bool? avEnabled = Bool(e, "AntivirusEnabled");
        p.Present = amService || (avEnabled ?? false);
        p.RealtimeEnabled = Bool(e, "RealTimeProtectionEnabled");
        p.ServiceState = amService ? "running" : "stopped";
        p.EngineVersion = Str(e, "AMEngineVersion");
        p.SignatureVersion = Str(e, "AntivirusSignatureVersion");
        p.SignatureDate = Date(e, "AntivirusSignatureLastUpdated");
        p.LastQuickScan = Date(e, "QuickScanEndTime");
        p.LastFullScan = Date(e, "FullScanEndTime");
        p.Detail = p.RealtimeEnabled == true ? "Microsoft Defender, protezione in tempo reale attiva"
                 : p.RealtimeEnabled == false ? "Microsoft Defender, protezione in tempo reale disattivata"
                 : "Microsoft Defender rilevato";
        return p;
    }

    public static List<ThreatInfo> ParseThreats(JsonElement e)
    {
        var list = new List<ThreatInfo>();
        foreach (var t in Each(e))
        {
            var name = Str(t, "threatName") ?? Str(t, "ThreatName");
            if (string.IsNullOrWhiteSpace(name)) continue;
            var ti = new ThreatInfo
            {
                ThreatName = name!,
                Category = CategoryFromName(name!),
                Severity = Severity(Int(t, "severityId") ?? Int(t, "SeverityID")),
                State = State(Int(t, "statusId") ?? Int(t, "ThreatStatusID")),
                Process = Str(t, "process") ?? Str(t, "ProcessName"),
                FilePath = FirstResource(t),
            };
            ti.AvAction = ti.State switch
            {
                "neutralized" => "rimossa",
                "quarantined" => "messa in quarantena",
                "removal_failed" => "rimozione non riuscita",
                _ => null,
            };
            list.Add(ti);
        }
        return list;
    }

    // Defender nomina le minacce come "Categoria:Piattaforma/Famiglia" (es. "Trojan:Win32/Emotet").
    // Il prefisso è la classificazione ORIGINALE del prodotto: la usiamo così com'è (§374), senza inventare.
    public static string CategoryFromName(string name)
    {
        var head = name.Split(':', 2)[0].Trim().ToLowerInvariant();
        return head switch
        {
            "ransom" => "ransomware",
            "trojan" or "trojandownloader" or "trojanspy" or "trojandropper" => "trojan",
            "virus" => "virus",
            "worm" => "worm",
            "backdoor" => "backdoor",
            "rootkit" => "rootkit",
            "spyware" => "spyware",
            "adware" => "adware",
            "pua" or "pup" or "unwanted" => "pua",
            "exploit" => "exploit",
            "hacktool" => "hacktool",
            "behavior" => "behavior",
            _ => head.Length > 0 && head.Length <= 20 ? head : "unclassified",
        };
    }

    // Defender SeverityID: 1=Basso, 2=Moderato, 4=Alto, 5=Grave.
    public static string Severity(int? id) => id switch
    {
        1 => "low", 2 => "medium", 4 => "high", 5 => "critical", _ => "medium",
    };

    // Defender ThreatStatusID (sottoinsieme documentato). In dubbio: "detected", mai "neutralized".
    public static string State(int? id) => id switch
    {
        1 => "active",            // Detected / presente
        2 or 4 or 6 => "neutralized",  // Cleaned / Removed / Blocked
        3 => "quarantined",       // Quarantined
        5 => "active",            // Allowed dall'utente: resta presente
        102 or 103 or 104 or 105 or 106 => "removal_failed",   // azioni fallite
        _ => "detected",
    };

    private static string? FirstResource(JsonElement t)
    {
        if (t.TryGetProperty("resources", out var r) || t.TryGetProperty("Resources", out r))
        {
            if (r.ValueKind == JsonValueKind.Array && r.GetArrayLength() > 0)
                return CleanResource(r[0].GetString());
            if (r.ValueKind == JsonValueKind.String)
                return CleanResource(r.GetString());
        }
        return null;
    }

    private static string? CleanResource(string? s)
        => string.IsNullOrEmpty(s) ? null : s.Replace("file:_", "").Trim();

    private static IEnumerable<JsonElement> Each(JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Array)
            foreach (var x in e.EnumerateArray()) yield return x;
        else if (e.ValueKind == JsonValueKind.Object)
            yield return e;
    }

    internal static string? Str(JsonElement e, string n)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(n, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Number => v.ToString(),
            _ => null,
        };
    }

    internal static bool? Bool(JsonElement e, string n)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(n, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => bool.TryParse(v.GetString(), out var b) ? b : null,
            _ => null,
        };
    }

    internal static int? Int(JsonElement e, string n)
    {
        if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty(n, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt32(out var i)) return i;
        if (v.ValueKind == JsonValueKind.String && int.TryParse(v.GetString(), out var j)) return j;
        return null;
    }

    // La raccolta forza il formato ISO 8601 (ToString('o')); accetta comunque anche il formato
    // legacy "/Date(ms)/" di ConvertTo-Json su PowerShell 5.1, per robustezza.
    internal static string? Date(JsonElement e, string n)
    {
        var s = Str(e, n);
        if (string.IsNullOrWhiteSpace(s)) return null;
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var iso))
            return iso.ToUniversalTime().ToString("o");
        var m = System.Text.RegularExpressions.Regex.Match(s, @"/Date\((-?\d+)");
        if (m.Success && long.TryParse(m.Groups[1].Value, out var ms))
            return DateTimeOffset.FromUnixTimeMilliseconds(ms).ToString("o");
        return null;
    }
}

// ------------------------------------------------------------------ parser Windows Security Center (puro)

public static class SecurityCenterParser
{
    // root/SecurityCenter2 AntiVirusProduct: presente solo sulle edizioni client di Windows (§242).
    // displayName + productState (codifica non ufficiale). Per onestà NON deduciamo lo stato in tempo
    // reale da productState: segnaliamo l'antivirus come rilevato con stato "non verificabile" (§248).
    public static ProtectionInfo? ParseFirstThirdParty(JsonElement e)
    {
        foreach (var p in Each(e))
        {
            var name = DefenderParser.Str(p, "displayName");
            if (string.IsNullOrWhiteSpace(name)) continue;
            if (name!.Contains("Defender", StringComparison.OrdinalIgnoreCase)) continue;  // Defender già gestito a parte
            return new ProtectionInfo
            {
                Present = true,
                ProductName = name,
                ProductKind = "third_party",
                RealtimeEnabled = null,     // non determinabile in modo affidabile: §248
                ServiceState = null,
                Detail = $"{name} rilevato — stato non verificabile",
            };
        }
        return null;
    }

    public static bool AnyProduct(JsonElement e)
    {
        foreach (var p in Each(e))
            if (!string.IsNullOrWhiteSpace(DefenderParser.Str(p, "displayName"))) return true;
        return false;
    }

    private static IEnumerable<JsonElement> Each(JsonElement e)
    {
        if (e.ValueKind == JsonValueKind.Array)
            foreach (var x in e.EnumerateArray()) yield return x;
        else if (e.ValueKind == JsonValueKind.Object)
            yield return e;
    }
}

// ------------------------------------------------------------------ raccolta reale (Windows)

public static class SecurityCollector
{
    /// <summary>Raccoglie i dati dei moduli abilitati. Restituisce null se non c'è nulla da inviare
    /// o se l'ambiente non è Windows. Il monitor ransomware, se passato, aggiunge i propri segnali.</summary>
    public static object? Collect(SecurityConfig cfg, RansomwareMonitor? ransom = null)
    {
        if (!OperatingSystem.IsWindows()) return null;

        var ransomEvents = ransom?.Collect(cfg, ConfigSync.KnownBackupSources()) ?? new List<object>();
        if (!cfg.Enabled("antivirus"))
            return ransomEvents.Count == 0 ? null
                : new { protection = (object?)null, threats = Array.Empty<object>(), events = ransomEvents.ToArray() };

        ProtectionInfo? protection = null;
        var threats = new List<ThreatInfo>();

        // 1) Microsoft Defender
        var statusJson = RunDefenderStatus();
        if (statusJson is not null)
        {
            try
            {
                using var doc = JsonDocument.Parse(statusJson);
                protection = DefenderParser.ParseStatus(doc.RootElement);
            }
            catch (Exception ex) { Log.Warn($"Defender: stato non interpretabile: {ex.Message}"); }
        }
        var threatsJson = RunDefenderThreats();
        if (threatsJson is not null)
        {
            try
            {
                using var doc = JsonDocument.Parse(threatsJson);
                threats.AddRange(DefenderParser.ParseThreats(doc.RootElement));
            }
            catch (Exception ex) { Log.Warn($"Defender: minacce non interpretabili: {ex.Message}"); }
        }

        // 2) Antivirus di terze parti (solo se Defender non è il prodotto attivo)
        if (protection is null || protection.RealtimeEnabled != true)
        {
            var scJson = RunSecurityCenter();
            if (scJson is not null)
            {
                try
                {
                    using var doc = JsonDocument.Parse(scJson);
                    var third = SecurityCenterParser.ParseFirstThirdParty(doc.RootElement);
                    if (third is not null)
                        protection = third;                      // un AV di terze parti attivo prevale
                    else if (protection is null && !SecurityCenterParser.AnyProduct(doc.RootElement))
                        protection = new ProtectionInfo { Present = false, ConfirmedAbsent = true,
                                                          Detail = "Nessun antivirus rilevato" };
                }
                catch (Exception ex) { Log.Warn($"Security Center: {ex.Message}"); }
            }
        }

        if (protection is null && threats.Count == 0 && ransomEvents.Count == 0) return null;
        return new
        {
            protection = protection?.ToPayload(),
            threats = threats.Select(t => t.ToPayload()).ToArray(),
            events = ransomEvents.ToArray(),
        };
    }

    private static string? RunDefenderStatus() => Powershell.Run(
        "try { Get-MpComputerStatus | ForEach-Object { [pscustomobject]@{ " +
        "AMServiceEnabled=$_.AMServiceEnabled; RealTimeProtectionEnabled=$_.RealTimeProtectionEnabled; " +
        "AntivirusEnabled=$_.AntivirusEnabled; AntivirusSignatureVersion=$_.AntivirusSignatureVersion; " +
        "AMEngineVersion=$_.AMEngineVersion; " +
        "AntivirusSignatureLastUpdated=$(if($_.AntivirusSignatureLastUpdated){$_.AntivirusSignatureLastUpdated.ToString('o')}); " +
        "QuickScanEndTime=$(if($_.QuickScanEndTime){$_.QuickScanEndTime.ToString('o')}); " +
        "FullScanEndTime=$(if($_.FullScanEndTime){$_.FullScanEndTime.ToString('o')}) } } | ConvertTo-Json -Compress } catch { }");

    private static string? RunDefenderThreats() => Powershell.Run(
        "try { $cat=@{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $cat[[string]$_.ThreatID]=$_ }; " +
        "$out=Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { $t=$cat[[string]$_.ThreatID]; " +
        "[pscustomobject]@{ threatName=$(if($t){$t.ThreatName}else{[string]$_.ThreatID}); " +
        "severityId=$(if($t){$t.SeverityID}); statusId=$_.ThreatStatusID; process=$_.ProcessName; resources=$_.Resources } }; " +
        "if(-not $out){ $out=Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ " +
        "threatName=$_.ThreatName; severityId=$_.SeverityID; statusId=$_.ThreatStatusID } } }; " +
        "$out | ConvertTo-Json -Compress -Depth 4 } catch { }");

    private static string? RunSecurityCenter() => Powershell.Run(
        "try { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | " +
        "ForEach-Object { [pscustomobject]@{ displayName=$_.displayName; productState=$_.productState } } | " +
        "ConvertTo-Json -Compress } catch { }");
}

/// <summary>Esecuzione di uno script PowerShell con output JSON. Solo su Windows.</summary>
public static class Powershell
{
    public static string? Run(string script)
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            var psi = new ProcessStartInfo("powershell.exe",
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -")
            {
                RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true,
                UseShellExecute = false, CreateNoWindow = true, StandardOutputEncoding = Encoding.UTF8,
            };
            using var proc = Process.Start(psi);
            if (proc is null) return null;
            proc.StandardInput.Write(script);
            proc.StandardInput.Close();
            var outStr = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(60_000)) { try { proc.Kill(true); } catch { } return null; }
            outStr = outStr.Trim();
            return string.IsNullOrWhiteSpace(outStr) ? null : outStr;
        }
        catch (Exception ex) { Log.Warn($"PowerShell non eseguibile: {ex.Message}"); return null; }
    }
}
