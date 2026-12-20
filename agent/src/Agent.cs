using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>Percorsi fissi dell'agent sotto ProgramData. Nessun segreto in chiaro fuori da 'secrets'.</summary>
public static class AgentPaths
{
    public static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "AuxiliaSentinel", "BackupAgent");

    public static string Config => Path.Combine(Root, "config");
    public static string Secrets => Path.Combine(Root, "secrets");
    public static string Logs => Path.Combine(Root, "logs");
    public static string Jobs => Path.Combine(Root, "jobs");
    public static string Bin => Path.Combine(Root, "bin");
    public static string Cache => Path.Combine(Root, "cache");
    public static string Work => Path.Combine(Root, "work");

    public static void EnsureAll()
    {
        foreach (var d in new[] { Root, Config, Secrets, Logs, Jobs, Bin, Cache, Work })
            Directory.CreateDirectory(d);
        HardenSecrets();
    }

    /// <summary>La cartella segreti e' accessibile solo a SYSTEM e Amministratori (no utenti standard).</summary>
    private static void HardenSecrets()
    {
        if (!OperatingSystem.IsWindows()) return;
        try
        {
            var di = new DirectoryInfo(Secrets);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(true, false);
            foreach (var sid in new[]
            {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            })
            {
                sec.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            }
            di.SetAccessControl(sec);
        }
        catch { /* best-effort: non deve bloccare l'avvio */ }
    }

    /// <summary>rclone.exe accanto all'eseguibile (installato dall'MSI) o in ProgramData\bin.</summary>
    public static string RcloneExe
    {
        get
        {
            var beside = Path.Combine(AppContext.BaseDirectory, "rclone.exe");
            return File.Exists(beside) ? beside : Path.Combine(Bin, "rclone.exe");
        }
    }
    public static string IdentityFile => Path.Combine(Config, "identity.json");
    public static string ServerFile => Path.Combine(Config, "server.json");
    public static string AgentPfx => Path.Combine(Secrets, "agent.pfx");
    public static string AgentPfxPassFile => Path.Combine(Secrets, "agent.pfx.pass.dpapi");
}

/// <summary>Protezione segreti locali con DPAPI (ambito macchina).</summary>
public static class Dpapi
{
    public static void ProtectToFile(string path, byte[] plain)
    {
        var enc = ProtectedData.Protect(plain, null, DataProtectionScope.LocalMachine);
        File.WriteAllBytes(path, enc);
    }

    public static void ProtectStringToFile(string path, string plain)
        => ProtectToFile(path, Encoding.UTF8.GetBytes(plain));

    public static byte[] UnprotectFromFile(string path)
    {
        var enc = File.ReadAllBytes(path);
        return ProtectedData.Unprotect(enc, null, DataProtectionScope.LocalMachine);
    }

    public static string UnprotectStringFromFile(string path)
        => Encoding.UTF8.GetString(UnprotectFromFile(path));
}

/// <summary>Identita' persistente dell'agent (UUID indipendente dall'IP) e dati del server.</summary>
public sealed class AgentIdentity
{
    public string AgentId { get; set; } = "";
    public string? Hostname { get; set; }

    public static AgentIdentity LoadOrCreate()
    {
        AgentPaths.EnsureAll();
        if (File.Exists(AgentPaths.IdentityFile))
        {
            var id = JsonSerializer.Deserialize<AgentIdentity>(File.ReadAllText(AgentPaths.IdentityFile));
            if (id != null && !string.IsNullOrWhiteSpace(id.AgentId)) return id;
        }
        var created = new AgentIdentity { AgentId = Guid.NewGuid().ToString("D"), Hostname = Environment.MachineName };
        File.WriteAllText(AgentPaths.IdentityFile, JsonSerializer.Serialize(created, Json.Pretty));
        return created;
    }
}

public sealed class ServerConfig
{
    public string ServerUrl { get; set; } = "";       // es. https://sentinel.auxiliasistemi.it
    public string AgentUrl { get; set; } = "";         // canale agent mTLS, es. https://sentinel.auxiliasistemi.it:8443

    public static ServerConfig Load()
    {
        if (!File.Exists(AgentPaths.ServerFile)) throw new FileNotFoundException("Agent non arruolato (server.json assente). Eseguire 'enroll'.");
        return JsonSerializer.Deserialize<ServerConfig>(File.ReadAllText(AgentPaths.ServerFile))
               ?? throw new InvalidDataException("server.json non valido.");
    }

    public void Save() => File.WriteAllText(AgentPaths.ServerFile, JsonSerializer.Serialize(this, Json.Pretty));
}

public static class Json
{
    public static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    public static readonly JsonSerializerOptions Compact = new();
}

/// <summary>Log su file giornaliero + console. Mai segreti.</summary>
public static class Log
{
    private static readonly object Gate = new();

    public static void Write(string level, string msg)
    {
        var line = $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ} [{level}] {msg}";
        Console.WriteLine(line);
        try
        {
            AgentPaths.EnsureAll();
            var file = Path.Combine(AgentPaths.Logs, $"agent-{DateTime.UtcNow:yyyyMMdd}.log");
            lock (Gate) { File.AppendAllText(file, line + Environment.NewLine); }
        }
        catch { /* il log non deve mai far fallire l'operazione */ }
    }

    public static void Info(string m) => Write("INFO", m);
    public static void Warn(string m) => Write("WARN", m);
    public static void Error(string m) => Write("ERROR", m);
}
