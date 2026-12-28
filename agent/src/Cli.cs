using System.Security.Cryptography;
using System.Text;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>Verbi da riga di comando (installazione/collaudo).</summary>
public static class Cli
{
    public static async Task<int> RunAsync(string[] args)
    {
        var verb = args[0].ToLowerInvariant();
        var opt = ParseOptions(args);
        switch (verb)
        {
            case "enroll":
                await Enrollment.EnrollAsync(Require(opt, "server"), Require(opt, "token"));
                Console.WriteLine("Arruolamento completato.");
                return 0;

            case "backup":
            {
                // --full (ex novo) oppure --incremental; in assenza vale il tipo impostato nel job.
                bool full = opt.ContainsKey("full") && !opt.ContainsKey("incremental");
                return await BackupRunner.RunAsync(Require(opt, "job"), full);
            }

            case "sync":
                await ConfigSync.SyncAndRunAsync();
                Console.WriteLine("Sincronizzazione della configurazione completata.");
                return 0;

            case "heartbeat":
            {
                var srv = ServerConfig.Load();
                using var c = new SentinelClient(srv);
                var (ok, cmd) = await c.HeartbeatAsync(Inventory.OsDescription(), AgentInfo.Version);
                Console.WriteLine(ok ? $"Heartbeat OK{(cmd != null ? $" (comando: {cmd})" : "")}" : "Heartbeat fallito.");
                return ok ? 0 : 1;
            }

            case "protect-password":
            {
                Console.Write("Password SMB (non verra' mostrata): ");
                var pw = ReadHidden();
                Console.WriteLine();
                var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(pw), null, DataProtectionScope.LocalMachine);
                Console.WriteLine("Valore cifrato da incollare nel campo \"PasswordEnc\" della destinazione del job:");
                Console.WriteLine(Convert.ToBase64String(enc));
                return 0;
            }

            case "security":
            {
                // Collaudo: raccoglie e mostra lo stato di sicurezza (non invia se --dry).
                var srv = ServerConfig.Load();
                using var c = new SentinelClient(srv);
                var cfg = await c.GetSecurityConfigAsync();
                var payload = SecurityCollector.Collect(cfg, new RansomwareMonitor());
                if (payload is null) { Console.WriteLine("Nessun modulo di sicurezza attivo o nulla da inviare."); return 0; }
                Console.WriteLine(System.Text.Json.JsonSerializer.Serialize(payload,
                    new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
                if (!opt.ContainsKey("dry")) { await c.SendSecurityAsync(payload); Console.WriteLine("Inviato al Security Center."); }
                return 0;
            }

            case "status":
            {
                var id = AgentIdentity.LoadOrCreate();
                Console.WriteLine($"Agent {id.AgentId} v{AgentInfo.Version}");
                Console.WriteLine(File.Exists(AgentPaths.AgentPfx) ? "Stato: ARRUOLATO" : "Stato: NON arruolato");
                Console.WriteLine($"rclone: {(File.Exists(AgentPaths.RcloneExe) ? AgentPaths.RcloneExe : "NON trovato")}");
                return 0;
            }

            case "check-obscure":
                // Collaudo: confrontare con l'output di 'rclone obscure <testo>' (devono essere intercambiabili).
                Console.WriteLine(RcloneObscure.Obscure(opt.TryGetValue("text", out var t) ? t : "test"));
                return 0;

            default:
                Console.WriteLine("Verbi disponibili:");
                Console.WriteLine("  enroll --server <url> --token <token>");
                Console.WriteLine("  backup --job <percorso.json>");
                Console.WriteLine("  heartbeat");
                Console.WriteLine("  security [--dry]");
                Console.WriteLine("  protect-password");
                Console.WriteLine("  status");
                return 1;
        }
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 1; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--")) continue;
            var key = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--")) { d[key] = args[i + 1]; i++; }
            else d[key] = "true";   // flag booleano (es. --full)
        }
        return d;
    }

    private static string Require(Dictionary<string, string> o, string k)
        => o.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v)
            ? v : throw new ArgumentException($"Parametro --{k} mancante.");

    private static string ReadHidden()
    {
        var sb = new StringBuilder();
        ConsoleKeyInfo k;
        while ((k = Console.ReadKey(true)).Key != ConsoleKey.Enter)
        {
            if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; }
            else if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
        }
        return sb.ToString();
    }
}
