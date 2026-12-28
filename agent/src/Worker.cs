using Microsoft.Extensions.Hosting;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>
/// Servizio di fondo: heartbeat/inventario periodico verso Sentinel.
/// L'esecuzione dei job pianificati dal server arriva in Fase 2.
/// </summary>
public sealed class Worker : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan SecurityInterval = TimeSpan.FromMinutes(15);
    private DateTime _lastSecurity = DateTime.MinValue;
    private readonly RansomwareMonitor _ransomware = new();   // stato snapshot tra un ciclo e l'altro

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        Log.Info($"Servizio {AgentInfo.ServiceName} v{AgentInfo.Version} avviato.");
        AgentIdentity.LoadOrCreate();

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var srv = ServerConfig.Load();
                using var client = new SentinelClient(srv);
                var (ok, cmd) = await client.HeartbeatAsync(Inventory.OsDescription(), AgentInfo.Version);
                if (ok) Log.Info("Heartbeat inviato." + (cmd != null ? $" Comando ricevuto: {cmd}" : ""));
                else Log.Warn("Heartbeat non riuscito.");

                // Scarica la configurazione dei backup gestiti dalla console ed esegue quelli dovuti.
                await ConfigSync.SyncAndRunAsync();

                // Security Center: raccolta periodica dei moduli di sicurezza abilitati (§2, §5-§11).
                // Isolata: un errore del modulo sicurezza non deve fermare backup/heartbeat (§1403).
                if (DateTime.UtcNow - _lastSecurity >= SecurityInterval)
                {
                    try { await CollectSecurityAsync(client); _lastSecurity = DateTime.UtcNow; }
                    catch (Exception ex) { Log.Warn($"Modulo sicurezza: {ex.Message}"); }
                }
            }
            catch (FileNotFoundException)
            {
                Log.Warn("Agent non ancora arruolato: in attesa del comando 'enroll'.");
            }
            catch (Exception ex)
            {
                Log.Warn($"Ciclo heartbeat: {ex.Message}");
            }

            try { await Task.Delay(Interval, stoppingToken); } catch (TaskCanceledException) { }
        }

        Log.Info("Servizio in arresto.");
    }

    private async Task CollectSecurityAsync(SentinelClient client)
    {
        var cfg = await client.GetSecurityConfigAsync();
        var payload = SecurityCollector.Collect(cfg, _ransomware);
        if (payload is null) return;   // nessun modulo attivo o nulla da inviare
        await client.SendSecurityAsync(payload);
        Log.Info("Stato di sicurezza inviato al Security Center.");
    }
}
