using Microsoft.Extensions.Hosting;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>
/// Servizio di fondo: heartbeat/inventario periodico verso Sentinel.
/// L'esecuzione dei job pianificati dal server arriva in Fase 2.
/// </summary>
public sealed class Worker : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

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
}
