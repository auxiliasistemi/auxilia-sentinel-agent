using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>Client mTLS verso il canale agent del server Sentinel (:8443).</summary>
public sealed class SentinelClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly ServerConfig _srv;

    public SentinelClient(ServerConfig srv)
    {
        _srv = srv;
        var handler = new HttpClientHandler { ClientCertificateOptions = ClientCertificateOption.Manual };
        handler.ClientCertificates.Add(LoadClientCert());
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(120) };
    }

    public static X509Certificate2 LoadClientCert()
    {
        if (!File.Exists(AgentPaths.AgentPfx))
            throw new FileNotFoundException("Agent non arruolato: certificato assente. Eseguire 'enroll'.");
        var pass = Dpapi.UnprotectStringFromFile(AgentPaths.AgentPfxPassFile);
        return new X509Certificate2(AgentPaths.AgentPfx, pass,
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
    }

    public async Task<(bool ok, string? command)> HeartbeatAsync(string? os, string? version)
    {
        var body = new { os, version, hostname = Environment.MachineName };
        var resp = await _http.PostAsJsonAsync($"{_srv.AgentUrl}/v1/agent/heartbeat", body);
        if (!resp.IsSuccessStatusCode) return (false, null);
        try
        {
            var data = await resp.Content.ReadFromJsonAsync<Dictionary<string, object>>();
            string? cmd = data != null && data.TryGetValue("command", out var c) ? c?.ToString() : null;
            return (true, cmd);
        }
        catch { return (true, null); }
    }

    public async Task<JsonElement> GetBackupConfigAsync()
    {
        var resp = await _http.GetAsync($"{_srv.AgentUrl}/v1/agent/backup/config");
        resp.EnsureSuccessStatusCode();
        var text = await resp.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(text);
        return doc.RootElement.Clone();
    }

    public async Task RunAckAsync(string jobId, string runRequestId)
    {
        var resp = await _http.PostAsJsonAsync($"{_srv.AgentUrl}/v1/agent/backup/run-ack",
            new { jobId, runRequestId });
        resp.EnsureSuccessStatusCode();
    }

    public async Task SendReportAsync(object report)
    {
        var resp = await _http.PostAsJsonAsync($"{_srv.AgentUrl}/v1/agent/reports", new { reports = new[] { report } });
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Invio report fallito ({(int)resp.StatusCode}): {text}");
        Log.Info($"Report inviato a Sentinel: {text}");
    }

    /// <summary>Configurazione dei moduli di sicurezza abilitati per questo endpoint (§2).</summary>
    public async Task<SecurityConfig> GetSecurityConfigAsync()
    {
        var resp = await _http.GetAsync($"{_srv.AgentUrl}/v1/agent/security/config");
        resp.EnsureSuccessStatusCode();
        var text = await resp.Content.ReadAsStringAsync();
        using var doc = JsonDocument.Parse(text);
        return SecurityConfig.Parse(doc.RootElement);
    }

    /// <summary>Invia stato protezione, minacce ed eventi al Security Center.</summary>
    public async Task SendSecurityAsync(object payload)
    {
        var resp = await _http.PostAsJsonAsync($"{_srv.AgentUrl}/v1/agent/security/report", payload);
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Invio sicurezza fallito ({(int)resp.StatusCode}): {text}");
    }

    public void Dispose() => _http.Dispose();
}
