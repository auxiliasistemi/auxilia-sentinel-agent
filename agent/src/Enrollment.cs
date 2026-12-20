using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace AuxiliaSentinel.BackupAgent;

/// <summary>
/// Arruolamento dell'agent: genera chiave + CSR, chiama /v1/enroll col token, salva il
/// certificato client mTLS in un PFX protetto da DPAPI. Nessun segreto in chiaro su disco.
/// </summary>
public static class Enrollment
{
    public static async Task EnrollAsync(string serverUrl, string token)
    {
        AgentPaths.EnsureAll();
        var id = AgentIdentity.LoadOrCreate();
        var hostname = Environment.MachineName;
        var os = Inventory.OsDescription();

        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest($"CN={hostname}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var csrPem = req.CreateSigningRequestPem();

        var payload = new Dictionary<string, string?>
        {
            ["token"] = token.Trim(),
            ["csr"] = csrPem,
            ["hostname"] = hostname,
            ["os"] = os,
            ["version"] = AgentInfo.Version,
        };

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        var resp = await http.PostAsJsonAsync($"{serverUrl.TrimEnd('/')}/v1/enroll", payload);
        var text = await resp.Content.ReadAsStringAsync();
        if (!resp.IsSuccessStatusCode)
            throw new InvalidOperationException($"Arruolamento rifiutato ({(int)resp.StatusCode}): {text}");

        using var doc = JsonDocument.Parse(text);
        var root = doc.RootElement;
        var certPem = root.GetProperty("certificate").GetString()
                      ?? throw new InvalidDataException("Risposta senza certificato.");
        var agentUrl = root.TryGetProperty("agent_url", out var au) ? au.GetString() : null;

        // Combina certificato firmato + chiave privata locale -> PFX, protetto con DPAPI.
        using var certOnly = X509Certificate2.CreateFromPem(certPem);
        using var certWithKey = certOnly.CopyWithPrivateKey(rsa);
        var pfxPass = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));
        var pfxBytes = certWithKey.Export(X509ContentType.Pfx, pfxPass);
        File.WriteAllBytes(AgentPaths.AgentPfx, pfxBytes);
        Dpapi.ProtectStringToFile(AgentPaths.AgentPfxPassFile, pfxPass);

        new ServerConfig
        {
            ServerUrl = serverUrl.TrimEnd('/'),
            AgentUrl = string.IsNullOrWhiteSpace(agentUrl) ? DeriveAgentUrl(serverUrl) : agentUrl!.TrimEnd('/'),
        }.Save();

        Log.Info($"Arruolamento completato: agent {id.AgentId} ({hostname}).");
    }

    private static string DeriveAgentUrl(string serverUrl)
    {
        var u = new Uri(serverUrl);
        return $"https://{u.Host}:8443";
    }
}
