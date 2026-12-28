using System.Text.Json;
using AuxiliaSentinel.BackupAgent;
using Xunit;

namespace AuxiliaSentinel.BackupAgent.Tests;

// Test dei parser del modulo sicurezza (funzioni pure): mappano l'output reale di Microsoft Defender
// e di Windows Security Center nei campi attesi dal server. La raccolta vera richiede Windows ed è
// eseguita a parte; qui si verifica la logica di interpretazione, eseguita dalla CI.

public class DefenderStatusTests
{
    private static JsonElement J(string s) => JsonDocument.Parse(s).RootElement;

    [Fact]
    public void ParseStatus_Defender_Attivo()
    {
        var p = DefenderParser.ParseStatus(J("""
        { "AMServiceEnabled": true, "RealTimeProtectionEnabled": true, "AntivirusEnabled": true,
          "AntivirusSignatureVersion": "1.403.2140.0", "AMEngineVersion": "1.1.24010.10",
          "AntivirusSignatureLastUpdated": "2026-12-20T08:00:00.0000000Z",
          "QuickScanEndTime": "2026-12-27T03:00:00Z", "FullScanEndTime": null }
        """));
        Assert.True(p.Present);
        Assert.Equal("defender", p.ProductKind);
        Assert.True(p.RealtimeEnabled);
        Assert.Equal("running", p.ServiceState);
        Assert.Equal("1.403.2140.0", p.SignatureVersion);
        Assert.StartsWith("2026-12-20", p.SignatureDate);
        Assert.Null(p.LastFullScan);
    }

    [Fact]
    public void ParseStatus_RealtimeSpento()
    {
        var p = DefenderParser.ParseStatus(J("""
        { "AMServiceEnabled": true, "RealTimeProtectionEnabled": false, "AntivirusEnabled": true }
        """));
        Assert.True(p.Present);
        Assert.False(p.RealtimeEnabled);
        Assert.Contains("disattivata", p.Detail);
    }

    [Fact]
    public void ParseStatus_LegacyDateFormat()
    {
        // ConvertTo-Json di PowerShell 5.1 può emettere "/Date(ms)/": va comunque interpretato.
        var p = DefenderParser.ParseStatus(J("""
        { "AMServiceEnabled": true, "AntivirusSignatureLastUpdated": "/Date(1766217600000)/" }
        """));
        Assert.NotNull(p.SignatureDate);
        Assert.StartsWith("2025-12", p.SignatureDate);   // 2025-12-20 UTC
    }
}

public class DefenderThreatTests
{
    private static JsonElement J(string s) => JsonDocument.Parse(s).RootElement;

    [Fact]
    public void ParseThreats_AttivaCritica()
    {
        var list = DefenderParser.ParseThreats(J("""
        [ { "threatName": "Ransom:Win32/Conti", "severityId": 5, "statusId": 1,
            "process": "evil.exe", "resources": ["file:_C:\\tmp\\x.exe"] } ]
        """));
        var t = Assert.Single(list);
        Assert.Equal("ransomware", t.Category);
        Assert.Equal("critical", t.Severity);
        Assert.Equal("active", t.State);
        Assert.Equal("evil.exe", t.Process);
        Assert.Equal("C:\\tmp\\x.exe", t.FilePath);
    }

    [Fact]
    public void ParseThreats_Neutralizzata_SingoloOggetto()
    {
        var list = DefenderParser.ParseThreats(J("""
        { "threatName": "Trojan:Win32/Emotet", "severityId": 4, "statusId": 2 }
        """));
        var t = Assert.Single(list);
        Assert.Equal("trojan", t.Category);
        Assert.Equal("high", t.Severity);
        Assert.Equal("neutralized", t.State);
        Assert.Equal("rimossa", t.AvAction);
    }

    [Fact]
    public void ParseThreats_IgnoraSenzaNome()
    {
        Assert.Empty(DefenderParser.ParseThreats(J("""[ { "severityId": 4 } ]""")));
    }

    [Theory]
    [InlineData("Ransom:Win32/X", "ransomware")]
    [InlineData("Trojan:Win32/X", "trojan")]
    [InlineData("PUA:Win32/X", "pua")]
    [InlineData("Worm:Win32/X", "worm")]
    [InlineData("Backdoor:Win32/X", "backdoor")]
    [InlineData("Qualcosa", "qualcosa")]
    public void CategoryFromName(string name, string expected)
        => Assert.Equal(expected, DefenderParser.CategoryFromName(name));

    [Theory]
    [InlineData(1, "low")]
    [InlineData(2, "medium")]
    [InlineData(4, "high")]
    [InlineData(5, "critical")]
    [InlineData(null, "medium")]
    public void SeverityMapping(int? id, string expected)
        => Assert.Equal(expected, DefenderParser.Severity(id));

    [Theory]
    [InlineData(1, "active")]
    [InlineData(2, "neutralized")]
    [InlineData(3, "quarantined")]
    [InlineData(103, "removal_failed")]
    [InlineData(999, "detected")]
    public void StateMapping(int id, string expected)
        => Assert.Equal(expected, DefenderParser.State(id));
}

public class SecurityCenterTests
{
    private static JsonElement J(string s) => JsonDocument.Parse(s).RootElement;

    [Fact]
    public void ParseThirdParty_RilevatoStatoNonVerificabile()
    {
        var p = SecurityCenterParser.ParseFirstThirdParty(J("""
        [ { "displayName": "ESET Endpoint Security", "productState": 266240 } ]
        """));
        Assert.NotNull(p);
        Assert.True(p!.Present);
        Assert.Equal("third_party", p.ProductKind);
        Assert.Null(p.RealtimeEnabled);   // §248: stato non dedotto
        Assert.Contains("non verificabile", p.Detail);
    }

    [Fact]
    public void ParseThirdParty_IgnoraDefender()
    {
        var p = SecurityCenterParser.ParseFirstThirdParty(J("""
        [ { "displayName": "Windows Defender", "productState": 397568 } ]
        """));
        Assert.Null(p);   // Defender è gestito dal collector dedicato
    }

    [Fact]
    public void AnyProduct()
    {
        Assert.True(SecurityCenterParser.AnyProduct(J("""[ { "displayName": "ESET" } ]""")));
        Assert.False(SecurityCenterParser.AnyProduct(J("[]")));
    }
}

public class SecurityConfigTests
{
    private static JsonElement J(string s) => JsonDocument.Parse(s).RootElement;

    [Fact]
    public void Parse_LeggeModuliAbilitati()
    {
        var cfg = SecurityConfig.Parse(J("""
        { "modules": { "backup": true, "antivirus": true, "vulnerability": false } }
        """));
        Assert.True(cfg.Enabled("antivirus"));
        Assert.True(cfg.Enabled("backup"));
        Assert.False(cfg.Enabled("vulnerability"));
        Assert.False(cfg.Enabled("inesistente"));
    }
}
