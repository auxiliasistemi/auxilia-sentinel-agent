using System.Text.Json;
using AuxiliaSentinel.BackupAgent;
using Xunit;

namespace AuxiliaSentinel.BackupAgent.Tests;

// Test della logica pura del modulo ransomware: confronto snapshot, euristica estensioni, file
// sentinella, parsing configurazione. La scansione reale del filesystem richiede Windows ed è a parte.

public class SuspiciousExtensionsTests
{
    [Theory]
    [InlineData(".locked", true)]
    [InlineData(".wncry", true)]
    [InlineData(".lockbit", true)]
    [InlineData(".docx", false)]
    [InlineData(".pdf", false)]
    public void IsKnown(string ext, bool expected) => Assert.Equal(expected, SuspiciousExtensions.IsKnown(ext));

    [Theory]
    [InlineData(".docx", false)]   // comune
    [InlineData(".jpeg", false)]
    [InlineData(".xyz", false)]    // troppo corta (<4)
    [InlineData(".zzzzz", true)]   // insolita, lunghezza plausibile
    public void IsUnusual(string ext, bool expected) => Assert.Equal(expected, SuspiciousExtensions.IsUnusual(ext));
}

public class ScannerTests
{
    private static Dictionary<string, FileMeta> Snap(params (string path, string ext, long size, long mtime)[] rows)
    {
        var d = new Dictionary<string, FileMeta>(System.StringComparer.OrdinalIgnoreCase);
        foreach (var r in rows) d[r.path] = new FileMeta(r.ext, r.size, r.mtime);
        return d;
    }

    [Fact]
    public void Diff_RilevaCambiCreazioniEstensioni()
    {
        var prev = Snap(("a.txt", ".txt", 10, 1), ("b.txt", ".txt", 10, 1));
        var cur = Snap(("a.txt", ".txt", 20, 2),           // modificato
                       ("c.locked", ".locked", 5, 3),       // creato con estensione nota
                       ("d.locked", ".locked", 5, 3));       // creato con estensione nota
        // b.txt sparito -> changedOrDeleted include a (modificato) + b (cancellato) = 2
        var diff = RansomwareScanner.Diff(prev, cur);
        Assert.Equal(2, diff.ChangedOrDeleted);
        Assert.Equal(2, diff.Created);
        Assert.Equal(2, diff.NewExtensions[".locked"]);
    }

    [Fact]
    public void Detect_SoprasogliaApreSegnali()
    {
        var cfg = new RansomwareConfig { MassChangeThreshold = 100, NewExtensionThreshold = 25 };
        var diff = new DiffResult { ChangedOrDeleted = 150, Created = 40,
            NewExtensions = new() { [".locked"] = 30, [".txt"] = 5 } };
        var sig = RansomwareScanner.Detect(diff, cfg);
        Assert.Contains(sig, s => s.code == "ransom_mass_change");
        Assert.Contains(sig, s => s.code == "ransom_extensions" && s.severity == "high");  // .locked è nota
        Assert.DoesNotContain(sig, s => s.detail.Contains(".txt"));                          // sotto soglia
    }

    [Fact]
    public void Detect_SottoSogliaNessunSegnale()
    {
        var cfg = new RansomwareConfig { MassChangeThreshold = 100, NewExtensionThreshold = 25 };
        var diff = new DiffResult { ChangedOrDeleted = 10, Created = 3, NewExtensions = new() { [".locked"] = 2 } };
        Assert.Empty(RansomwareScanner.Detect(diff, cfg));
    }
}

public class SentinelTests
{
    [Fact]
    public void Intact_RiconosceContenutoOriginale()
    {
        Assert.True(Sentinel.Intact(Sentinel.Content));
        Assert.False(Sentinel.Intact("contenuto cifrato dal ransomware"));
    }
}

public class RansomwareConfigTests
{
    [Fact]
    public void From_UsaFallbackSenzaConfig()
    {
        var rc = RansomwareConfig.From(null, new[] { "C:\\dati", "C:\\dati" });
        Assert.Single(rc.Folders);
        Assert.Equal("C:\\dati", rc.Folders[0]);
        Assert.False(rc.Sentinel);
    }

    [Fact]
    public void From_LeggeConfigServer()
    {
        var rc = RansomwareConfig.From("""{"folders":["D:\\share"],"sentinel":true,"mass_change_threshold":50}""",
            new[] { "C:\\ignorato" });
        Assert.Equal(new[] { "D:\\share" }, rc.Folders);
        Assert.True(rc.Sentinel);
        Assert.Equal(50, rc.MassChangeThreshold);
    }

    [Fact]
    public void SecurityConfig_EsponeConfigPerModulo()
    {
        var cfg = SecurityConfig.Parse(JsonDocument.Parse("""
        { "modules": { "ransomware": true }, "config": { "ransomware": { "sentinel": true } } }
        """).RootElement);
        Assert.True(cfg.Enabled("ransomware"));
        Assert.Contains("sentinel", cfg.ModuleConfigRaw("ransomware"));
    }
}
