using AuxiliaSentinel.BackupAgent;
using Xunit;

namespace AuxiliaSentinel.BackupAgent.Tests;

public class RcloneObscureTests
{
    [Theory]
    [InlineData("P@ssw0rd-123!")]
    [InlineData("")]
    [InlineData("àèìòù-ß-日本語")]
    [InlineData("una password abbastanza lunga con spazi e simboli #%&/()=?")]
    public void ObscureThenReveal_ReturnsOriginal(string plain)
    {
        var obscured = RcloneObscure.Obscure(plain);
        Assert.NotEqual(plain, obscured);          // deve essere offuscata
        Assert.DoesNotContain("+", obscured);      // base64url: niente + o /
        Assert.DoesNotContain("/", obscured);
        Assert.Equal(plain, RcloneObscure.Reveal(obscured));   // round-trip corretto
    }

    [Fact]
    public void Obscure_IsNotDeterministic()
    {
        // IV casuale: due offuscamenti della stessa password sono diversi ma si rivelano uguali.
        var a = RcloneObscure.Obscure("stessa");
        var b = RcloneObscure.Obscure("stessa");
        Assert.NotEqual(a, b);
        Assert.Equal(RcloneObscure.Reveal(a), RcloneObscure.Reveal(b));
    }
}

public class JobConfigTests
{
    [Fact]
    public void Defaults_AreIncremental()
    {
        var j = new JobConfig();
        Assert.Equal("incremental", j.BackupType);
        Assert.Equal(445, j.Destination.Port);
    }
}
