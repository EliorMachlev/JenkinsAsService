// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public sealed class SecretWriterNormalizeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Norm_");
    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Root() => JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement;

    [Fact]
    public void AVersion1FileIsRewrittenAsVersion2KeepingTheSecret()
    {
        File.WriteAllText(ConfigPath, """{"Jenkins":{"Secret":{"Value":"keep","Mode":"Tpm"}}}""");

        var (upgraded, removed) = SecretWriter.NormalizeConfig(_tempDir);

        upgraded.Should().BeTrue();
        removed.Should().BeEmpty();
        Root().GetProperty(ConfigKeys.Version).GetInt32().Should().Be(ServiceSettings.CurrentVersion);
        Root().GetProperty(ConfigKeys.Secret).GetString().Should().Be(
            SecretReference.Format(SecretMode.Tpm, DpapiScope.Machine, "keep"));
        Root().TryGetProperty("Jenkins", out _).Should().BeFalse();
    }

    [Fact]
    public void PrunesUnknownKeys()
    {
        File.WriteAllText(ConfigPath, """{"Version":2,"Secret":"s","Proxy":{"LegacyFlag":true},"Serilog":{"X":1}}""");

        var (_, removed) = SecretWriter.NormalizeConfig(_tempDir);

        removed.Should().BeEquivalentTo("Serilog", "Proxy:LegacyFlag");
        Root().TryGetProperty("Serilog", out _).Should().BeFalse();
        Root().GetProperty("Proxy").TryGetProperty("LegacyFlag", out _).Should().BeFalse();
    }

    [Fact]
    public void NoChangeLeavesFileUntouched()
    {
        File.WriteAllText(ConfigPath, """{"Secret":"s"}""");
        SecretWriter.NormalizeConfig(_tempDir);
        var afterFirst = File.ReadAllText(ConfigPath);
        var written = File.GetLastWriteTimeUtc(ConfigPath);

        var (upgraded, removed) = SecretWriter.NormalizeConfig(_tempDir);

        upgraded.Should().BeFalse();
        removed.Should().BeEmpty();
        File.ReadAllText(ConfigPath).Should().Be(afterFirst, "an unchanged reconcile must not rewrite the file");
        File.GetLastWriteTimeUtc(ConfigPath).Should().Be(written);
    }

    [Fact]
    public void AMissingFileIsLeftMissing()
    {
        SecretWriter.NormalizeConfig(_tempDir).Should().Be((false, (IReadOnlyList<string>)[]));
        File.Exists(ConfigPath).Should().BeFalse();
    }

    /// <summary>A fresh write is sparse: every setting it does not set takes its release default (#190).</summary>
    [Fact]
    public void AFreshWriteHoldsOnlyWhatItSets()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        Root().EnumerateObject().Select(p => p.Name).Should().BeSubsetOf(
            [ConfigKeys.Schema, ConfigKeys.Version, ConfigKeys.Url, ConfigKeys.Secret]);
        Root().GetProperty(ConfigKeys.Url).GetString().Should().Be("https://jenkins:8443");
    }

    [Fact]
    public void AMistypedValueIsKeptAsWrittenNotReplacedByItsDefault()
    {
        File.WriteAllText(ConfigPath, """{"Version":2,"Remoting":{"SocketTimeout":"soon","FailOnSocketTimeout":"true"}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var remoting = Root().GetProperty(ConfigKeys.Remoting.Name);
        remoting.GetProperty(ConfigKeys.Remoting.SocketTimeout).GetString().Should().Be("soon",
            "a write never replaces a mistyped value silently; update-secret refuses it before writing");
        remoting.GetProperty(ConfigKeys.Remoting.FailOnSocketTimeout).ValueKind.Should().NotBe(JsonValueKind.Undefined);
    }
}
