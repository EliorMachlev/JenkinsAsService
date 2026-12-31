// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary><c>TrustStore:Password</c> and the start-time check of <c>TrustStore:Path</c> (#231).</summary>
[Collection(ConsoleCapture.Name)]
public sealed class TrustStorePasswordTests : IDisposable
{
    private const string Existing =
        """{"Version":2,"Secret":"plain:s","TrustStore":{"Type":"PKCS12","Path":"ca.p12","Password":"plain:stored-form"}}""";

    private readonly string _dir = Directory.CreateTempSubdirectory("jas-truststore-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static ServiceSettings Settings(string type, string path = "ca.p12", string jvmArguments = "") => new()
    {
        Url = "https://ci:8443", Proxy = { ForAgent = false }, TrustStore = { Type = type, Path = path },
        Jvm = { Arguments = [.. AgentArgumentParser.Parse(jvmArguments)] },
    };

    // ─── The file ──────────────────────────────────────────────────────────────

    [Fact]
    public void AMissingFileIsRefused()
    {
        var path = Path.Join(_dir, "missing.p12");
        var act = () => TrustStoreRules.CheckFile(path);
        act.Should().Throw<InvalidOperationException>().WithMessage("*TrustStore:Path*missing.p12*does not exist*");
    }

    [Fact]
    public void AFolderIsRefused()
    {
        var act = () => TrustStoreRules.CheckFile(_dir);
        act.Should().Throw<InvalidOperationException>().WithMessage("*TrustStore:Path*is a folder*");
    }

    [Fact]
    public void AReadableFileIsAcceptedWhateverItHolds()
    {
        var path = Path.Join(_dir, "ca.p12");
        File.WriteAllText(path, "");
        var act = () => TrustStoreRules.CheckFile(path);
        act.Should().NotThrow("the JVM reads the content");
    }

    // ─── The JVM plan ──────────────────────────────────────────────────────────

    [Theory]
    [InlineData("PKCS12", false, true)]
    [InlineData("pkcs12", false, true)]
    [InlineData("PKCS12", true, false)]
    [InlineData("JKS", false, false)] // readable without its password
    public void OnlyAPkcs12FileWithoutAPasswordWarns(string type, bool hasPassword, bool warns)
    {
        var plan = AgentProxyJvmOptions.Build(Settings(type), false, _dir, hasTrustStorePassword: hasPassword);

        plan.Warnings.Any(w => w.Contains(ConfigKeys.TrustStore.PasswordPath, StringComparison.Ordinal)).Should().Be(warns);
        plan.PassTrustStorePassword.Should().Be(hasPassword);
        plan.TrustStoreFile.Should().Be(Path.Join(_dir, "ca.p12"));
        plan.Arguments.Should().NotContain(a => a.Contains("trustStorePassword", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("-Djavax.net.ssl.trustStorePassword=mine")]
    [InlineData("-Djavax.net.ssl.trustStore=mine.p12")]
    public void JvmArgumentsThatSetATrustStorePropertyWin(string own)
    {
        var plan = AgentProxyJvmOptions.Build(Settings("PKCS12", jvmArguments: own), false, _dir, hasTrustStorePassword: true);

        plan.PassTrustStorePassword.Should().BeFalse();
        plan.TrustStoreFile.Should().BeNull("the service's file is not used, so it is not checked");
    }

    [Fact]
    public void APkcs11PinIsPassedWithoutAFile()
    {
        var plan = AgentProxyJvmOptions.Build(Settings("PKCS11", path: ""), false, _dir, hasTrustStorePassword: true);

        plan.PassTrustStorePassword.Should().BeTrue();
        plan.TrustStoreFile.Should().BeNull();
    }

    [Fact]
    public void TheArgumentFileQuotesAndEscapesThePassword() =>
        AgentProxyJvmOptions.TrustStorePasswordArgumentFile("a \"b\\c")
            .Should().Be("\"-Djavax.net.ssl.trustStorePassword=a \\\"b\\\\c\"");

    // ─── Validation ────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("PKCS12", "ca.p12", true)]
    [InlineData("PKCS11", "", true)]
    [InlineData("Windows-ROOT", "", false)]
    [InlineData("Off", "", false)]
    [InlineData(null, "", false)]
    public void APasswordNeedsATypeThatTakesOne(string? type, string path, bool valid)
    {
        var problem = ServiceSettingsValidator.TrustStoreProblem(new() { Type = type, Path = path, Password = "plain:stored-form" });
        (problem is null).Should().Be(valid);
    }

    [Fact]
    public void ATrustStoreFileTheServiceDeletesIsRefused()
    {
        var act = () => ServiceSettingsValidator.RefuseServiceFileInputs(
            Settings("PKCS12", AgentSecretFile.TrustStoreArgsFileName), _dir);
        act.Should().Throw<InvalidOperationException>().WithMessage("*TrustStore:Path*");
    }

    // ─── update-secret ─────────────────────────────────────────────────────────

    private (int Code, string? Password) Merge(params string[] options)
    {
        var config = SecretWriter.ConfigPath(_dir);
        File.WriteAllText(config, Existing);
        var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, "--silent", "--merge", .. options], _dir,
            TestVerifiers.AlwaysReachable());
        using var json = JsonDocument.Parse(File.ReadAllText(config));
        return (code, json.RootElement.TryGetProperty("TrustStore", out var store)
                      && store.TryGetProperty("Password", out var password) ? password.GetString() : null);
    }

    [Fact]
    public void AMergeReplacesThePassword()
    {
        var (code, password) = Merge("--trust-store-password", "new");
        code.Should().Be(0);
        password.Should().EndWith("new");
    }

    [Fact]
    public void AMergeReadsThePasswordFromAVariable()
    {
        const string variable = "JAS_TEST_TRUSTSTORE_PASSWORD";
        Environment.SetEnvironmentVariable(variable, "from-env");
        try
        {
            var (code, password) = Merge("--trust-store-password-env", variable);
            code.Should().Be(0);
            password.Should().EndWith("from-env");
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, null);
        }
    }

    [Fact]
    public void AnUnrelatedMergeKeepsThePassword() => Merge("--trust-store-path", "other.p12").Should().Be((0, "plain:stored-form"));

    [Fact]
    public void ATypeWithoutAPasswordClearsIt()
    {
        var (code, password) = Merge("--trust-store", "Off", "--trust-store-path", "default");
        code.Should().Be(0);
        password.Should().BeNullOrEmpty();
    }

    [Fact]
    public void BothPasswordSourcesAreRefused() =>
        Merge("--trust-store-password", "a", "--trust-store-password-env", "B").Should().Be((1, "plain:stored-form"));
}
