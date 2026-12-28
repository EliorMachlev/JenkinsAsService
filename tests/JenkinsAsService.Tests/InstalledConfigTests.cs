// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Reading an installed appsettings.json for the CLI verbs: one exception filter for a file that cannot be read,
/// and the secret's protection read from its scheme.
/// </summary>
public sealed class InstalledConfigTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(
        Path.Join(Path.GetTempPath(), "JAS_Installed_" + Guid.NewGuid().ToString("N")[..8])).FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [InlineData("tpm:JenkinsAsService", SecretMode.Tpm)]
    [InlineData("TPM:JenkinsAsService", SecretMode.Tpm)]
    [InlineData("credman:JenkinsAsService/Secret", SecretMode.CredentialManager)]
    [InlineData("dpapi-user:AQAA", SecretMode.Dpapi)]
    [InlineData("env:JENKINS_SECRET", SecretMode.EnvironmentVariable)]
    [InlineData("abc123", SecretMode.Unprotected)]
    public void TheStoredModeIsTheSecretsSchemeMatchedCaseInsensitively(string secret, SecretMode expected)
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), $$"""{ "Version": 2, "Secret": "{{secret}}" }""");

        InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(_dir)).Should().Be(expected);
    }

    [Theory]
    [InlineData("""{ "Version": 2 }""")]
    [InlineData("""{ "Version": 2, "Secret": null }""")]
    [InlineData("""{ "Version": 2, "Secret": "" }""")]
    public void AConfigWithoutASecretHasNoStoredMode(string json)
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), json);

        InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(_dir)).Should().BeNull();
    }

    [Fact]
    public void InteractiveDefaultsReadALowerCaseMode()
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName),
            """{ "Version": 2, "Url": "https://jenkins:8443", "Secret": "tpm:JenkinsAsService" }""");

        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().Be("https://jenkins:8443");
        mode.Should().Be(SecretMode.Tpm);
    }

    [Fact]
    public void InteractiveDefaultsFallBackOnAMalformedConfigInsteadOfThrowing()
    {
        // ConfigurationBuilder reports a malformed file as InvalidDataException, which the old read let through.
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), """{ "Url": """);

        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out var agentName, out var javaPath, out var mode);

        (server, agentName, javaPath).Should().Be(("", "", ""));
        mode.Should().Be(SecretMode.Dpapi);
    }

    [Fact]
    public void AMalformedConfigReadsAsNullAndNamesTheFile()
    {
        // The one reader every verb uses, upgrade's secret check included, so none of them throws on a half-written file.
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Secret": """);
        var errors = new List<string>();

        InstalledConfig.TryReadJenkinsSection(_dir, errors.Add).Should().BeNull();

        errors.Should().ContainSingle().Which.Should().StartWith($"Could not read {ConfigKeys.FileName}");
    }

    [Fact]
    public void AMissingConfigReadsAsAnEmptySection()
    {
        var section = InstalledConfig.TryReadJenkinsSection(_dir, _ => throw new InvalidOperationException("no error expected"));

        section.Should().NotBeNull();
        section![ConfigKeys.Secret].Should().BeNull();
    }

    [Fact]
    public void InteractiveDefaultsForAMissingConfigAreEmptyWithDpapi()
    {
        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().BeEmpty();
        mode.Should().Be(SecretMode.Dpapi);
    }
}
