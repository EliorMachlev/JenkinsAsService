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
    public void The_stored_mode_is_the_secrets_scheme_matched_case_insensitively(string secret, SecretMode expected)
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), $$"""{ "Version": 2, "Secret": "{{secret}}" }""");

        InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(_dir)).Should().Be(expected);
    }

    [Theory]
    [InlineData("""{ "Version": 2 }""")]
    [InlineData("""{ "Version": 2, "Secret": null }""")]
    [InlineData("""{ "Version": 2, "Secret": "" }""")]
    public void A_config_without_a_secret_has_no_stored_mode(string json)
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), json);

        InstalledConfig.StoredSecretMode(InstalledConfig.TryReadJenkinsSection(_dir)).Should().BeNull();
    }

    [Fact]
    public void Interactive_defaults_read_a_lower_case_mode()
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName),
            """{ "Version": 2, "Url": "https://jenkins:8443", "Secret": "tpm:JenkinsAsService" }""");

        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().Be("https://jenkins:8443");
        mode.Should().Be(SecretMode.Tpm);
    }

    [Fact]
    public void Interactive_defaults_fall_back_on_a_malformed_config_instead_of_throwing()
    {
        // ConfigurationBuilder reports a malformed file as InvalidDataException, which the old read let through.
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), """{ "Url": """);

        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out var agentName, out var javaPath, out var mode);

        (server, agentName, javaPath).Should().Be(("", "", ""));
        mode.Should().Be(SecretMode.Dpapi);
    }

    [Fact]
    public void A_malformed_config_reads_as_null_and_names_the_file()
    {
        // The one reader every verb uses, upgrade's secret check included, so none of them throws on a half-written file.
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Secret": """);
        var errors = new List<string>();

        InstalledConfig.TryReadJenkinsSection(_dir, errors.Add).Should().BeNull();

        errors.Should().ContainSingle().Which.Should().StartWith($"Could not read {ConfigKeys.FileName}");
    }

    [Fact]
    public void A_missing_config_reads_as_an_empty_section()
    {
        var section = InstalledConfig.TryReadJenkinsSection(_dir, _ => throw new InvalidOperationException("no error expected"));

        section.Should().NotBeNull();
        section![ConfigKeys.Secret].Should().BeNull();
    }

    [Fact]
    public void Interactive_defaults_for_a_missing_config_are_empty_with_Dpapi()
    {
        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().BeEmpty();
        mode.Should().Be(SecretMode.Dpapi);
    }
}
