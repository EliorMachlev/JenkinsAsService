// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Reading an installed appsettings.json for the CLI verbs: one exception filter for a file that cannot be read,
/// and one Secret:Mode parse, case-insensitive as the service binds it.
/// </summary>
public sealed class InstalledConfigTests : IDisposable
{
    private readonly string _dir = Directory.CreateDirectory(
        Path.Join(Path.GetTempPath(), "JAS_Installed_" + Guid.NewGuid().ToString("N")[..8])).FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    [InlineData("Tpm", SecretMode.Tpm)]
    [InlineData("tpm", SecretMode.Tpm)]
    [InlineData("CREDENTIALMANAGER", SecretMode.CredentialManager)]
    [InlineData(" Dpapi ", SecretMode.Dpapi)]
    public void A_stored_mode_is_matched_case_insensitively(string value, SecretMode expected) =>
        InstalledConfig.ParseSecretMode(value).Should().Be(expected);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Plaintext")]
    [InlineData("42")]
    public void A_stored_mode_that_names_no_mode_is_null(string? value) =>
        InstalledConfig.ParseSecretMode(value).Should().BeNull();

    [Fact]
    public void Interactive_defaults_read_a_lower_case_mode()
    {
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName),
            """{ "Jenkins": { "Connection": { "Url": "https://jenkins:8443" }, "Secret": { "Mode": "tpm" } } }""");

        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().Be("https://jenkins:8443");
        mode.Should().Be(SecretMode.Tpm);
    }

    [Fact]
    public void Interactive_defaults_fall_back_on_a_malformed_config_instead_of_throwing()
    {
        // ConfigurationBuilder reports a malformed file as InvalidDataException, which the old read let through.
        File.WriteAllText(Path.Join(_dir, ConfigKeys.FileName), """{ "Jenkins": { "Connection": """);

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
        section![ConfigKeys.Secret.ValuePath].Should().BeNull();
    }

    [Fact]
    public void Interactive_defaults_for_a_missing_config_are_empty_with_Dpapi()
    {
        UpdateSecretCommand.TryReadExistingConfig(_dir, out var server, out _, out _, out var mode);

        server.Should().BeEmpty();
        mode.Should().Be(SecretMode.Dpapi);
    }
}
