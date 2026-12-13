// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class SecretWriterNormalizeTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Norm_");
    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    public void Dispose() => _tempDir.Dispose();

    private JsonElement Jenkins() =>
        JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement.GetProperty("Jenkins");

    [Fact]
    public void Adds_missing_keys_and_preserves_secret()
    {
        File.WriteAllText(ConfigPath, """{"Jenkins":{"Secret":{"Value":"keep","Mode":"Tpm"}}}""");

        var (added, _) = SecretWriter.NormalizeConfig(_tempDir);

        added.Should().NotBeEmpty();
        Jenkins().GetProperty("Secret").GetProperty("Value").GetString().Should().Be("keep");
        Jenkins().GetProperty("Recovery").GetProperty("MaxRetries").GetInt32().Should().Be(0);
    }

    [Fact]
    public void Prunes_unknown_keys()
    {
        File.WriteAllText(ConfigPath,
            """{"Jenkins":{"Secret":{"Value":"s","LegacyFlag":true}},"Serilog":{"X":1}}""");

        var (_, removed) = SecretWriter.NormalizeConfig(_tempDir);

        removed.Should().Contain("Serilog").And.Contain("Jenkins:Secret:LegacyFlag");
        var root = JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement;
        root.TryGetProperty("Serilog", out _).Should().BeFalse();
        Jenkins().GetProperty("Secret").TryGetProperty("LegacyFlag", out _).Should().BeFalse();
    }

    [Fact]
    public void No_change_leaves_file_untouched()
    {
        // First normalize brings the file to schema; the second must not rewrite it.
        File.WriteAllText(ConfigPath, """{"Jenkins":{"Secret":{"Value":"s"}}}""");
        SecretWriter.NormalizeConfig(_tempDir);
        var afterFirst = File.ReadAllText(ConfigPath);

        var (added, removed) = SecretWriter.NormalizeConfig(_tempDir);

        added.Should().BeEmpty();
        removed.Should().BeEmpty();
        File.ReadAllText(ConfigPath).Should().Be(afterFirst, "an unchanged reconcile must not rewrite the file");
    }

    /// <summary>
    /// An EDEP migration adds and removes no schema path, so it once never reached the file and the service warned
    /// about the old form at every start.
    /// </summary>
    [Theory]
    [InlineData("ProcessMitigations", "Off", "Off")]
    [InlineData("ProcessMitigations", "011", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("ExternalDllExeProtection", "111", "All")]
    [InlineData("ExternalDllExeProtection", "AllowNetworkImages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("ExternalDllExeProtection", "111", "All", false)] // hand-written as a JSON number
    [InlineData("ProcessMitigations", "111", "All", false)]
    public void An_edep_migration_alone_is_written(string key, string stored, string expected, bool quoted = true)
    {
        File.WriteAllText(ConfigPath, """{"Jenkins":{"Secret":{"Value":"s"}}}""");
        SecretWriter.NormalizeConfig(_tempDir); // bring every other key to schema first
        var atSchema = File.ReadAllText(ConfigPath);
        var edited = atSchema.Replace("\"ExternalDllExeProtection\": \"All\"", $"\"{key}\": {(quoted ? $"\"{stored}\"" : stored)}",
            StringComparison.Ordinal);
        edited.Should().NotBe(atSchema, "the test must actually plant the old form");
        File.WriteAllText(ConfigPath, edited);

        var (added, removed) = SecretWriter.NormalizeConfig(_tempDir);

        added.Should().BeEmpty();
        removed.Should().BeEmpty();
        var hardening = Jenkins().GetProperty("Hardening");
        hardening.GetProperty("ExternalDllExeProtection").GetString().Should().Be(expected);
        hardening.TryGetProperty("ProcessMitigations", out _).Should().BeFalse();
    }

    /// <summary>D2: a fresh install wrote <c>"Remoting": {}</c> where the shipped appsettings.json lists every knob.</summary>
    [Fact]
    public void A_fresh_write_lists_every_remoting_key_at_its_default()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var remoting = Jenkins().GetProperty("Remoting");
        var defaults = new RemotingSettings();
        remoting.GetProperty(ConfigKeys.Remoting.SocketTimeoutMs).GetInt32().Should().Be(defaults.SocketTimeoutMs);
        remoting.GetProperty(ConfigKeys.Remoting.FailOnSocketTimeout).GetBoolean().Should().BeFalse();
        remoting.GetProperty(ConfigKeys.Remoting.DisableNioChannelHub).GetBoolean().Should().BeFalse();
    }

    /// <summary>
    /// D2: the section a write builds takes its keys from the POCO schema, not from a list of its own, so a
    /// setting added to ServiceSettings reaches a written config without touching SecretWriter.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void The_section_a_write_builds_has_every_schema_key(bool existing)
    {
        var section = SecretWriter.BuildJenkinsSection("c", SecretMode.Unprotected, "https://j:8443", null, null,
            DpapiScope.Machine, null, existing ? new System.Text.Json.Nodes.JsonObject() : null);

        var schema = ServiceSettingsNormalizer.Defaults(new ServiceSettings());
        section.Select(p => p.Key).Should().BeEquivalentTo(schema.Select(p => p.Key));
        foreach (var (name, expected) in schema)
        {
            section[name]!.AsObject().Select(p => p.Key).Should().BeEquivalentTo(
                expected!.AsObject().Select(p => p.Key), $"section {name}");
        }
    }

    [Fact]
    public void A_mistyped_remoting_value_is_kept_as_written_not_replaced_by_its_default()
    {
        File.WriteAllText(ConfigPath, """{"Jenkins":{"Remoting":{"SocketTimeoutMs":"soon","FailOnSocketTimeout":"true"}}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var remoting = Jenkins().GetProperty("Remoting");
        remoting.GetProperty(ConfigKeys.Remoting.SocketTimeoutMs).GetString().Should().Be("soon",
            "a write never replaces a mistyped value silently; update-secret refuses it before writing");
        remoting.GetProperty(ConfigKeys.Remoting.FailOnSocketTimeout).GetBoolean().Should().BeTrue(
            "the binder accepts \"true\" for a bool, so the value is kept, as ExistingValue does everywhere");
    }
}
