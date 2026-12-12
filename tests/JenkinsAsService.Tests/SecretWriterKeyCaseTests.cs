// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// The service's JSON provider matches keys whatever their case, so a hand-written "jenkins" or "agent" is the section
/// to the service. A write that looked it up case-sensitively added a second, canonically spelt one beside it, which the
/// provider then refused as a repeated key, so the service did not start.
/// </summary>
public sealed class SecretWriterKeyCaseTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_KeyCase_");

    public void Dispose() => _tempDir.Dispose();

    private string ConfigPath => SecretWriter.ConfigPath(_tempDir);

    // What the service binds, through its own provider: throws on a key repeated in another case.
    private IConfigurationSection ServiceView() =>
        new ConfigurationBuilder().AddJsonFile(ConfigPath).Build().GetSection(ConfigKeys.Section);

    private string[] TopLevelKeys() =>
        JsonNode.Parse(File.ReadAllText(ConfigPath))!.AsObject().Select(p => p.Key).ToArray();

    [Fact]
    public void Set_data_directory_updates_a_lowercase_section_in_place()
    {
        File.WriteAllText(ConfigPath, """
            { "jenkins": { "agent": { "dataDirectory": "C:\\Old", "JavaPath": "C:\\jdk\\bin" } }, "Telemetry": { "Enabled": false } }
            """);

        SecretWriter.SetDataDirectory(_tempDir, @"C:\New");

        var service = ServiceView();
        service[ConfigKeys.Agent.DataDirectoryPath].Should().Be(@"C:\New");
        service[ConfigKeys.Agent.JavaPathPath].Should().Be(@"C:\jdk\bin");
        TopLevelKeys().Should().BeEquivalentTo([ConfigKeys.Section, "Telemetry"]);
    }

    [Fact]
    public void A_merge_sets_a_value_whose_key_is_spelt_in_another_case()
    {
        File.WriteAllText(ConfigPath, """
            { "JENKINS": { "LOGGING": { "debugmode": false, "CompactLog": true } } }
            """);

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DebugMode = true });

        var service = ServiceView();
        service[ConfigKeys.Logging.DebugModePath].Should().Be("True");
        service[ConfigKeys.Logging.CompactLogPath].Should().Be("True");
    }

    [Fact]
    public void A_full_write_keeps_the_settings_of_a_lowercase_section()
    {
        File.WriteAllText(ConfigPath, """
            { "jenkins": { "logging": { "DebugMode": true }, "agent": { "javaPath": "C:\\jdk\\bin" } } }
            """);

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", agentName: null, javaPath: null);

        var service = ServiceView();
        service[ConfigKeys.Logging.DebugModePath].Should().Be("True", "the full write must not rebuild the section from defaults");
        service[ConfigKeys.Agent.JavaPathPath].Should().Be(@"C:\jdk\bin");
        service[ConfigKeys.Secret.ValuePath].Should().Be("s");
        TopLevelKeys().Should().ContainSingle(k => string.Equals(k, ConfigKeys.Section, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_key_repeated_in_another_case_is_refused_by_path_and_the_file_left_alone()
    {
        const string original = """
            { "Jenkins": { "Agent": { "JavaPath": "SENTINEL_ONE", "javaPath": "SENTINEL_TWO" } } }
            """;
        File.WriteAllText(ConfigPath, original);

        var act = () => SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DebugMode = true });

        var message = act.Should().Throw<InvalidOperationException>().Which.Message;
        message.Should().Contain("Jenkins:Agent:javaPath").And.Contain("different case");
        message.Should().NotContain("SENTINEL");
        File.ReadAllText(ConfigPath).Should().Be(original);
    }

    [Fact]
    public void A_case_variant_inside_an_array_is_found()
    {
        File.WriteAllText(ConfigPath, """
            { "Other": [ { "a": 1, "A": 2 } ] }
            """);

        var act = () => SecretWriter.SetDataDirectory(_tempDir, @"C:\New");

        act.Should().Throw<InvalidOperationException>().WithMessage("*Other:0:A*");
    }
}
