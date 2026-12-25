// Copyright (c) 2024 All rights reserved
using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// The service's JSON provider matches keys whatever their case, so a hand-written "logging" or "jvm" is the group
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
        new ConfigurationBuilder().AddJenkinsConfigFile(ConfigPath, optional: false).Build().GetSection(ConfigKeys.Section);

    private string[] TopLevelKeys() =>
        JsonNode.Parse(File.ReadAllText(ConfigPath))!.AsObject().Select(p => p.Key).ToArray();

    [Fact]
    public void Set_data_directory_updates_a_lowercase_group_in_place()
    {
        File.WriteAllText(ConfigPath, """
            { "Version": 2, "folders": { "data": "C:\\Old" }, "jvm": { "Path": "C:\\jdk\\bin" }, "Telemetry": { "Enabled": false } }
            """);

        SecretWriter.SetDataDirectory(_tempDir, @"C:\New");

        var service = ServiceView();
        service[ConfigKeys.Folders.DataPath].Should().Be(@"C:\New");
        service[ConfigKeys.Jvm.PathPath].Should().Be(@"C:\jdk\bin");
        TopLevelKeys().Should().ContainSingle(k => string.Equals(k, ConfigKeys.Folders.Name, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_merge_sets_a_value_whose_key_is_spelt_in_another_case()
    {
        File.WriteAllText(ConfigPath, """
            { "Version": 2, "LOGGING": { "level": "Information", "COMPACT": true } }
            """);

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DebugMode = true });

        var service = ServiceView();
        service[ConfigKeys.Logging.LevelPath].Should().BeEquivalentTo(nameof(ServiceLogLevel.Debug));
        service[ConfigKeys.Logging.CompactPath].Should().BeEquivalentTo("true");
        TopLevelKeys().Should().ContainSingle(k => string.Equals(k, ConfigKeys.Logging.Name, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void A_full_write_keeps_the_settings_of_a_lowercase_group()
    {
        File.WriteAllText(ConfigPath, """
            { "Version": 2, "logging": { "level": "Debug" }, "jvm": { "path": "C:\\jdk\\bin" } }
            """);

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", agentName: null, javaPath: null);

        var service = ServiceView();
        service[ConfigKeys.Logging.LevelPath].Should().BeEquivalentTo("Debug", "the full write must not rebuild the file from defaults");
        service[ConfigKeys.Jvm.PathPath].Should().Be(@"C:\jdk\bin");
        SecretReference.Parse(service[ConfigKeys.Secret]).Payload.Should().Be("s");
        TopLevelKeys().Should().ContainSingle(k => string.Equals(k, ConfigKeys.Jvm.Name, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("""{ "Version": 2, "Jvm": { "Path": "SENTINEL_ONE", "path": "SENTINEL_TWO" } }""", "Jvm:path")]
    [InlineData("""{ "Jenkins": { "Agent": { "JavaPath": "SENTINEL_ONE", "javaPath": "SENTINEL_TWO" } } }""", "Jenkins:Agent:javaPath")]
    public void A_key_repeated_in_another_case_is_refused_by_path_and_the_file_left_alone(string original, string path)
    {
        File.WriteAllText(ConfigPath, original);

        var act = () => SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { DebugMode = true });

        var message = act.Should().Throw<InvalidOperationException>().Which.Message;
        message.Should().Contain(path).And.Contain("different case");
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
