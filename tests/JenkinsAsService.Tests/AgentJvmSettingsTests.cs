// Copyright (c) 2024 All rights reserved
using System.Text;
using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// The agent JVM settings (Agent:MaxHeap / ExitOnOutOfMemory / HeapDumpOnOutOfMemory / Encoding) through every
/// layer that names them: binding, the startup validator, the upgrade reconcile, the config writer and the
/// update-secret CLI. The defaults are the point of several of these: an upgraded config must not change
/// behaviour, while a new one gets UTF-8.
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class AgentJvmSettingsTests : IDisposable
{
    private readonly string _tempDir =
        Path.Combine(Path.GetTempPath(), "JAS_Jvm_" + Guid.NewGuid().ToString("N")[..8]);

    public AgentJvmSettingsTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    // ─── Binding and defaults ────────────────────────────────────────────────

    [Fact]
    public void The_settings_bind_from_the_agent_section()
    {
        const string json = """
        { "Jenkins": { "Agent": { "MaxHeap": "1g", "ExitOnOutOfMemory": true, "HeapDumpOnOutOfMemory": true, "Encoding": "windows-1252" } } }
        """;

        var agent = Bind(json).Agent;

        agent.MaxHeap.Should().Be("1g");
        agent.ExitOnOutOfMemory.Should().BeTrue();
        agent.HeapDumpOnOutOfMemory.Should().BeTrue();
        agent.Encoding.Should().Be("windows-1252");
    }

    [Fact]
    public void The_poco_defaults_preserve_existing_behaviour()
    {
        var agent = new AgentSettings();

        agent.MaxHeap.Should().BeEmpty("the JVM's own heap default");
        agent.ExitOnOutOfMemory.Should().BeFalse("opt-in: it changes what an OOM does");
        agent.HeapDumpOnOutOfMemory.Should().BeFalse("opt-in: a dump is as large as the heap");
        agent.Encoding.Should().BeEmpty("a config written before the setting existed keeps the JVM default");
    }

    [Fact]
    public void The_shipped_appsettings_json_defaults_a_new_config_to_utf8()
    {
        var agent = new ConfigurationBuilder().AddJsonFile(FindRepoFile("src", "JenkinsAsService", "appsettings.json"))
            .Build().GetSection(ConfigKeys.Section).Get<ServiceSettings>()!.Agent;

        agent.Encoding.Should().Be("UTF-8");
        agent.MaxHeap.Should().BeEmpty();
        agent.ExitOnOutOfMemory.Should().BeFalse();
        agent.HeapDumpOnOutOfMemory.Should().BeFalse();
    }

    [Fact]
    public void An_upgrade_adds_the_keys_at_their_behaviour_preserving_values()
    {
        const string existing = """{"Jenkins":{"Agent":{"JavaPath":"C:/jdk/bin"}}}""";

        var (merged, added, _) = ServiceSettingsNormalizer.NormalizeJson(existing);
        var agent = JsonNode.Parse(merged)!["Jenkins"]!["Agent"]!;

        added.Should().Contain(["Jenkins:Agent:MaxHeap", "Jenkins:Agent:ExitOnOutOfMemory",
            "Jenkins:Agent:HeapDumpOnOutOfMemory", "Jenkins:Agent:Encoding"]);
        agent["MaxHeap"]!.GetValue<string>().Should().BeEmpty();
        agent["ExitOnOutOfMemory"]!.GetValue<bool>().Should().BeFalse();
        agent["HeapDumpOnOutOfMemory"]!.GetValue<bool>().Should().BeFalse();
        agent["Encoding"]!.GetValue<string>().Should().BeEmpty("an upgrade must not silently switch the agent to UTF-8");
    }

    [Fact]
    public void An_upgrade_preserves_values_already_set()
    {
        const string existing = """{"Jenkins":{"Agent":{"MaxHeap":"2g","ExitOnOutOfMemory":true,"Encoding":"UTF-8"}}}""";

        var agent = JsonNode.Parse(ServiceSettingsNormalizer.NormalizeJson(existing).mergedJson)!["Jenkins"]!["Agent"]!;

        agent["MaxHeap"]!.GetValue<string>().Should().Be("2g");
        agent["ExitOnOutOfMemory"]!.GetValue<bool>().Should().BeTrue();
        agent["Encoding"]!.GetValue<string>().Should().Be("UTF-8");
    }

    // ─── Startup validation ──────────────────────────────────────────────────

    [Theory]
    [InlineData("1024", "", "Agent:MaxHeap")]
    [InlineData("lots", "", "Agent:MaxHeap")]
    [InlineData("", "UTF 8", "Agent:Encoding")]
    [InlineData("", "-Xmx9t", "Agent:Encoding")]
    public void A_malformed_value_fails_startup_naming_the_setting_not_the_value(string maxHeap, string encoding, string setting)
    {
        var settings = ValidSettings();
        settings.Agent.MaxHeap = maxHeap;
        settings.Agent.Encoding = encoding;

        var act = () => ServiceSettingsValidator.Validate(settings);

        var message = act.Should().Throw<InvalidOperationException>().Which.Message;
        message.Should().Contain(setting);
        var offending = maxHeap.Length > 0 ? maxHeap : encoding;
        message.Should().NotContain(offending);
    }

    [Fact]
    public void Valid_and_empty_values_pass_startup_validation()
    {
        var settings = ValidSettings();
        settings.Agent.MaxHeap = "512m";
        settings.Agent.Encoding = "UTF-8";
        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();

        ((Action)(() => ServiceSettingsValidator.Validate(ValidSettings()))).Should().NotThrow();
    }

    // ─── Config writer ───────────────────────────────────────────────────────

    [Fact]
    public void A_first_write_gives_a_new_config_utf8_and_the_opt_in_defaults()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var agent = ReadAgent();
        agent.Encoding.Should().Be(SecretWriter.NewConfigEncoding);
        agent.MaxHeap.Should().BeEmpty();
        agent.ExitOnOutOfMemory.Should().BeFalse();
        agent.HeapDumpOnOutOfMemory.Should().BeFalse();
    }

    [Fact]
    public void A_full_write_over_a_config_from_before_the_setting_keeps_the_jvm_default()
    {
        WriteJson("""{"Jenkins":{"Agent":{"JavaPath":""}}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        ReadAgent().Encoding.Should().BeEmpty("re-running update-secret must not change an existing install's encoding");
    }

    [Fact]
    public void A_full_write_preserves_existing_values()
    {
        WriteJson("""{"Jenkins":{"Agent":{"MaxHeap":"2g","ExitOnOutOfMemory":true,"HeapDumpOnOutOfMemory":true,"Encoding":"windows-1252"}}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var agent = ReadAgent();
        agent.MaxHeap.Should().Be("2g");
        agent.ExitOnOutOfMemory.Should().BeTrue();
        agent.HeapDumpOnOutOfMemory.Should().BeTrue();
        agent.Encoding.Should().Be("windows-1252");
    }

    [Fact]
    public void A_merge_applies_supplied_fields_and_leaves_the_rest()
    {
        WriteJson("""{"Jenkins":{"Agent":{"MaxHeap":"2g","Encoding":"UTF-8"}}}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { ExitOnOutOfMemory = true, Encoding = "" });

        var agent = ReadAgent();
        agent.MaxHeap.Should().Be("2g", "not supplied, so unchanged");
        agent.ExitOnOutOfMemory.Should().BeTrue();
        agent.Encoding.Should().BeEmpty("an empty field value is a real value: the JVM default");
    }

    // ─── update-secret ───────────────────────────────────────────────────────

    [Fact]
    public void The_options_parse_into_their_fields()
    {
        var parsed = Parse("--max-heap", "1g", "--exit-on-oom", "true", "--heap-dump-on-oom", "1", "--encoding", "UTF-8");

        parsed.Should().NotBeNull();
        parsed!.MaxHeap.Should().Be("1g");
        parsed.ExitOnOutOfMemory.Should().BeTrue();
        parsed.HeapDumpOnOutOfMemory.Should().BeTrue();
        parsed.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void The_short_aliases_are_stable()
    {
        UpdateSecretCommand.Aliases["--max-heap"].Should().Be("--max");
        UpdateSecretCommand.Aliases["--exit-on-oom"].Should().Be("--e");
        UpdateSecretCommand.Aliases["--heap-dump-on-oom"].Should().Be("--hd", "chosen, so --help keeps --h");
        UpdateSecretCommand.Aliases["--encoding"].Should().Be("--en");
        UpdateSecretCommand.Aliases["--help"].Should().Be("--h");

        var parsed = Parse("--max", "512m", "--e", "1", "--hd", "0", "--en", "UTF-8");
        parsed!.MaxHeap.Should().Be("512m");
        parsed.ExitOnOutOfMemory.Should().BeTrue();
        parsed.HeapDumpOnOutOfMemory.Should().BeFalse();
        parsed.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void Empty_is_unset_and_default_clears()
    {
        // Empty is what an untouched installer field sends: not applied. "default" is the way to write the JVM default.
        var unset = Parse("--max-heap", "", "--encoding", "");
        unset!.MaxHeap.Should().BeNull();
        unset.Encoding.Should().BeNull();

        var cleared = Parse("--max-heap", "default", "--encoding", "DEFAULT");
        cleared!.MaxHeap.Should().BeEmpty();
        cleared.Encoding.Should().BeEmpty();
    }

    [Theory]
    [InlineData("--max-heap", "1024")]
    [InlineData("--max-heap", "1m")]
    [InlineData("--encoding", "UTF 8")]
    [InlineData("--exit-on-oom", "maybe")]
    [InlineData("--heap-dump-on-oom", "maybe")]
    public void A_malformed_value_is_a_hard_error(string option, string value)
    {
        Parse(option, value).Should().BeNull();
    }

    [Fact]
    public void The_help_text_documents_every_option()
    {
        UpdateSecretCommand.UsageText.Should().Contain("--max, --max-heap")
            .And.Contain("--e, --exit-on-oom")
            .And.Contain("--hd, --heap-dump-on-oom")
            .And.Contain("--en, --encoding");
    }

    [Fact]
    public void A_merge_run_writes_the_settings()
    {
        WriteJson("""{"Jenkins":{"Agent":{"Encoding":"UTF-8"}}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--max-heap", "768m", "--exit-on-oom", "1",
             "--heap-dump-on-oom", "", "--encoding", ""],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var agent = ReadAgent();
        agent.MaxHeap.Should().Be("768m");
        agent.ExitOnOutOfMemory.Should().BeTrue();
        agent.HeapDumpOnOutOfMemory.Should().BeFalse("an unticked installer box arrives empty and means false");
        agent.Encoding.Should().Be("UTF-8", "an empty --encoding is unset, not cleared");
    }

    [Fact]
    public void A_full_silent_write_applies_the_settings_too()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected",
             "--max-heap", "1g", "--encoding", "default"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var agent = ReadAgent();
        agent.MaxHeap.Should().Be("1g");
        agent.Encoding.Should().BeEmpty("default overrides the new-config UTF-8");
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static UpdateSecretCommand.ParseState? Parse(params string[] options) =>
        UpdateSecretCommand.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", .. options]);

    private static ServiceSettings ValidSettings() => new()
    {
        Connection = new() { Url = "https://jenkins.example.com:8443" },
        Secret = new() { Value = "secret" }
    };

    private static ServiceSettings Bind(string json) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build()
            .GetSection(ConfigKeys.Section).Get<ServiceSettings>() ?? new ServiceSettings();

    private void WriteJson(string json) => File.WriteAllText(SecretWriter.ConfigPath(_tempDir), json);

    private AgentSettings ReadAgent() => Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir))).Agent;

    private static string FindRepoFile(params string[] segments)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.Join([dir.FullName, .. segments]);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException(string.Join('/', segments));
    }
}
