// Copyright (c) 2024 All rights reserved
using System.Text.Json.Nodes;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The agent JVM settings (Jvm:MaxHeap / OnOutOfMemory / Encoding) through every layer that names them: binding,
/// the startup validator, the config writer and the update-secret CLI. A key left out (or null) is the release
/// default (#190).
/// </summary>
[Collection(ConsoleCollection.Name)]
public sealed class AgentJvmSettingsTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Jvm_");

    public void Dispose() => _tempDir.Dispose();

    // ─── Binding and defaults ────────────────────────────────────────────────

    [Fact]
    public void The_settings_bind_from_the_jvm_group()
    {
        const string json = """
        { "Version": 2, "Jvm": { "MaxHeap": "1g", "OnOutOfMemory": "Both", "Encoding": "windows-1252" } }
        """;

        var jvm = TestSettings.Bind(json).Jvm;

        jvm.MaxHeap.Should().Be("1g");
        jvm.ExitOnOutOfMemory.Should().BeTrue();
        jvm.HeapDumpOnOutOfMemory.Should().BeTrue();
        jvm.Encoding.Should().Be("windows-1252");
    }

    [Fact]
    public void A_version_1_agent_section_binds_through_the_upgrade()
    {
        const string json = """
        { "Jenkins": { "Agent": { "MaxHeap": "1g", "ExitOnOutOfMemory": true, "HeapDumpOnOutOfMemory": false, "Encoding": "" } } }
        """;

        var jvm = TestSettings.Bind(json).Jvm;

        jvm.MaxHeap.Should().Be("1g");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Exit);
        jvm.EffectiveEncoding.Should().BeEmpty("an empty version 1 Encoding was the JVM default, now Off");
    }

    [Fact]
    public void The_release_defaults()
    {
        var jvm = new JvmSettings();

        jvm.MaxHeap.Should().BeEmpty("the JVM's own heap default");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off, "opt-in: exit changes what an OOM does, a dump is as large as the heap");
        jvm.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void Null_is_the_release_default()
    {
        const string json = """{ "Version": 2, "Jvm": { "MaxHeap": null, "OnOutOfMemory": null, "Encoding": null } }""";

        var jvm = TestSettings.Bind(json).Jvm;

        jvm.MaxHeap.Should().BeEmpty();
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off);
        jvm.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void The_shipped_appsettings_json_sets_no_jvm_setting()
    {
        var jvm = TestSettings.Bind(File.ReadAllText(RepoFiles.ShippedAppSettings)).Jvm;

        jvm.Encoding.Should().Be("UTF-8");
        jvm.MaxHeap.Should().BeEmpty();
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off);
    }

    // ─── Startup validation ──────────────────────────────────────────────────

    [Theory]
    [InlineData("1024", "UTF-8", "Jvm:MaxHeap")]
    [InlineData("lots", "UTF-8", "Jvm:MaxHeap")]
    [InlineData("", "UTF 8", "Jvm:Encoding")]
    [InlineData("", "-Xmx9t", "Jvm:Encoding")]
    public void A_malformed_value_fails_startup_naming_the_setting_not_the_value(string maxHeap, string encoding, string setting)
    {
        var settings = TestSettings.Valid();
        settings.Jvm.MaxHeap = maxHeap;
        settings.Jvm.Encoding = encoding;

        var act = () => ServiceSettingsValidator.Validate(settings);

        var message = act.Should().Throw<InvalidOperationException>().Which.Message;
        message.Should().Contain(setting);
        var offending = maxHeap.Length > 0 ? maxHeap : encoding;
        message.Should().NotContain(offending);
    }

    [Fact]
    public void Valid_and_empty_values_pass_startup_validation()
    {
        var settings = TestSettings.Valid();
        settings.Jvm.MaxHeap = "512m";
        settings.Jvm.Encoding = "Off";
        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();

        ((Action)(() => ServiceSettingsValidator.Validate(TestSettings.Valid()))).Should().NotThrow();
    }

    // ─── Config writer ───────────────────────────────────────────────────────

    [Fact]
    public void A_first_write_leaves_the_jvm_settings_out()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        ReadRoot()["Jvm"].Should().BeNull("a setting at its release default is not written (#190)");
        var jvm = ReadJvm();
        jvm.Encoding.Should().Be("UTF-8");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off);
    }

    [Fact]
    public void A_full_write_preserves_existing_values()
    {
        WriteJson("""{"Version":2,"Jvm":{"MaxHeap":"2g","OnOutOfMemory":"Both","Encoding":"windows-1252"}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var jvm = ReadJvm();
        jvm.MaxHeap.Should().Be("2g");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Both);
        jvm.Encoding.Should().Be("windows-1252");
    }

    [Fact]
    public void A_merge_applies_supplied_fields_and_leaves_the_rest()
    {
        WriteJson("""{"Version":2,"Jvm":{"MaxHeap":"2g","OnOutOfMemory":"HeapDump","Encoding":"windows-1252"}}""");

        SecretWriter.MergeConfig(_tempDir, new ConfigMergeFields { ExitOnOutOfMemory = true, Encoding = "" });

        var jvm = ReadJvm();
        jvm.MaxHeap.Should().Be("2g", "not supplied, so unchanged");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Both, "the heap dump was not supplied, so it stays on");
        ReadRoot()["Jvm"]!["Encoding"].Should().BeNull("an empty field value is the release default: the key is removed");
        jvm.Encoding.Should().Be("UTF-8");
    }

    // ─── update-secret ───────────────────────────────────────────────────────

    [Fact]
    public void The_options_parse_into_their_fields()
    {
        var parsed = Parse("--max-heap", "1g", "--exit-on-oom", "true", "--heap-dump-on-oom", "true", "--encoding", "UTF-8");

        parsed.Should().NotBeNull();
        parsed!.Fields.MaxHeap.Should().Be("1g");
        parsed.Fields.ExitOnOutOfMemory.Should().BeTrue();
        parsed.Fields.HeapDumpOnOutOfMemory.Should().BeTrue();
        parsed.Fields.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void The_short_aliases_are_stable()
    {
        UpdateSecretOptions.Aliases["--max-heap"].Should().Be("--max");
        UpdateSecretOptions.Aliases["--exit-on-oom"].Should().Be("--e");
        UpdateSecretOptions.Aliases["--heap-dump-on-oom"].Should().Be("--hd", "chosen, so --help keeps --h");
        UpdateSecretOptions.Aliases["--encoding"].Should().Be("--en");
        UpdateSecretOptions.Aliases["--help"].Should().Be("--h");

        var parsed = Parse("--max", "512m", "--e", "true", "--hd", "false", "--en", "UTF-8");
        parsed!.Fields.MaxHeap.Should().Be("512m");
        parsed.Fields.ExitOnOutOfMemory.Should().BeTrue();
        parsed.Fields.HeapDumpOnOutOfMemory.Should().BeFalse();
        parsed.Fields.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void Empty_is_unset_and_default_clears()
    {
        // Empty is what an untouched installer field sends: not applied. "default" removes the key (the release
        // default); Off is the JVM's own encoding.
        var unset = Parse("--max-heap", "", "--encoding", "");
        unset!.Fields.MaxHeap.Should().BeNull();
        unset.Fields.Encoding.Should().BeNull();

        var cleared = Parse("--max-heap", "default", "--encoding", "DEFAULT");
        cleared!.Fields.MaxHeap.Should().BeEmpty();
        cleared.Fields.Encoding.Should().BeEmpty();

        Parse("--encoding", "off")!.Fields.Encoding.Should().Be("off");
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
        UpdateSecretOptions.UsageText.Should().Contain("--max, --max-heap")
            .And.Contain("--e, --exit-on-oom")
            .And.Contain("--hd, --heap-dump-on-oom")
            .And.Contain("--en, --encoding");
    }

    [Fact]
    public void A_merge_run_writes_the_settings()
    {
        WriteJson("""{"Version":2,"Jvm":{"Encoding":"windows-1252"}}""");

        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--merge", "--max-heap", "768m", "--exit-on-oom", "true",
             "--heap-dump-on-oom", "", "--encoding", ""],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var jvm = ReadJvm();
        jvm.MaxHeap.Should().Be("768m");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Exit, "an unticked installer box arrives empty and means false");
        jvm.Encoding.Should().Be("windows-1252", "an empty --encoding is unset, not cleared");
    }

    [Fact]
    public void A_full_silent_write_applies_the_settings_too()
    {
        var code = UpdateSecretCommand.Run(
            [UpdateSecretCommand.Name, "--silent", "--secret", "s", "--url", "https://jenkins:8443", "--mode", "Unprotected",
             "--max-heap", "1g", "--encoding", "off"],
            _tempDir, TestVerifiers.AlwaysReachable());

        code.Should().Be(0);
        var jvm = ReadJvm();
        jvm.MaxHeap.Should().Be("1g");
        jvm.EffectiveEncoding.Should().BeEmpty("Off is the JVM's own encoding");
    }

    // ─── Helpers ─────────────────────────────────────────────────────────────

    private static UpdateSecretOptions.ParseState? Parse(params string[] options) =>
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--merge", .. options]);

    private void WriteJson(string json) => File.WriteAllText(SecretWriter.ConfigPath(_tempDir), json);

    private JsonObject ReadRoot() => JsonNode.Parse(File.ReadAllText(SecretWriter.ConfigPath(_tempDir)))!.AsObject();

    private JvmSettings ReadJvm() => TestSettings.Bind(File.ReadAllText(SecretWriter.ConfigPath(_tempDir))).Jvm;
}
