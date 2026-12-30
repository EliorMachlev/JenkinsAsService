// Copyright (c) 2024 All rights reserved
using System.Text.Json.Nodes;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The agent JVM settings (Jvm:MaxHeap / OnOutOfMemory / Encoding) through every layer that names them: binding,
/// the startup validator, the config writer and the update-secret CLI. A key left out (or null) is the release
/// default (#190).
/// </summary>
[Collection(ConsoleCapture.Name)]
public sealed class AgentJvmSettingsTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Jvm_");

    public void Dispose() => _tempDir.Dispose();

    // ─── Binding and defaults ────────────────────────────────────────────────

    [Fact]
    public void TheSettingsBindFromTheJvmGroup()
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
    public void AVersion1AgentSectionBindsThroughTheUpgrade()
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
    public void TheReleaseDefaults()
    {
        var jvm = new JvmSettings();

        jvm.MaxHeap.Should().BeEmpty("the JVM's own heap default");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off, "opt-in: exit changes what an OOM does, a dump is as large as the heap");
        jvm.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void NullIsTheReleaseDefault()
    {
        const string json = """{ "Version": 2, "Jvm": { "MaxHeap": null, "OnOutOfMemory": null, "Encoding": null } }""";

        var jvm = TestSettings.Bind(json).Jvm;

        jvm.MaxHeap.Should().BeEmpty();
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off);
        jvm.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void TheShippedAppsettingsJsonSetsNoJvmSetting()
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
    public void AMalformedValueFailsStartupNamingTheSettingNotTheValue(string maxHeap, string encoding, string setting)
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
    public void ValidAndEmptyValuesPassStartupValidation()
    {
        var settings = TestSettings.Valid();
        settings.Jvm.MaxHeap = "512m";
        settings.Jvm.Encoding = "Off";
        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();

        ((Action)(() => ServiceSettingsValidator.Validate(TestSettings.Valid()))).Should().NotThrow();
    }

    // ─── Debugger ────────────────────────────────────────────────────────────

    [Theory]
    [InlineData("-agentlib:jdwp=transport=dt_socket,server=y,suspend=y,address=*:5005")]
    [InlineData("-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=5005")]
    [InlineData("-agentlib:JDWP=transport=dt_socket,server=y")]
    [InlineData("-Xrunjdwp:transport=dt_socket,server=y")]
    [InlineData(@"-agentpath:C:\jdk\bin\jdwp.dll=transport=dt_socket,server=y")]
    public void ADebuggerInTheJvmArgumentsFailsStartup(string option)
    {
        var settings = TestSettings.Valid();
        settings.Jvm.Arguments = ["-Xmx512m", option];

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().Throw<InvalidOperationException>()
            .Which.Message.Should().Contain("Jvm:Arguments").And.NotContain(option);
    }

    [Theory]
    [InlineData("-agentlib:hprof")]
    [InlineData(@"-agentpath:C:\jdwp\profiler.dll=file=jdwp.txt")]
    [InlineData("-Dnote=-agentlib:jdwp")]
    [InlineData("-javaagent:C:\\tools\\monitor.jar")]
    public void OtherAgentsAreNotTakenForADebugger(string option)
    {
        var settings = TestSettings.Valid();
        settings.Jvm.Arguments = [option];

        ((Action)(() => ServiceSettingsValidator.Validate(settings))).Should().NotThrow();
    }

    [Theory]
    [InlineData("JAVA_TOOL_OPTIONS", false, null, true)]
    [InlineData("_JAVA_OPTIONS", true, "_java_options", true)]
    [InlineData("JDK_JAVA_OPTIONS", false, null, true)]
    [InlineData("JAVA_TOOL_OPTIONS", true, null, false)]
    [InlineData("MAVEN_OPTS", false, null, false)]
    public void ADebuggerInAVariableIsRefusedOnlyWhenTheAgentsJavaWouldReadIt(
        string name, bool sanitize, string? allowed, bool refused)
    {
        var settings = TestSettings.Valid();
        settings.Environment.Sanitize = sanitize;
        settings.Environment.Allowed = allowed is null ? [] : [allowed];
        var environment = new Dictionary<string, string?> { [name] = "-Xmx1g '-agentlib:jdwp=server=y,suspend=y'" };

        var act = () => ServiceSettingsValidator.RefuseDebuggerInEnvironment(settings, environment);

        if (refused)
        {
            act.Should().Throw<InvalidOperationException>().Which.Message.Should().Contain(name);
        }
        else
        {
            act.Should().NotThrow();
        }

        environment.Should().ContainKey(name);
    }

    // ─── Config writer ───────────────────────────────────────────────────────

    [Fact]
    public void AFirstWriteLeavesTheJvmSettingsOut()
    {
        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        ReadRoot()["Jvm"].Should().BeNull("a setting at its release default is not written (#190)");
        var jvm = ReadJvm();
        jvm.Encoding.Should().Be("UTF-8");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Off);
    }

    [Fact]
    public void AFullWritePreservesExistingValues()
    {
        WriteJson("""{"Version":2,"Jvm":{"MaxHeap":"2g","OnOutOfMemory":"Both","Encoding":"windows-1252"}}""");

        SecretWriter.WriteConfig(_tempDir, "s", SecretMode.Unprotected, "https://jenkins:8443", null, null);

        var jvm = ReadJvm();
        jvm.MaxHeap.Should().Be("2g");
        jvm.OnOutOfMemory.Should().Be(OutOfMemoryAction.Both);
        jvm.Encoding.Should().Be("windows-1252");
    }

    [Fact]
    public void AMergeAppliesSuppliedFieldsAndLeavesTheRest()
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
    public void TheOptionsParseIntoTheirFields()
    {
        var parsed = Parse("--max-heap", "1g", "--exit-on-oom", "true", "--heap-dump-on-oom", "true", "--encoding", "UTF-8");

        parsed.Should().NotBeNull();
        parsed!.Fields.MaxHeap.Should().Be("1g");
        parsed.Fields.ExitOnOutOfMemory.Should().BeTrue();
        parsed.Fields.HeapDumpOnOutOfMemory.Should().BeTrue();
        parsed.Fields.Encoding.Should().Be("UTF-8");
    }

    [Fact]
    public void TheShortAliasesAreStable()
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
    public void EmptyIsUnsetAndDefaultClears()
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
    public void AMalformedValueIsAHardError(string option, string value)
    {
        Parse(option, value).Should().BeNull();
    }

    [Fact]
    public void TheHelpTextDocumentsEveryOption()
    {
        UpdateSecretOptions.UsageText.Should().Contain("--max, --max-heap")
            .And.Contain("--e, --exit-on-oom")
            .And.Contain("--hd, --heap-dump-on-oom")
            .And.Contain("--en, --encoding");
    }

    [Fact]
    public void AMergeRunWritesTheSettings()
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
    public void AFullSilentWriteAppliesTheSettingsToo()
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
