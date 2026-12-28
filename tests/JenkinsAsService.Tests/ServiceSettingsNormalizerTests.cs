// Copyright (c) 2024 All rights reserved
using System.Text.Json.Nodes;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The normalizer and the version 1 upgrade it applies (#190).</summary>
public class ServiceSettingsNormalizerTests
{
    private static (JsonObject Root, IReadOnlyList<string> Removed, bool Changed, bool Upgraded) Normalize(string existing)
    {
        var (json, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(existing, out var upgraded);
        return (JsonNode.Parse(json)!.AsObject(), removed, changed, upgraded);
    }

    private static string? Text(JsonObject root, string path) =>
        ConfigSchema.Find(root, path) is { } node ? ConfigSchema.ScalarText(node) : null;

    // ─── Version 2 files ────────────────────────────────────────────────────

    [Fact]
    public void NothingIsAddedSoAnAbsentSettingKeepsTakingItsReleaseDefault()
    {
        var (root, removed, _, upgraded) = Normalize("""{"Url":"https://j:8443"}""");

        root.Select(p => p.Key).Should().Equal(ConfigKeys.Schema, ConfigKeys.Version, ConfigKeys.Url);
        removed.Should().BeEmpty();
        upgraded.Should().BeFalse();
    }

    [Theory]
    [InlineData("""{"Version":3,"Url":"https://j:8443","Future":{"Key":1}}""")]
    [InlineData("""{"Version":1,"Jenkins":{"Connection":{"Url":"https://j:8443"}}}""")]
    public void AFileDeclaringAFormatThisReleaseDoesNotReadIsLeftAsWritten(string existing)
    {
        // Pruned as version 2, the newer file would lose its unknown keys and the version 1 one its whole group.
        var (json, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(existing, out var upgraded);

        json.Should().Be(existing);
        removed.Should().BeEmpty();
        changed.Should().BeFalse();
        upgraded.Should().BeFalse();
    }

    [Fact]
    public void SchemaAndVersionAreStampedFirst()
    {
        var (root, _, changed, _) = Normalize("""{"Url":"https://j:8443","Version":2}""");

        changed.Should().BeTrue();
        root.ElementAt(0).Key.Should().Be(ConfigKeys.Schema);
        Text(root, ConfigKeys.Schema).Should().Be(ConfigKeys.SchemaUrl);
        root.ElementAt(1).Key.Should().Be(ConfigKeys.Version);
        Text(root, ConfigKeys.Version).Should().Be("2");
    }

    [Fact]
    public void AStampedFileIsUnchanged()
    {
        var first = ServiceSettingsNormalizer.NormalizeJson("""{"Url":"https://j:8443"}""", out _).Json;

        var (json, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(first, out var upgraded);

        changed.Should().BeFalse();
        upgraded.Should().BeFalse();
        removed.Should().BeEmpty();
        json.Should().Be(first);
    }

    [Fact]
    public void EveryValueSetIsKeptAsWrittenAMistypedOneToo()
    {
        var (root, removed, _, _) = Normalize(
            """{"Url":"https://j:8443","Secret":"tpm:x","Remoting":{"SocketTimeout":"soon"},"Jvm":{"Encoding":"Off"}}""");

        removed.Should().BeEmpty();
        Text(root, ConfigKeys.Secret).Should().Be("tpm:x");
        Text(root, ConfigKeys.Remoting.SocketTimeoutPath).Should().Be("soon", "the start refuses it by name");
        Text(root, ConfigKeys.Jvm.EncodingPath).Should().Be("Off");
    }

    [Fact]
    public void AKeyInAnotherCaseIsAKnownSettingAndKept()
    {
        // The configuration binder is case-insensitive, so this is the setting the service runs with.
        var (root, removed, _, _) = Normalize("""{"url":"https://j:8443","PROXY":{"url":"http://p:3128"}}""");

        removed.Should().BeEmpty();
        Text(root, ConfigKeys.Url).Should().Be("https://j:8443");
        Text(root, ConfigKeys.Proxy.UrlPath).Should().Be("http://p:3128");
    }

    [Fact]
    public void AnUnknownKeyIsPrunedAtAnyDepth()
    {
        var (root, removed, changed, _) = Normalize(
            """{"Version":2,"Url":"https://j:8443","Serilog":{"MinimumLevel":"Debug"},"Proxy":{"Url":"","LegacyFlag":true}}""");

        changed.Should().BeTrue();
        removed.Should().BeEquivalentTo("Serilog", "Proxy:LegacyFlag");
        root.ContainsKey("Serilog").Should().BeFalse();
        root["Proxy"]!.AsObject().ContainsKey("LegacyFlag").Should().BeFalse();
    }

    [Fact]
    public void NullValuesAreKeptSinceTheyReadAsTheDefault()
    {
        var (root, removed, _, _) = Normalize("""{"Url":"https://j:8443","Jvm":{"MaxHeap":null}}""");

        removed.Should().BeEmpty();
        root["Jvm"]!.AsObject().ContainsKey("MaxHeap").Should().BeTrue();
        TestSettings.Bind(root.ToJsonString()).Jvm.MaxHeap.Should().Be(new JvmSettings().MaxHeap);
    }

    [Fact]
    public void EmptyTextBecomesAStampedEmptyFile()
    {
        var (root, removed, changed, _) = Normalize("");

        changed.Should().BeTrue();
        removed.Should().BeEmpty();
        root.Select(p => p.Key).Should().Equal(ConfigKeys.Schema, ConfigKeys.Version);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("[]")]
    [InlineData("""{"Url":"a","Url":"b"}""")]
    [InlineData("""{"Jenkins":{"Secret":{"Value":"a","Mode":"Bogus"}}}""")]
    public void TextThatDoesNotParseIsLeftAsWrittenForTheStartToRefuse(string existing)
    {
        var (json, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(existing, out var upgraded);

        json.Should().Be(existing);
        removed.Should().BeEmpty();
        changed.Should().BeFalse();
        upgraded.Should().BeFalse();
    }

    [Fact]
    public void TheShippedAppsettingsIsAlreadyNormalized()
    {
        var shipped = File.ReadAllText(RepoFiles.ShippedAppSettings);

        var (_, removed, changed) = ServiceSettingsNormalizer.NormalizeJson(shipped, out var upgraded);

        changed.Should().BeFalse("the shipped appsettings.json must already be a stamped version 2 file");
        removed.Should().BeEmpty();
        upgraded.Should().BeFalse();
    }

    [Fact]
    public void TheShippedAppsettingsSetsNoDefaultSoEveryDefaultFollowsTheRelease()
    {
        var shipped = JsonNode.Parse(File.ReadAllText(RepoFiles.ShippedAppSettings))!.AsObject();

        shipped.Select(p => p.Key).Should().BeSubsetOf(
            [ConfigKeys.Schema, ConfigKeys.Version, ConfigKeys.Url, ConfigKeys.Secret]);
        TestSettings.Bind(shipped.ToJsonString()).Should().BeEquivalentTo(new ServiceSettings());
    }

    // ─── Version 1 files ────────────────────────────────────────────────────

    [Fact]
    public void AVersion1FileIsUpgradedAndSparse()
    {
        const string existing = """
            {"Jenkins":{
              "Connection":{"Url":"https://j:8443","Method":"Auto","ProxyBypass":"a.corp; b.corp","Tunnel":""},
              "Secret":{"Value":"blob","Mode":"Dpapi","DpapiScope":"User"},
              "Agent":{"Encoding":"UTF-8","JvmArguments":"-Xss2m \"-Dx=a b\"","TempDirectory":"temp",
                       "JarCheckIntervalMinutes":15,"JarUpdateIdleMinutes":45,"ExitOnOutOfMemory":true,"HeapDumpOnOutOfMemory":true},
              "Remoting":{"SocketTimeoutMs":60000},
              "Logging":{"DebugMode":true,"RetainedLogs":3},
              "Service":{"StopTimeoutSeconds":30,"Dependencies":"Tcpip;Dnscache"}},
             "Telemetry":{"Enabled":true}}
            """;

        var (root, _, changed, upgraded) = Normalize(existing);

        upgraded.Should().BeTrue();
        changed.Should().BeTrue();
        root.ContainsKey("Jenkins").Should().BeFalse();
        Text(root, ConfigKeys.Url).Should().Be("https://j:8443");
        Text(root, ConfigKeys.Secret).Should().Be(SecretReference.Format(SecretMode.Dpapi, DpapiScope.User, "blob"));
        root[ConfigKeys.Proxy.Name]![ConfigKeys.Proxy.Bypass]!.AsArray().Select(n => n!.GetValue<string>())
            .Should().Equal("a.corp", "b.corp");
        root[ConfigKeys.Jvm.Name]![ConfigKeys.Jvm.Arguments]!.AsArray().Select(n => n!.GetValue<string>())
            .Should().Equal("-Xss2m", "-Dx=a b");
        Text(root, ConfigKeys.Folders.TempPath).Should().Be("temp");
        Text(root, ConfigKeys.JarUpdate.IdleForPath).Should().Be("45m");
        Text(root, ConfigKeys.Jvm.OnOutOfMemoryPath).Should().Be(nameof(OutOfMemoryAction.Both));
        Text(root, ConfigKeys.Remoting.SocketTimeoutPath).Should().Be("60000ms");
        Text(root, ConfigKeys.Logging.LevelPath).Should().Be(nameof(ServiceLogLevel.Debug));
        Text(root, ConfigKeys.Service.StopTimeoutPath).Should().Be("30s");
        root[ConfigKeys.Service.Name]![ConfigKeys.Service.Dependencies]!.AsArray().Should().HaveCount(2);
        Text(root, ConfigKeys.Telemetry.EnabledPath).Should().Be("true");

        // Values equal to their version 2 default are not carried, so a later default reaches the agent.
        Text(root, ConfigKeys.Inbound.MethodPath).Should().BeNull();
        Text(root, ConfigKeys.Inbound.TunnelPath).Should().BeNull();
        Text(root, ConfigKeys.Jvm.EncodingPath).Should().BeNull();
        Text(root, ConfigKeys.JarUpdate.CheckEveryPath).Should().BeNull();
        Text(root, ConfigKeys.Logging.RetainedPath).Should().BeNull();
    }

    [Fact]
    public void AVersion1FileBindsToTheSameSettingsAsItsUpgrade()
    {
        const string existing = """{"Jenkins":{"Connection":{"Url":"https://j:8443","Proxy":"http://p:3128"},"Agent":{"MaxHeap":"1g"}}}""";

        var (root, _, _, _) = Normalize(existing);

        TestSettings.Bind(existing).Should().BeEquivalentTo(TestSettings.Bind(root.ToJsonString()));
    }

    [Theory]
    [InlineData("true", "Windows-ROOT")]
    [InlineData("false", "Off")]
    public void TheTrustStoreSwitchBecomesATypeKeepingWhatTheAgentRanWith(string stored, string expected)
    {
        var (root, _, _, _) = Normalize("""{"Jenkins":{"Agent":{"UseWindowsTrustStore":""" + stored + "}}}");

        Text(root, ConfigKeys.TrustStore.TypePath).Should().Be(expected);
    }

    [Fact]
    public void AnEmptyEncodingBecomesOffSoTheAgentKeepsTheJVMDefault()
    {
        var (root, _, _, _) = Normalize("""{"Jenkins":{"Agent":{"Encoding":""}}}""");

        Text(root, ConfigKeys.Jvm.EncodingPath).Should().Be(SettingValues.Off);
    }

    [Theory]
    [InlineData("101", "BlockRemoteDlls, PreferSystem32Dlls")]
    [InlineData("000", "Off")]
    [InlineData("AllowNetworkImages", "BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("garbage", "garbage")]   // not migrated, and not reset: it fails the start instead
    public void AnEarlierProtectionFormatIsRewrittenInTheNamedForm(string stored, string expected)
    {
        var (root, _, _, _) = Normalize($$"""{ "Jenkins": { "Hardening": { "ExternalDllExeProtection": "{{stored}}" } } }""");

        Text(root, ConfigKeys.ExternalDllExeProtection).Should().Be(expected);
    }

    [Fact]
    public void TheProtectionAtItsDefaultIsNotCarried()
    {
        var (root, _, _, _) = Normalize("""{ "Jenkins": { "Hardening": { "ExternalDllExeProtection": "111" } } }""");

        Text(root, ConfigKeys.ExternalDllExeProtection).Should().BeNull();
    }

    [Theory]
    [InlineData("""{ "Jenkins": { "Hardening": { "ProcessMitigations": "Off" } } }""", "Off")]
    [InlineData("""{ "Jenkins": { "Hardening": { "ProcessMitigations": "Off", "ExternalDllExeProtection": "BlockRemoteDlls" } } }""", "BlockRemoteDlls")]
    [InlineData("""{ "jenkins": { "hardening": { "processMitigations": "Off" } } }""", "Off")]
    public void TheProtectionsEarlierNameMovesAndTheNewerNameWins(string existing, string expected)
    {
        var (root, _, _, _) = Normalize(existing);

        Text(root, ConfigKeys.ExternalDllExeProtection).Should().Be(expected);
    }

    [Fact]
    public void AVersion1KeyThatNoLongerExistsIsDropped()
    {
        var (root, _, _, _) = Normalize("""{"Jenkins":{"Connection":{"Url":"https://j:8443"},"Bogus":{"X":1}},"Serilog":{}}""");

        root.Select(p => p.Key).Should().Equal(ConfigKeys.Schema, ConfigKeys.Version, ConfigKeys.Url);
    }
}
