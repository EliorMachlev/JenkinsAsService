// Copyright (c) 2024 All rights reserved

using System.Text.Json.Nodes;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace JenkinsAsService.Tests;

/// <summary>The settings written to the log at each start: complete, marked set or default, and free of credentials.</summary>
public class EffectiveSettingsLogTests
{
    private const string Sentinel = "S3ntinel-value";
    private static readonly string[] CredentialWords = ["Secret", "Password", "Header", "Token", "Credential"];

    private sealed class CollectingSink : ILogEventSink
    {
        public List<string> Lines { get; } = [];

        public void Emit(LogEvent logEvent) =>
            Lines.Add(logEvent.RenderMessage(System.Globalization.CultureInfo.InvariantCulture).Replace("\"", ""));
    }

    private static List<string> Written(string json, LogEventLevel level)
    {
        var sink = new CollectingSink();
        using var log = new LoggerConfiguration().MinimumLevel.Is(level).WriteTo.Sink(sink).CreateLogger();
        var section = Section(json);
        EffectiveSettingsLog.Write(log, section.Get<ServiceSettings>() ?? new ServiceSettings(), section);
        return sink.Lines;
    }

    private static IConfigurationSection Section(string json) => new ConfigurationBuilder()
        .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
        .Build().GetSection(ConfigKeys.Section);

    private static Dictionary<string, string> Describe(string json)
    {
        var section = Section(json);
        return EffectiveSettingsLog.Describe(section.Get<ServiceSettings>() ?? new ServiceSettings(), section)
            .ToDictionary(
                e => e.Group == EffectiveSettingsLog.RootGroup ? e.Setting : $"{e.Group}:{e.Setting}",
                e => $"{e.Value} ({e.Origin})");
    }

    [Fact]
    public void EverySettingIsListedAsDefaultWhenNoneIsSet()
    {
        var expected = ConfigSchema.Defaults().SelectMany(p =>
            p.Value is JsonObject group ? group.Select(s => $"{p.Key}:{s.Key}") : [p.Key]);

        var settings = Describe("{}");

        settings.Keys.Should().BeEquivalentTo(expected);
        settings.Values.Should().OnlyContain(v => v.EndsWith(" (default)"));
    }

    [Fact]
    public void InformationListsOnlyWhatWasSetUnderItsGroup() =>
        Written("""{ "AgentName": "node1", "Limits": { "MemoryMb": 8192, "CpuPercent": null } }""",
            LogEventLevel.Information).Should().Equal(
            "Settings: [General]", "Settings:   AgentName=node1 (set)",
            "Settings: [Limits]", "Settings:   MemoryMb=8192 (set)");

    [Fact]
    public void DebugListsEverySettingAndGroup()
    {
        const string Json = """{ "Limits": { "MemoryMb": 8192 } }""";
        var entries = Describe(Json);
        var groups = 1 + ConfigSchema.Defaults().Count(p => p.Value is JsonObject);

        Written(Json, LogEventLevel.Debug).Should().HaveCount(entries.Count + groups)
            .And.ContainInOrder("Settings: [Limits]", "Settings:   MemoryMb=8192 (set)",
                "Settings:   CpuPercent=0 (default)");
    }

    [Fact]
    public void ASetValueIsMarkedSetEvenWhenItEqualsTheDefault()
    {
        var settings = Describe("""
            { "Limits": { "MemoryMb": 8192, "Priority": "Normal" }, "Proxy": { "Bypass": ["*.corp", "10.0.0.1"] } }
            """);

        settings["Limits:MemoryMb"].Should().Be("8192 (set)");
        settings["Limits:CpuPercent"].Should().Be("0 (default)");
        settings["Limits:Priority"].Should().Be("Normal (set)");
        settings["Proxy:Bypass"].Should().Be("[*.corp, 10.0.0.1] (set)");
        settings["Proxy:ForAgent"].Should().Be("true (default)");
    }

    [Fact]
    public void NullAndBlankCountAsTheDefault()
    {
        var settings = Describe("""{ "AgentName": "", "Limits": { "MemoryMb": null } }""");

        settings["AgentName"].Should().Be($"{Environment.MachineName} (default)");
        settings["Limits:MemoryMb"].Should().Be("0 (default)");
    }

    [Fact]
    public void ABlankValueShowsWhatItMeans()
    {
        var settings = Describe("""{ "Jvm": { "Encoding": "" }, "ExternalDllExeProtection": "" }""");

        settings["Jvm:Encoding"].Should().Be("Off (set)", "leaving it out is UTF-8");
        settings["ExternalDllExeProtection"].Should().Be($"{ExternalDllExeProtectionMask.AllName} (default)");
        Describe("{}")["Jvm:Encoding"].Should().Be("UTF-8 (default)");
    }

    [Fact]
    public void DefaultsThatDependOnTheMachineOrAnotherSettingAreResolved()
    {
        Describe("{}")["TrustStore:Type"].Should().Be("Windows-ROOT-Auto (default)");
        Describe("""{ "CaCertificate": "ca.pem" }""")["TrustStore:Type"].Should().Be("Off (default)");
        Describe("{}")["Folders:Data"].Should().Be($"{DataPaths.ComputeDataDirectory(null)} (default)");
    }

    [Theory]
    [InlineData("", "Unprotected")]
    [InlineData("plain:", "Unprotected")]
    [InlineData("dpapi:", "Dpapi")]
    [InlineData("dpapi-user:", "Dpapi, user scope")]
    [InlineData("tpm:", "Tpm")]
    [InlineData("credman:", "CredentialManager")]
    [InlineData("env:", "EnvironmentVariable")]
    public void ASecretShowsOnlyItsProtection(string scheme, string shown)
    {
        var stored = scheme + Sentinel;
        var settings = Describe($$"""
            {
              "Secret": "{{stored}}", "Proxy": { "Password": "{{stored}}" },
              "HttpAuth": { "Password": "{{stored}}" }, "Inbound": { "WebSocketHeaders": "{{stored}}" }
            }
            """);

        settings["Secret"].Should().Be($"***** [{shown}] (set)");
        settings["Proxy:Password"].Should().Be($"***** [{shown}] (set)");
        settings["HttpAuth:Password"].Should().Be($"***** [{shown}] (set)");
        settings["Inbound:WebSocketHeaders"].Should().Be($"***** [{shown}] (set)");
        string.Concat(settings.Values).Should().NotContain(Sentinel);
    }

    [Fact]
    public void AHeaderObjectIsHidden() =>
        string.Concat(Describe($$"""{ "Inbound": { "WebSocketHeaders": { "X-Key": "{{Sentinel}}" } } }""").Values)
            .Should().NotContain(Sentinel).And.NotContain("X-Key");

    [Fact]
    public void UrlsLoseUserInfoQueryAndFragment()
    {
        var url = $"https://user:{Sentinel}@host:8443/path?token={Sentinel}#{Sentinel}";
        var settings = Describe($$"""
            {
              "Url": "{{url}}", "Proxy": { "Url": "{{url}}" }, "Inbound": { "JnlpUrl": "{{url}}" },
              "Telemetry": { "OtlpEndpoint": "{{url}}" }
            }
            """);

        string.Concat(settings.Values).Should().NotContain(Sentinel);
        settings["Proxy:Url"].Should().Be("https://host:8443/path?***** (set)");
    }

    [Fact]
    public void ArgumentsAreShownAsTheyWereSet()
    {
        var settings = Describe("""
            {
              "Jvm": { "Arguments": ["-Xmx1g", "-Dname=value"] },
              "Remoting": { "Arguments": ["-loggingConfig", "C:/log.properties"] }
            }
            """);

        settings["Jvm:Arguments"].Should().Be("[-Xmx1g, -Dname=value] (set)");
        settings["Remoting:Arguments"].Should().Be("[-loggingConfig, C:/log.properties] (set)");
    }

    [Fact]
    public void ArgumentsAreOnlyCountedAboveDebug()
    {
        const string Json = $$"""{ "Jvm": { "Arguments": ["-Xmx1g", "-Dpw={{Sentinel}}"] }, "Remoting": { "Arguments": ["{{Sentinel}}"] } }""";

        Written(Json, LogEventLevel.Information).Should().Equal(
            "Settings: [Jvm]", "Settings:   Arguments=[2 shown at Debug] (set)",
            "Settings: [Remoting]", "Settings:   Arguments=[1 shown at Debug] (set)");
        Written(Json, LogEventLevel.Debug).Should().Contain($"Settings:   Arguments=[-Xmx1g, -Dpw={Sentinel}] (set)");
    }

    [Fact]
    public void AValueCannotStartALogLineOfItsOwn() =>
        Describe("""{ "AgentName": "a\r\nb" }""")["AgentName"].Should().Be("a  b (set)");

    /// <summary>A setting added later whose name says it holds a credential must not reach the log.</summary>
    [Fact]
    public void EveryTextSettingNamedLikeACredentialIsHidden()
    {
        var checkedCount = 0;
        foreach (var (group, value) in ConfigSchema.Defaults())
        {
            var paths = value is JsonObject obj
                ? obj.Where(p => p.Value is JsonValue v && v.TryGetValue<string>(out _)).Select(p => group + ":" + p.Key)
                : [group];
            foreach (var path in paths.Where(p =>
                         CredentialWords.Any(p.Contains)))
            {
                var root = new JsonObject();
                ConfigSchema.Set(root, path, Sentinel);
                string.Concat(Describe(root.ToJsonString()).Values).Should().NotContain(Sentinel, path);
                checkedCount++;
            }
        }

        checkedCount.Should().Be(ProtectedSetting.All.Count + 1);
    }
}
