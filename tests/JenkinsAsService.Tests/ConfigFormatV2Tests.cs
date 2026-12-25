// Copyright (c) 2024 All rights reserved

using System.Text.Json;
using System.Text.Json.Nodes;
using FluentAssertions;
using JenkinsAsService;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace JenkinsAsService.Tests;

/// <summary>
/// The building blocks of config format version 2 (#190): durations, <c>scheme:value</c> secrets, the sparse file
/// (missing or <c>null</c> = release default) and the version 1 upgrade.
/// </summary>
public class ConfigFormatV2Tests
{
    [Theory]
    [InlineData("250ms", 250)]
    [InlineData("30s", 30_000)]
    [InlineData("15m", 900_000)]
    [InlineData("2h", 7_200_000)]
    [InlineData("1d", 86_400_000)]
    [InlineData(" 10M ", 600_000)]
    [InlineData("0", 0)]
    public void A_duration_is_a_whole_number_with_a_unit(string text, long milliseconds)
    {
        Duration.TryParse(text, out var duration).Should().BeTrue();
        duration.TotalMilliseconds.Should().Be(milliseconds);
    }

    [Theory]
    [InlineData("30")]
    [InlineData("1.5m")]
    [InlineData("-5s")]
    [InlineData("10 minutes")]
    [InlineData("PT10M")]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("999999999999d")]
    public void A_duration_without_a_unit_or_out_of_range_is_refused(string? text) =>
        Duration.TryParse(text, out _).Should().BeFalse();

    [Theory]
    [InlineData(1_800_000, "30m")]
    [InlineData(90_000, "90s")]
    [InlineData(1_500, "1500ms")]
    [InlineData(86_400_000, "1d")]
    [InlineData(0, "0")]
    public void A_duration_is_written_in_its_shortest_exact_form(long milliseconds, string text) =>
        Duration.FromMilliseconds(milliseconds).ToString().Should().Be(text);

    [Theory]
    [InlineData("dpapi:AQAA", SecretMode.Dpapi, DpapiScope.Machine, "AQAA")]
    [InlineData("DPAPI-User:AQAA", SecretMode.Dpapi, DpapiScope.User, "AQAA")]
    [InlineData("tpm:blob", SecretMode.Tpm, DpapiScope.Machine, "blob")]
    [InlineData("credman:JenkinsAgent", SecretMode.CredentialManager, DpapiScope.Machine, "JenkinsAgent")]
    [InlineData("env:JENKINS_SECRET", SecretMode.EnvironmentVariable, DpapiScope.Machine, "JENKINS_SECRET")]
    [InlineData("plain:env:not-a-name", SecretMode.Unprotected, DpapiScope.Machine, "env:not-a-name")]
    [InlineData("bare-secret", SecretMode.Unprotected, DpapiScope.Machine, "bare-secret")]
    [InlineData("", SecretMode.Unprotected, DpapiScope.Machine, "")]
    public void A_stored_secret_says_how_it_is_protected(string stored, SecretMode mode, DpapiScope scope, string payload)
    {
        var reference = SecretReference.Parse(stored);

        reference.Mode.Should().Be(mode);
        reference.Scope.Should().Be(scope);
        reference.Payload.Should().Be(payload);
        SecretReference.Parse(reference.Stored).Should().Be(reference, "the stored form reads back as written");
    }

    [Fact]
    public void Plaintext_that_looks_like_a_scheme_is_kept_from_being_read_as_one()
    {
        SecretReference.Format(SecretMode.Unprotected, DpapiScope.Machine, "tpm:x").Should().Be("plain:tpm:x");
        SecretReference.Format(SecretMode.Unprotected, DpapiScope.Machine, "x").Should().Be("x");
    }

    [Fact]
    public void A_secret_reference_never_prints_its_payload() =>
        SecretReference.Parse("plain:SENTINEL").ToString().Should().NotContain("SENTINEL");

    [Fact]
    public void Null_and_missing_keys_flatten_to_nothing_so_the_release_default_applies()
    {
        var root = JenkinsConfigFile.Parse("""
            { "$schema": "x", "Version": 2, "Url": "https://j:8443", "Secret": null,
              "Proxy": { "Url": null, "ForAgent": false }, "Service": { "Dependencies": ["Tcpip", "Dnscache"] } }
            """, out var upgraded);

        upgraded.Should().BeFalse();
        var data = JenkinsConfigFile.Flatten(root);

        data.Should().ContainKey("Jenkins:Url").WhoseValue.Should().Be("https://j:8443");
        data.Should().ContainKey("Jenkins:Proxy:ForAgent").WhoseValue.Should().Be("false");
        data.Should().ContainKey("Jenkins:Service:Dependencies:1").WhoseValue.Should().Be("Dnscache");
        data.Keys.Should().NotContain(k => k.Contains("Secret") || k.Contains("Proxy:Url") || k.Contains("schema"));
    }

    [Fact]
    public void A_key_set_twice_in_another_case_is_refused()
    {
        var root = JenkinsConfigFile.Parse("""{ "Version": 2, "Proxy": { "Url": "a:1", "url": "b:2" } }""", out _);

        var act = () => JenkinsConfigFile.Flatten(root);

        act.Should().Throw<FormatException>().WithMessage("*Proxy:url*twice*");
    }

    [Fact]
    public void A_file_that_is_not_an_object_is_refused() =>
        ((Action)(() => JenkinsConfigFile.Parse("[]", out _))).Should().Throw<JsonException>();

    [Fact]
    public void Release_defaults_are_removed_and_opt_outs_kept()
    {
        var root = JsonNode.Parse("""
            { "Version": 2, "Proxy": { "ForAgent": true, "PassCredentials": false },
              "Logging": { "Level": "Information", "Retained": 3 }, "TrustStore": { "Type": "Off" },
              "JarUpdate": { "Enabled": false }, "Url": null }
            """)!.AsObject();

        ConfigSchema.RemoveDefaults(root);

        // Version is a default too; every write stamps it back first, with $schema.
        root.ToJsonString().Should().Be("""{"TrustStore":{"Type":"Off"},"JarUpdate":{"Enabled":false}}""");
        ConfigFormatUpgrade.Stamp(root).ToJsonString().Should().StartWith(
            "{\"$schema\":\"" + ConfigKeys.SchemaUrl + "\",\"Version\":2,\"TrustStore\"");
    }

    [Fact]
    public void A_version_1_file_is_upgraded_to_the_version_2_layout()
    {
        var root = JenkinsConfigFile.Parse("""
            { "Jenkins": {
                "Connection": { "Url": "https://j:8443", "Proxy": "p:3128", "ProxyBypass": "a; b" },
                "Secret": { "Value": "AQAA", "Mode": "Dpapi", "DpapiScope": "User" },
                "Agent": { "UseWindowsTrustStore": true, "JvmArguments": "-Xss2m \"-Dx=a b\"", "ExitOnOutOfMemory": true,
                           "JarCheckIntervalMinutes": 20 },
                "Logging": { "DebugMode": true },
                "Service": { "StopTimeoutSeconds": 45, "Dependencies": "Tcpip, Dnscache" },
                "Remoting": { "SocketTimeoutMs": 60000 },
                "Hardening": { "ProcessMitigations": "Off" } } }
            """, out var upgraded);

        upgraded.Should().BeTrue();
        string? At(string path) => ConfigSchema.ScalarText(ConfigSchema.Find(root, path));
        At(ConfigKeys.Url).Should().Be("https://j:8443");
        At(ConfigKeys.Secret).Should().Be("dpapi-user:AQAA");
        At(ConfigKeys.Proxy.UrlPath).Should().Be("p:3128");
        ConfigSchema.Find(root, ConfigKeys.Proxy.BypassPath)!.AsArray().Select(n => n!.GetValue<string>())
            .Should().Equal("a", "b");
        At(ConfigKeys.TrustStore.TypePath).Should().Be(TrustStoreSettings.Version1On);
        ConfigSchema.Find(root, ConfigKeys.Jvm.ArgumentsPath)!.AsArray().Select(n => n!.GetValue<string>())
            .Should().Equal("-Xss2m", "-Dx=a b");
        At(ConfigKeys.Jvm.OnOutOfMemoryPath).Should().Be("Exit");
        At(ConfigKeys.JarUpdate.CheckEveryPath).Should().Be("20m");
        At(ConfigKeys.Logging.LevelPath).Should().Be("Debug");
        At(ConfigKeys.Service.StopTimeoutPath).Should().Be("45s");
        ConfigSchema.Find(root, ConfigKeys.Service.DependenciesPath)!.AsArray().Should().HaveCount(2);
        At(ConfigKeys.Remoting.SocketTimeoutPath).Should().Be("60000ms");
        At(ConfigKeys.ExternalDllExeProtection).Should().Be("Off");
        ConfigSchema.FindKey(root, "Jenkins").Should().BeNull();
    }

    [Fact]
    public void A_version_1_file_whose_secret_mode_names_none_is_refused_rather_than_guessed()
    {
        var act = () => JenkinsConfigFile.Parse("""{"Jenkins":{"Secret":{"Value":"AQAA","Mode":"Dpapy"}}}""", out _);

        act.Should().Throw<JsonException>().WithMessage("*Secret:Mode*");
    }

    [Fact]
    public void A_version_2_file_is_not_taken_for_version_1() =>
        ConfigFormatUpgrade.IsVersion1(JsonNode.Parse("""{"Version":2,"Jenkins":{}}""")!.AsObject()).Should().BeFalse();

    [Theory]
    [InlineData("""{"Version":3,"Url":"https://ci:8443"}""", "*declares format version 3*")]
    [InlineData("""{"Version":0}""", "*declares format version 0*")]
    [InlineData("""{"Version":1,"Jenkins":{"Connection":{"Url":"https://ci:8443"}}}""", "*declares format version 1*")]
    [InlineData("""{"Version":"two"}""", "*Version that is not a number*")]
    [InlineData("""{"Version":2.5}""", "*Version that is not a number*")]
    public void A_file_declaring_a_format_this_release_does_not_read_is_refused(string json, string message)
    {
        var act = () => JenkinsConfigFile.Parse(json, out _);

        act.Should().Throw<JsonException>().WithMessage(message).And.Message.Should().NotContain("two");
    }

    [Theory]
    [InlineData("""{"Version":2,"Url":"https://ci:8443"}""", false)]
    [InlineData("""{"Version":"2","Url":"https://ci:8443"}""", false)]
    [InlineData("""{"Version":null,"Url":"https://ci:8443"}""", false)]
    [InlineData("""{"Url":"https://ci:8443"}""", false)]
    [InlineData("""{"Version":null,"Jenkins":{"Connection":{"Url":"https://ci:8443"}}}""", true)]
    [InlineData("""{"Jenkins":{"Connection":{"Url":"https://ci:8443"}}}""", true)]
    public void Version_2_files_and_files_declaring_none_are_read(string json, bool upgraded)
    {
        var root = JenkinsConfigFile.Parse(json, out var wasUpgraded);

        wasUpgraded.Should().Be(upgraded);
        JenkinsConfigFile.Flatten(root).Should().ContainKey("Jenkins:Url");
    }

    private static IReadOnlyList<string> UnknownKeysIn(string json) =>
        ConfigSchema.UnknownKeys(new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build().GetSection(ConfigKeys.Section));

    [Fact]
    public void A_key_no_setting_has_is_reported_at_its_full_path()
    {
        UnknownKeysIn("""
            {"$schema":"x","Version":2,"Urll":"https://ci","Proxy":{"Ur1":"http://p:3128"},"Url":{"Host":"ci"},
             "Jvm":{"Arguments":["-Xss1m",{"Nested":"x"}]}}
            """).Should().BeEquivalentTo("Urll", "Proxy:Ur1", "Url:Host", "Jvm:Arguments:1");
    }

    private static IConfiguration Section(Dictionary<string, string?> values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values).Build().GetSection(ConfigKeys.Section);

    [Fact]
    public void A_version_1_key_outside_the_file_is_warned_about_with_its_new_key_not_refused()
    {
        // As a Jenkins__ variable reaches the configuration: the MSI upgrade rewrites the file only (#190).
        var file = new Dictionary<string, string?> { ["Jenkins:Version"] = "2", ["Jenkins:Url"] = "https://ci" };
        var all = new Dictionary<string, string?>(file)
        {
            ["Jenkins:Connection:Proxy"] = "http://proxy:3128",
            ["Jenkins:Agent:JavaPath"] = @"C:\jdk\bin\java.exe",
            ["Jenkins:Secret:Mode"] = "Dpapi",
            ["Jenkins:Proxy:Ur1"] = "http://typo",
        };

        var (unknown, version1) = ConfigSchema.SortUnknownKeys(Section(all), Section(file));

        version1.Should().BeEquivalentTo(new[]
        {
            ("Connection:Proxy", ConfigKeys.Proxy.UrlPath),
            ("Agent:JavaPath", ConfigKeys.Jvm.PathPath),
            ("Secret:Mode", ConfigKeys.Secret),
        });
        unknown.Should().Equal("Proxy:Ur1");
    }

    [Fact]
    public void A_version_1_key_in_the_file_is_still_refused()
    {
        var file = new Dictionary<string, string?> { ["Jenkins:Connection:Proxy"] = "http://proxy:3128" };

        var (unknown, version1) = ConfigSchema.SortUnknownKeys(Section(file), Section(file));

        unknown.Should().Equal("Connection");
        version1.Should().BeEmpty();
    }

    [Theory]
    [InlineData("Connection:Url", ConfigKeys.Url)]
    [InlineData("Agent:UseConnectionProxy", "Proxy:ForAgent")]
    [InlineData("Logging:DebugMode", "Logging:Level")]
    [InlineData("Remoting:SocketTimeoutMs", "Remoting:SocketTimeout")]
    [InlineData("Proxy:Ur1", null)]
    [InlineData("Connection:Nope", null)]
    public void Version1Target_follows_the_upgrade(string key, string? target) =>
        ConfigFormatUpgrade.Version1Target(key).Should().Be(target);

    [Fact]
    public void Every_setting_of_the_release_is_a_known_key()
    {
        UnknownKeysIn(ConfigSchema.Serialize(new ServiceSettings()).ToJsonString()).Should().BeEmpty();
        UnknownKeysIn("""
            {"version":2,"url":"https://ci","proxy":{"url":"http://p:3128","bypass":["a","b"]},
             "Inbound":{"WebSocketHeaders":{"X-A":"1"}},"TrustStore":{"Type":"PKCS12","Path":"t.p12"},
             "Service":{"Dependencies":["Tcpip"]}}
            """).Should().BeEmpty("keys are matched without case, and lists and headers are values");
    }

    [Fact]
    public void The_provider_reports_an_unread_format_as_a_parse_error()
    {
        // Program catches the provider's InvalidDataException around this FormatException and fails the start with it.
        var act = () => new JenkinsConfigProvider(new JenkinsConfigSource())
            .Load(new MemoryStream("""{"Version":3}"""u8.ToArray()));

        act.Should().Throw<FormatException>().WithMessage("*declares format version 3*");
    }

    [Fact]
    public void A_file_that_cannot_be_read_fails_the_build_as_the_type_Program_catches()
    {
        // Program's boot read catches InvalidDataException (the file provider's wrapper) and logs its inner message.
        var dir = Directory.CreateTempSubdirectory("jas-v2-").FullName;
        try
        {
            File.WriteAllText(Path.Join(dir, ConfigKeys.FileName), """{"Version":3}""");

            var act = () => new ConfigurationBuilder()
                .AddJenkinsConfigFile(Path.Join(dir, ConfigKeys.FileName), optional: true).Build();

            act.Should().Throw<InvalidDataException>()
                .WithInnerException<FormatException>().WithMessage("*declares format version 3*");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData(null, null, TrustStoreSettings.DefaultType)]
    [InlineData("windows-root-auto", null, "Windows-ROOT-Auto")]
    [InlineData(null, @"C:\ca.pem", null)]
    [InlineData("off", null, null)]
    [InlineData("windows-root", null, "Windows-ROOT")]
    [InlineData("PKCS12", null, "PKCS12")]
    public void The_trust_store_type_defaults_by_whether_a_CA_certificate_is_set(string? type, string? ca, string? effective)
    {
        var settings = new ServiceSettings { CaCertificate = ca ?? "" };
        settings.TrustStore.Type = type;

        TrustStoreSettings.IsValidType(type).Should().BeTrue();
        settings.TrustStore.For(settings.CaCertificate).EffectiveType.Should().Be(effective);
    }

    [Theory]
    [InlineData("JKS-ish")]
    [InlineData("true")]
    public void An_unknown_trust_store_type_is_refused(string type) =>
        TrustStoreSettings.IsValidType(type).Should().BeFalse();
}
