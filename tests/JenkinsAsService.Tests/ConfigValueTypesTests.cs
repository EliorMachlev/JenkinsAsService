// Copyright (c) 2024 All rights reserved
using System.Text;
using FluentAssertions;
using Microsoft.Extensions.Configuration;

namespace JenkinsAsService.Tests;

/// <summary>
/// A setting whose value is not of its type fails the start (an error naming it), never a warning plus a default.
/// </summary>
public class ConfigValueTypesTests
{
    private static IConfiguration Config(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build();

    private static IConfiguration Json(string json) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(Encoding.UTF8.GetBytes(json))).Build();

    [Theory]
    [InlineData("Jenkins:Logging:RetainedLogs", "three", "'Logging:RetainedLogs' must be a whole number.")]
    [InlineData("Jenkins:Recovery:MaxRetries", "7.5", "'Recovery:MaxRetries' must be a whole number.")]
    [InlineData("Jenkins:Service:StopTimeoutSeconds", "10s", "'Service:StopTimeoutSeconds' must be a whole number.")]
    [InlineData("Jenkins:Logging:DebugMode", "yes", "'Logging:DebugMode' must be true or false.")]
    [InlineData("Jenkins:Connection:Method", "5", "'Connection:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Connection:Method", "Carrier-Pigeon", "'Connection:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Connection:Method", "1", "'Connection:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Connection:Method", "Auto,WebSocket", "'Connection:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Telemetry:Enabled", "on", "'Telemetry:Enabled' must be true or false.")]
    [InlineData("Jenkins:Logging:RetainedLogs", "0x10", "'Logging:RetainedLogs' must be a whole number.")]
    [InlineData("Jenkins:Recovery:MaxRetries", "#10", "'Recovery:MaxRetries' must be a whole number.")]
    [InlineData("Jenkins:Hardening", "off", "'Hardening' must be a section of settings, not a single value.")]
    [InlineData("Telemetry", "off", "'Telemetry' must be a section of settings, not a single value.")]
    public void A_value_not_of_its_type_is_refused_by_name_without_echoing_it(string key, string value, string message)
    {
        var problems = ConfigValueTypes.Check(Config((key, value)));

        problems.Should().ContainSingle().Which.Should().Match<ConfigValueTypes.Problem>(p =>
            p.Key == key && p.Message == message);
        problems[0].Message.Should().NotContain(value);
    }

    [Theory]
    [InlineData("Jenkins:Logging:RetainedLogs", " 12 ")]
    [InlineData("Jenkins:Recovery:MaxRetries", "-1")]
    [InlineData("Jenkins:Recovery:MaxRetries", "+3")]
    public void A_decimal_whole_number_is_accepted(string key, string value) =>
        ConfigValueTypes.Check(Config((key, value))).Should().BeEmpty();

    [Theory]
    [InlineData("\u0663m")]          // Arabic-Indic three
    [InlineData("PT\u0663M")]
    [InlineData("\uFF15h")]          // fullwidth five
    [InlineData("1\u017F")]          // long s: matches "s" case-insensitively, then read as days
    [InlineData("PT90\u017F")]
    public void A_duration_in_non_ASCII_digits_is_refused_without_throwing(string value) =>
        AgentRemotingOptions.IsValidNoReconnectAfter(value).Should().BeFalse();

    [Theory]
    [InlineData("""{ "Jenkins": { "Hardening": {} }, "Telemetry": {} }""")]
    [InlineData("""{ "Jenkins": { "Hardening": null }, "Telemetry": null }""")]
    public void An_empty_or_null_section_is_accepted(string json) =>
        ConfigValueTypes.Check(Json(json)).Should().BeEmpty();

    [Fact]
    public void A_list_where_a_section_belongs_is_refused_by_name() =>
        ConfigValueTypes.Check(Json("""{ "Jenkins": { "Recovery": [5] } }""")).Should().ContainSingle()
            .Which.Should().Match<ConfigValueTypes.Problem>(p =>
                p.Key == "Jenkins:Recovery" && p.Message == "'Recovery' must be a section of settings, not a list.");

    [Theory]
    [InlineData("""{ "Jenkins": { "Logging": { "RetainedLogs": [3] } } }""", "Jenkins:Logging:RetainedLogs")]
    [InlineData("""{ "Jenkins": { "Logging": { "DebugMode": { "on": true } } } }""", "Jenkins:Logging:DebugMode")]
    [InlineData("""{ "Jenkins": { "Connection": { "ControllerCertThumbprint": ["AAAA"] } } }""", "Jenkins:Connection:ControllerCertThumbprint")]
    [InlineData("""{ "Jenkins": { "Agent": { "JavaPath": { "a": "b" } } } }""", "Jenkins:Agent:JavaPath")]
    public void A_list_or_object_where_a_single_value_belongs_is_refused_by_name(string json, string key)
    {
        // The binder would leave the default in its place without a word.
        ConfigValueTypes.Check(Json(json)).Should().ContainSingle().Which.Should().Match<ConfigValueTypes.Problem>(p =>
            p.Key == key && p.Message.EndsWith("not a list or object."));
    }

    [Theory]
    [InlineData("7")]
    [InlineData("SENTINEL-mit")]
    [InlineData("All, SENTINEL-mit")]
    [InlineData("SENTINEL-mit,")]
    [InlineData("None")]
    public void A_mitigation_value_that_is_not_the_named_form_fails_the_start(string value)
    {
        var problems = ConfigValueTypes.Check(Config(("Jenkins:Hardening:ExternalDllExeProtection", value)));

        problems.Should().ContainSingle().Which.Should().Match<ConfigValueTypes.Problem>(p =>
            p.Key == "Jenkins:Hardening:ExternalDllExeProtection" && p.DefaultValue == "All"
            && p.Message.Contains("BlockRemoteDlls") && !p.Message.Contains(value));
    }

    [Theory]
    [InlineData("All")]
    [InlineData("off")]
    [InlineData("BlockLowLabelDlls, PreferSystem32Dlls")]
    [InlineData("")]
    [InlineData("011")]                  // an earlier build's format: honoured with a warning, rewritten on upgrade
    [InlineData("AllowNetworkImages")]
    public void A_usable_mitigation_value_is_not_a_problem(string value) =>
        ConfigValueTypes.Check(Config(("Jenkins:Hardening:ExternalDllExeProtection", value))).Should().BeEmpty();

    [Fact]
    public void The_settings_earlier_name_is_checked_when_it_is_the_only_one()
    {
        ConfigValueTypes.Check(Config(("Jenkins:Hardening:ProcessMitigations", "SENTINEL-mit")))
            .Should().ContainSingle().Which.Key.Should().Be("Jenkins:Hardening:ProcessMitigations");
        ConfigValueTypes.Check(Config(("Jenkins:Hardening:ProcessMitigations", "011"))).Should().BeEmpty();
    }

    [Fact]
    public void A_null_new_setting_still_wins_over_the_earlier_name()
    {
        // The writer and the upgrade normalizer let a present new key win, null or not; so must the start.
        var config = Json("""
            { "Jenkins": { "Hardening": { "ExternalDllExeProtection": null, "ProcessMitigations": "SENTINEL-mit" } } }
            """);

        var setting = ExternalDllExeProtection.Setting(config.GetSection(ConfigKeys.Section), out var legacy);

        legacy.Should().BeFalse();
        setting.Path.Should().Be("Jenkins:Hardening:ExternalDllExeProtection");
        ConfigValueTypes.Check(config).Should().BeEmpty();
    }

    [Fact]
    public void A_mitigation_list_in_JSON_array_form_is_refused()
    {
        ConfigValueTypes.Check(Json("""{ "Jenkins": { "Hardening": { "ExternalDllExeProtection": ["BlockRemoteDlls"] } } }"""))
            .Should().ContainSingle().Which.Message.Should().EndWith("not a list or object.");
    }

    [Fact]
    public void Every_refused_value_is_reported_not_only_the_first()
    {
        var problems = ConfigValueTypes.Check(Config(
            ("Jenkins:Logging:RetainedLogs", "three"),
            ("Jenkins:Recovery:MaxRetries", "fifty"),
            ("Jenkins:Hardening:SanitizeEnvironment", "sometimes")));

        problems.Select(p => p.Key).Should().BeEquivalentTo(
            "Jenkins:Logging:RetainedLogs", "Jenkins:Recovery:MaxRetries", "Jenkins:Hardening:SanitizeEnvironment");
    }

    [Fact]
    public void A_valid_config_has_no_problems()
    {
        var problems = ConfigValueTypes.Check(Json("""
            { "Jenkins": {
                "Connection": { "Url": "https://jenkins:8443", "Method": "websocket" },
                "Logging": { "DebugMode": true, "CompactLog": "False", "RetainedLogs": 7 },
                "Recovery": { "MaxRetries": "5" },
                "Agent": { "JobMemoryLimitMb": 0, "CustomArguments": "-x 1" } },
              "Telemetry": { "Enabled": false } }
            """));

        problems.Should().BeEmpty();
    }

    [Fact]
    public void An_out_of_range_number_is_left_to_the_validator()
    {
        // A number is of its type; whether it is allowed is the validator's rule, which names its range.
        ConfigValueTypes.Check(Config(("Jenkins:Logging:RetainedLogs", "0"))).Should().BeEmpty();
    }

    public static TheoryData<string, string> Samples => new()
    {
        { "Jenkins:Logging:RetainedLogs", "three" },
        { "Jenkins:Logging:RetainedLogs", "7.5" },
        { "Jenkins:Logging:RetainedLogs", "1e3" },
        { "Jenkins:Logging:RetainedLogs", "0x10" },
        { "Jenkins:Logging:RetainedLogs", " 7 " },
        { "Jenkins:Logging:RetainedLogs", "-1" },
        { "Jenkins:Logging:RetainedLogs", "99999999999" },
        { "Jenkins:Logging:RetainedLogs", "" },
        { "Jenkins:Logging:DebugMode", "yes" },
        { "Jenkins:Logging:DebugMode", "1" },
        { "Jenkins:Logging:DebugMode", "TRUE" },
        { "Jenkins:Logging:DebugMode", "" },
        { "Jenkins:Connection:Method", "auto" },
        { "Jenkins:Connection:Method", "5" },
        { "Jenkins:Connection:Method", "1" },
        { "Jenkins:Connection:Method", "Auto,WebSocket" },
        { "Jenkins:Connection:Method", "Carrier-Pigeon" },
        { "Jenkins:Connection:Method", "" },
    };

    [Theory]
    [MemberData(nameof(Samples))]
    public void Refuses_exactly_what_binding_refuses_and_the_overrides_make_binding_succeed(string key, string value)
    {
        var config = Config((key, value));
        var bindingThrows = () => config.GetSection(ConfigKeys.Section).Get<ServiceSettings>();

        var problems = ConfigValueTypes.Check(config);

        if (problems.Count == 0)
        {
            bindingThrows.Should().NotThrow();
            return;
        }

        // Stricter than binding in two places: an enum number (a member's or not) and a comma list bind, and are
        // refused here, since only a member's name is meant; a hex whole number binds, and only decimal is meant.
        if ((key == "Jenkins:Connection:Method" && value is "5" or "1" or "Auto,WebSocket")
            || (key == "Jenkins:Logging:RetainedLogs" && value == "0x10"))
        {
            bindingThrows.Should().NotThrow();
            problems.Should().ContainSingle().Which.Key.Should().Be(key);
        }
        else
        {
            bindingThrows.Should().Throw<InvalidOperationException>();
        }

        var overridden = new ConfigurationBuilder()
            .AddConfiguration(config)
            .AddInMemoryCollection(ConfigValueTypes.Overrides(problems))
            .Build();
        overridden.GetSection(ConfigKeys.Section).Get<ServiceSettings>().Should().NotBeNull();
    }

    [Fact]
    public void A_json_null_is_judged_as_binding_judges_it()
    {
        var config = Json("""{ "Jenkins": { "Logging": { "RetainedLogs": null, "DebugMode": null } } }""");
        var bindingThrows = () => config.GetSection(ConfigKeys.Section).Get<ServiceSettings>();

        if (ConfigValueTypes.Check(config).Count == 0)
        {
            bindingThrows.Should().NotThrow();
        }
        else
        {
            bindingThrows.Should().Throw<InvalidOperationException>();
        }
    }

    [Fact]
    public void The_override_is_the_settings_default()
    {
        var problem = ConfigValueTypes.Check(Config(("Jenkins:Connection:Method", "x"), ("Jenkins:Hardening:SanitizeEnvironment", "x")));

        ConfigValueTypes.Overrides(problem).Should().BeEquivalentTo(new Dictionary<string, string?>
        {
            ["Jenkins:Connection:Method"] = nameof(ConnectionMethod.Auto),
            ["Jenkins:Hardening:SanitizeEnvironment"] = "true",
        });
    }
}
