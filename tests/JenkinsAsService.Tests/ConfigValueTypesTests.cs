// Copyright (c) 2024 All rights reserved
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

    // As the service reads appsettings.json: the file's root is the Jenkins section.
    private static IConfiguration Json(string json) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(JenkinsConfigFile.Flatten(JenkinsConfigFile.Parse(json, out _)))
            .Build();

    [Theory]
    [InlineData("Jenkins:Logging:Retained", "three", "'Logging:Retained' must be a whole number.")]
    [InlineData("Jenkins:Recovery:MaxRetries", "7.5", "'Recovery:MaxRetries' must be a whole number.")]
    [InlineData("Jenkins:Service:StopTimeout", "10", "'Service:StopTimeout' must be " + Duration.Format + ".")]
    [InlineData("Jenkins:JarUpdate:CheckEvery", "2w", "'JarUpdate:CheckEvery' must be " + Duration.Format + ".")]
    [InlineData("Jenkins:Logging:Compact", "yes", "'Logging:Compact' must be true or false.")]
    [InlineData("Jenkins:Logging:Level", "Verbose", "'Logging:Level' must be one of Information, Debug.")]
    [InlineData("Jenkins:Inbound:Method", "5", "'Inbound:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Inbound:Method", "Carrier-Pigeon", "'Inbound:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Inbound:Method", "1", "'Inbound:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Inbound:Method", "Auto,WebSocket", "'Inbound:Method' must be one of Auto, WebSocket, Https.")]
    [InlineData("Jenkins:Telemetry:Enabled", "on", "'Telemetry:Enabled' must be true or false.")]
    [InlineData("Jenkins:Logging:Retained", "0x10", "'Logging:Retained' must be a whole number.")]
    [InlineData("Jenkins:Recovery:MaxRetries", "#10", "'Recovery:MaxRetries' must be a whole number.")]
    [InlineData("Jenkins:Proxy", "off", "'Proxy' must be a section of settings, not a single value.")]
    [InlineData("Jenkins:Telemetry", "off", "'Telemetry' must be a section of settings, not a single value.")]
    [InlineData("Jenkins:Proxy:Bypass", "*.corp", "'Proxy:Bypass' must be a list of values, like [\"a\", \"b\"].")]
    public void A_value_not_of_its_type_is_refused_by_name_without_echoing_it(string key, string value, string message)
    {
        var problems = ConfigValueTypes.Check(Config((key, value)));

        problems.Should().ContainSingle().Which.Should().Match<ConfigValueTypes.Problem>(p =>
            p.Key == key && p.Message == message);
        problems[0].Message.Should().NotContain(value);
    }

    [Theory]
    [InlineData("Jenkins:Logging:Retained", " 12 ")]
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
    [InlineData("""{ "Proxy": {}, "Telemetry": {}, "Jvm": { "Arguments": [] } }""")]
    [InlineData("""{ "Proxy": null, "Telemetry": null, "Jvm": { "Arguments": null } }""")]
    public void An_empty_or_null_section_is_accepted(string json) =>
        ConfigValueTypes.Check(Json(json)).Should().BeEmpty();

    [Fact]
    public void A_list_where_a_section_belongs_is_refused_by_name() =>
        ConfigValueTypes.Check(Json("""{ "Recovery": [5] }""")).Should().ContainSingle()
            .Which.Should().Match<ConfigValueTypes.Problem>(p =>
                p.Key == "Jenkins:Recovery" && p.Message == "'Recovery' must be a section of settings, not a list.");

    [Theory]
    [InlineData("""{ "Logging": { "Retained": [3] } }""", "Jenkins:Logging:Retained")]
    [InlineData("""{ "Logging": { "Compact": { "on": true } } }""", "Jenkins:Logging:Compact")]
    [InlineData("""{ "ControllerCertThumbprint": ["AAAA"] }""", "Jenkins:ControllerCertThumbprint")]
    [InlineData("""{ "Jvm": { "Path": { "a": "b" } } }""", "Jenkins:Jvm:Path")]
    [InlineData("""{ "Service": { "StopTimeout": ["30s"] } }""", "Jenkins:Service:StopTimeout")]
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
        var problems = ConfigValueTypes.Check(Config(("Jenkins:ExternalDllExeProtection", value)));

        problems.Should().ContainSingle().Which.Should().Match<ConfigValueTypes.Problem>(p =>
            p.Key == "Jenkins:ExternalDllExeProtection" && p.DefaultValue == "All"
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
        ConfigValueTypes.Check(Config(("Jenkins:ExternalDllExeProtection", value))).Should().BeEmpty();

    [Fact]
    public void The_settings_earlier_name_is_carried_over_from_a_version_1_file()
    {
        var config = Json("""{ "Jenkins": { "Hardening": { "ProcessMitigations": "SENTINEL-mit" } } }""");

        ConfigValueTypes.Check(config).Should().ContainSingle().Which.Key.Should().Be("Jenkins:ExternalDllExeProtection");
        ConfigValueTypes.Check(Json("""{ "Jenkins": { "Hardening": { "ProcessMitigations": "011" } } }"""))
            .Should().BeEmpty();
    }

    [Fact]
    public void A_mitigation_list_in_JSON_array_form_is_refused()
    {
        ConfigValueTypes.Check(Json("""{ "ExternalDllExeProtection": ["BlockRemoteDlls"] }"""))
            .Should().ContainSingle().Which.Message.Should().EndWith("not a list or object.");
    }

    [Fact]
    public void Every_refused_value_is_reported_not_only_the_first()
    {
        var problems = ConfigValueTypes.Check(Config(
            ("Jenkins:Logging:Retained", "three"),
            ("Jenkins:Recovery:MaxRetries", "fifty"),
            ("Jenkins:Environment:Sanitize", "sometimes")));

        problems.Select(p => p.Key).Should().BeEquivalentTo(
            "Jenkins:Logging:Retained", "Jenkins:Recovery:MaxRetries", "Jenkins:Environment:Sanitize");
    }

    [Fact]
    public void A_valid_config_has_no_problems()
    {
        var problems = ConfigValueTypes.Check(Json("""
            { "Version": 2, "Url": "https://jenkins:8443",
              "Inbound": { "Method": "websocket" },
              "Logging": { "Level": "Debug", "Compact": "False", "Retained": 7 },
              "Recovery": { "MaxRetries": "5" },
              "Limits": { "MemoryMb": 0 },
              "Remoting": { "Arguments": ["-x", "1"], "SocketTimeout": "30s" },
              "Proxy": { "Bypass": ["*.corp", "jenkins.internal"] },
              "Service": { "StopTimeout": "2m", "Dependencies": ["Tcpip"] },
              "Telemetry": { "Enabled": false } }
            """));

        problems.Should().BeEmpty();
    }

    [Fact]
    public void An_out_of_range_number_is_left_to_the_validator()
    {
        // A number is of its type; whether it is allowed is the validator's rule, which names its range.
        ConfigValueTypes.Check(Config(("Jenkins:Logging:Retained", "0"))).Should().BeEmpty();
    }

    public static TheoryData<string, string> Samples => new()
    {
        { "Jenkins:Logging:Retained", "three" },
        { "Jenkins:Logging:Retained", "7.5" },
        { "Jenkins:Logging:Retained", "1e3" },
        { "Jenkins:Logging:Retained", "0x10" },
        { "Jenkins:Logging:Retained", " 7 " },
        { "Jenkins:Logging:Retained", "-1" },
        { "Jenkins:Logging:Retained", "99999999999" },
        { "Jenkins:Logging:Retained", "" },
        { "Jenkins:Logging:Compact", "yes" },
        { "Jenkins:Logging:Compact", "1" },
        { "Jenkins:Logging:Compact", "TRUE" },
        { "Jenkins:Logging:Compact", "" },
        { "Jenkins:Logging:Level", "debug" },
        { "Jenkins:Logging:Level", "Verbose" },
        { "Jenkins:Inbound:Method", "auto" },
        { "Jenkins:Inbound:Method", "5" },
        { "Jenkins:Inbound:Method", "1" },
        { "Jenkins:Inbound:Method", "Auto,WebSocket" },
        { "Jenkins:Inbound:Method", "Carrier-Pigeon" },
        { "Jenkins:Inbound:Method", "" },
        { "Jenkins:Service:StopTimeout", "30s" },
        { "Jenkins:Service:StopTimeout", "30" },
        { "Jenkins:Service:StopTimeout", "" },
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
        if ((key == "Jenkins:Inbound:Method" && value is "5" or "1" or "Auto,WebSocket")
            || (key == "Jenkins:Logging:Retained" && value == "0x10"))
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
        var config = Json("""{ "Logging": { "Retained": null, "Compact": null }, "Service": { "StopTimeout": null } }""");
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
        var problem = ConfigValueTypes.Check(Config(("Jenkins:Inbound:Method", "x"), ("Jenkins:Environment:Sanitize", "x"),
            ("Jenkins:JarUpdate:IdleFor", "x")));

        ConfigValueTypes.Overrides(problem).Should().BeEquivalentTo(new Dictionary<string, string?>
        {
            ["Jenkins:Inbound:Method"] = nameof(ConnectionMethod.Auto),
            ["Jenkins:Environment:Sanitize"] = "true",
            ["Jenkins:JarUpdate:IdleFor"] = "30m",
        });
    }
}
