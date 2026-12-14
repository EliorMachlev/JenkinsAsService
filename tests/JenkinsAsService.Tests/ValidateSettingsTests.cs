// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ValidateSettingsTests
{
    [Theory]
    [InlineData(SecretMode.Dpapi)]
    [InlineData(SecretMode.Tpm)]
    [InlineData(SecretMode.CredentialManager)]
    [InlineData(SecretMode.Unprotected)]
    public void Only_the_environment_variable_mode_carries_a_secret_mode_warning(SecretMode mode)
    {
        ServiceSettingsValidator.SecretModeWarning(mode).Should().BeNull();
    }

    [Fact]
    public void The_environment_variable_mode_warning_names_the_setting_and_who_can_read_it()
    {
        var warning = ServiceSettingsValidator.SecretModeWarning(SecretMode.EnvironmentVariable);

        warning.Should().Contain(ConfigKeys.Secret.ModePath).And.Contain("every local user");
    }

    [Fact]
    public void The_environment_variable_mode_still_validates()
    {
        // A warning, not a refusal: existing installs rely on the mode.
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "JENKINS_AGENT_SECRET", Mode = SecretMode.EnvironmentVariable },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("http://jenkins:8080/computer/a/jenkins-agent.jnlp", true)]
    [InlineData(" HTTP://jenkins:8080/computer/a/jenkins-agent.jnlp ", true)]
    [InlineData("https://jenkins:8443/computer/a/jenkins-agent.jnlp", false)]
    [InlineData("", false)]
    public void Only_a_plain_http_jnlp_url_is_warned_about(string jnlpUrl, bool warned)
    {
        var warning = ServiceSettingsValidator.JnlpUrlWarning(new ConnectionSettings { JnlpUrl = jnlpUrl });

        if (warned)
        {
            warning.Should().Contain(ConfigKeys.Connection.JnlpUrlPath).And.Contain("unencrypted");
        }
        else
        {
            warning.Should().BeNull();
        }
    }

    [Fact]
    public void A_relative_data_directory_is_refused_by_setting_name()
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "secret" },
            Agent = new() { DataDirectory = "jenkins-data" },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Agent.DataDirectoryPath}*full path*")
            .Which.Message.Should().NotContain("jenkins-data");
    }

    [Fact]
    public void Throws_when_url_is_empty()
    {
        var settings = new ServiceSettings { Secret = new() { Value = "secret" } };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Connection:Url*");
    }

    [Fact]
    public void Throws_when_secret_is_empty()
    {
        var settings = new ServiceSettings { Connection = new() { Url = "https://jenkins:8443" } };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*Secret:Value*");
    }

    [Fact]
    public void Throws_when_URL_uses_default_port()
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins.example.com" },
            Secret = new() { Value = "secret" }
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*explicit port*");
    }

    [Theory]
    [InlineData("https://jenkins.example.com:443")]   // explicit standard HTTPS port (reverse proxy)
    [InlineData("http://jenkins.example.com:80")]      // explicit standard HTTP port
    [InlineData("https://[2001:db8::1]:443")]          // explicit port on an IPv6 literal
    public void Passes_when_URL_specifies_an_explicit_port_even_if_it_is_the_scheme_default(string url)
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = url },
            Secret = new() { Value = "secret" }
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void Throws_a_friendly_error_when_URL_is_malformed()
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "not-a-url" },
            Secret = new() { Value = "secret" }
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*not a valid absolute URL*")
            .Which.Message.Should().NotContain("not-a-url", "invalid input is named, never echoed");
    }

    [Fact]
    public void URL_errors_do_not_echo_the_configured_value()
    {
        // A URL can carry user-info credentials; the validator names the setting, not its value.
        const string sentinel = "https://SENTINEL-c4f1e2@jenkins.example.com";
        var settings = new ServiceSettings
        {
            Connection = new() { Url = sentinel },
            Secret = new() { Value = "secret" }
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*must not contain credentials*")
            .Which.Message.Should().NotContain("SENTINEL-c4f1e2");
    }

    [Fact]
    public void Passes_with_valid_settings()
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins.example.com:8443" },
            Secret = new() { Value = "secret123" }
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void SecretMode_defaults_to_Unprotected_when_not_in_config()
    {
        // A config with no Secret:Mode should fall back to the enum default.
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins.example.com:8443" },
            Secret = new() { Value = "plaintext-secret" }
            // Mode intentionally not set
        };

        settings.Secret.Mode.Should().Be(SecretMode.Unprotected);
        var act = () => ServiceSettingsValidator.Validate(settings);
        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void A_retained_log_count_below_one_is_refused_by_name(int retained)
    {
        // Serilog's file sink throws for these while the logger is built, so they must never reach it.
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "secret" },
            Logging = new() { RetainedLogs = retained },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Logging.RetainedLogsPath}*at least 1*");
    }

    [Fact]
    public void A_negative_max_retries_is_refused()
    {
        // HasExceededMaxRetries treats anything below 1 as "retry forever", so -1 used to pass as infinite.
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "secret" },
            Recovery = new() { MaxRetries = -1 },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Recovery.MaxRetriesPath}*");
    }

    [Fact]
    public void A_single_retained_log_is_accepted()
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "secret" },
            Logging = new() { RetainedLogs = 1 },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(601, false)]
    [InlineData(0, true)]
    [InlineData(600, true)]
    public void A_stop_timeout_outside_0_to_600_fails_the_start_by_name(int seconds, bool accepted)
    {
        var settings = new ServiceSettings
        {
            Connection = new() { Url = "https://jenkins:8443" },
            Secret = new() { Value = "secret" },
            Service = new() { StopTimeoutSeconds = seconds },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        if (accepted)
        {
            act.Should().NotThrow();
        }
        else
        {
            act.Should().Throw<InvalidOperationException>()
                .WithMessage($"*{ConfigKeys.Service.StopTimeoutSecondsPath}*0 to 600*");
        }
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("build-01", true)]
    [InlineData("build agent.lab", true)]
    [InlineData("@node1", false)]
    [InlineData("a/b", false)]
    [InlineData("a:b", false)]
    [InlineData("a\tb", false)]
    public void AgentName_is_a_name_Jenkins_accepts(string name, bool valid) =>
        ServiceSettingsValidator.IsValidAgentName(name).Should().Be(valid);
}
