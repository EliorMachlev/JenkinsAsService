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
    public void OnlyTheEnvironmentVariableModeCarriesASecretModeWarning(SecretMode mode)
    {
        ServiceSettingsValidator.SecretModeWarning(mode).Should().BeNull();
    }

    [Fact]
    public void TheEnvironmentVariableModeWarningNamesTheSettingAndWhoCanReadIt()
    {
        var warning = ServiceSettingsValidator.SecretModeWarning(SecretMode.EnvironmentVariable);

        warning.Should().Contain("env:").And.Contain("every local user");
    }

    [Fact]
    public void TheEnvironmentVariableModeStillValidates()
    {
        // A warning, not a refusal: existing installs rely on the mode.
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = SecretReference.Format(SecretMode.EnvironmentVariable, DpapiScope.Machine, "JENKINS_AGENT_SECRET"),
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(JavaReport.FileName)]
    [InlineData(AgentSecretFile.FileName)]
    [InlineData(DataPaths.ServiceFolderName + "/ca.pem")]
    public void AnInputAtAFileOfTheServiceIsRefusedBeforeTheSettingsAreLogged(string file)
    {
        var certificate = TestSettings.Valid();
        certificate.CaCertificate = file;
        var logging = TestSettings.Valid();
        logging.Remoting.LoggingConfig = file;

        ((Action)(() => ServiceSettingsValidator.Validate(certificate))).Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.CaCertificate}*");
        ((Action)(() => ServiceSettingsValidator.Validate(logging))).Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Remoting.LoggingConfigPath}*");
    }

    [Theory]
    [InlineData("http://jenkins:8080/computer/a/jenkins-agent.jnlp", true)]
    [InlineData(" HTTP://jenkins:8080/computer/a/jenkins-agent.jnlp ", true)]
    [InlineData("https://jenkins:8443/computer/a/jenkins-agent.jnlp", false)]
    [InlineData("", false)]
    public void OnlyAPlainHttpJnlpUrlIsWarnedAbout(string jnlpUrl, bool warned)
    {
        var warning = ServiceSettingsValidator.JnlpUrlWarning(new ServiceSettings { Inbound = { JnlpUrl = jnlpUrl } });

        if (warned)
        {
            warning.Should().Contain(ConfigKeys.Inbound.JnlpUrlPath).And.Contain("unencrypted");
        }
        else
        {
            warning.Should().BeNull();
        }
    }

    [Fact]
    public void ARelativeDataDirectoryIsRefusedBySettingName()
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            Folders = { Data = "jenkins-data" },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ConfigKeys.Folders.DataPath}*full path*")
            .Which.Message.Should().NotContain("jenkins-data");
    }

    [Fact]
    public void ThrowsWhenUrlIsEmpty()
    {
        var settings = new ServiceSettings { Secret = "secret" };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*'Url'*");
    }

    [Fact]
    public void ThrowsWhenSecretIsEmpty()
    {
        var settings = new ServiceSettings { Url = "https://jenkins:8443" };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*'Secret'*");
    }

    [Fact]
    public void ThrowsWhenURLUsesDefaultPort()
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins.example.com",
            Secret = "secret"
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*explicit port*");
    }

    [Theory]
    [InlineData("https://jenkins.example.com:443")]   // explicit standard HTTPS port (reverse proxy)
    [InlineData("http://jenkins.example.com:80")]      // explicit standard HTTP port
    [InlineData("https://[2001:db8::1]:443")]          // explicit port on an IPv6 literal
    public void PassesWhenURLSpecifiesAnExplicitPortEvenIfItIsTheSchemeDefault(string url)
    {
        var settings = new ServiceSettings
        {
            Url = url,
            Secret = "secret"
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void ThrowsAFriendlyErrorWhenURLIsMalformed()
    {
        var settings = new ServiceSettings
        {
            Url = "not-a-url",
            Secret = "secret"
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*not a valid absolute URL*")
            .Which.Message.Should().NotContain("not-a-url", "invalid input is named, never echoed");
    }

    [Fact]
    public void URLErrorsDoNotEchoTheConfiguredValue()
    {
        // A URL can carry user-info credentials; the validator names the setting, not its value.
        const string sentinel = "https://SENTINEL-c4f1e2@jenkins.example.com";
        var settings = new ServiceSettings
        {
            Url = sentinel,
            Secret = "secret"
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*must not contain credentials*")
            .Which.Message.Should().NotContain("SENTINEL-c4f1e2");
    }

    [Fact]
    public void PassesWithValidSettings()
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins.example.com:8443",
            Secret = "secret123"
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Fact]
    public void SecretModeDefaultsToUnprotectedWhenNotInConfig()
    {
        // A Secret with no scheme prefix falls back to the plain (unprotected) default.
        var settings = new ServiceSettings
        {
            Url = "https://jenkins.example.com:8443",
            Secret = "plaintext-secret"
            // Mode intentionally not set
        };

        SecretReference.Parse(settings.Secret).Mode.Should().Be(SecretMode.Unprotected);
        var act = () => ServiceSettingsValidator.Validate(settings);
        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void ARetainedLogCountBelowOneIsRefusedByName(int retained)
    {
        // Serilog's file sink throws for these while the logger is built, so they must never reach it.
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            Logging = new() { Retained = retained },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Logging.RetainedPath}*at least 1*");
    }

    [Fact]
    public void AnOrphanCleanupAfterOfMoreThanAWeekIsRefused()
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            OrphanCleanup = new() { After = Duration.FromMinutes(8 * 24 * 60) },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.OrphanCleanup.AfterPath}*at most 7d*6m*");
    }

    [Fact]
    public void ANegativeMaxRetriesIsRefused()
    {
        // HasExceededMaxRetries treats anything below 1 as "retry forever", so -1 used to pass as infinite.
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            Recovery = new() { MaxRetries = -1 },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().Throw<InvalidOperationException>().WithMessage($"*{ConfigKeys.Recovery.MaxRetriesPath}*");
    }

    [Fact]
    public void ASingleRetainedLogIsAccepted()
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            Logging = new() { Retained = 1 },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(601, false)]
    [InlineData(0, true)]
    [InlineData(600, true)]
    public void AStopTimeoutOutside0To600FailsTheStartByName(int seconds, bool accepted)
    {
        var settings = new ServiceSettings
        {
            Url = "https://jenkins:8443",
            Secret = "secret",
            Service = new() { StopTimeout = Duration.FromSeconds(seconds) },
        };

        var act = () => ServiceSettingsValidator.Validate(settings);

        if (accepted)
        {
            act.Should().NotThrow();
        }
        else
        {
            act.Should().Throw<InvalidOperationException>()
                .WithMessage($"*{ConfigKeys.Service.StopTimeoutPath}*0 to 10m*");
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
    public void AgentNameIsANameJenkinsAccepts(string name, bool valid) =>
        ServiceSettingsValidator.IsValidAgentName(name).Should().Be(valid);
}
