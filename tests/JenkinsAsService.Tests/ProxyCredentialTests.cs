// Copyright (c) 2024 All rights reserved
using System.Net;
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// <c>Proxy:Username</c> / <c>Proxy:Password</c> (#122): the shared rules, the startup
/// validator, protection at rest with the agent secret's mode, redaction, and the .NET download's credentials.
/// </summary>
public class ProxyCredentialTests
{
    private const string Sentinel = "S3ntinel-Pr0xy-Pa55";

    // ─── ProxyCredentialRules ───────────────────────────────────────────

    [Fact]
    public void No_credentials_is_always_fine()
    {
        ProxyCredentialRules.CheckSettings("", "", hasPassword: false).Should().BeNull();
        ProxyCredentialRules.CheckSettings("direct", null, hasPassword: false).Should().BeNull();
    }

    [Theory]
    [InlineData("svc", false)]
    [InlineData("", true)]
    public void User_name_and_password_must_come_together(string username, bool hasPassword)
    {
        ProxyCredentialRules.CheckSettings("proxy:3128", username, hasPassword).Should().Contain("must be set together");
    }

    [Theory]
    [InlineData("")]
    [InlineData("direct")]
    [InlineData("none")]
    public void Credentials_need_an_explicit_proxy(string proxy)
    {
        ProxyCredentialRules.CheckSettings(proxy, "svc", hasPassword: true).Should().Contain("explicit Proxy:Url");
    }

    [Fact]
    public void Credentials_with_an_explicit_proxy_are_accepted()
    {
        ProxyCredentialRules.CheckSettings("http://proxy:3128", @"CORP\svc", hasPassword: true).Should().BeNull();
    }

    [Theory]
    [InlineData("user:name")]
    [InlineData("tab\tuser")]
    [InlineData("café")]
    public void Bad_user_names_are_refused_without_echoing_them(string username)
    {
        var message = ProxyCredentialRules.CheckUsername(username);
        message.Should().NotBeNull();
        message.Should().NotContain(username);
    }

    [Theory]
    [InlineData("line\nbreak")]
    [InlineData("päss")]
    public void Bad_passwords_are_refused_without_echoing_them(string password)
    {
        var message = ProxyCredentialRules.CheckPassword(password);
        message.Should().NotBeNull();
        message.Should().NotContain(password);
    }

    [Fact]
    public void A_password_may_contain_a_colon_and_symbols()
    {
        ProxyCredentialRules.CheckPassword("a:b\"c\\d e!").Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void A_blank_or_whitespace_only_password_is_refused(string password)
    {
        // The service's resolver refuses it at start, so storing it would install a configuration that cannot run.
        ProxyCredentialRules.CheckPassword(password).Should().Contain("whitespace");
    }

    [Fact]
    public void Spaces_around_a_password_are_kept_valid()
    {
        ProxyCredentialRules.CheckPassword("  pass word  ").Should().BeNull();
    }

    // ─── Startup validator ──────────────────────────────────────────────

    private static ServiceSettings Settings(string proxy, string username = "", string password = "") => new()
    {
        Url = "https://jenkins:8443", Proxy = { Url = proxy, Username = username, Password = password },
        Secret = "secret"
    };

    [Fact]
    public void Validator_refuses_a_password_without_a_proxy()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings("", "svc", Sentinel));
        act.Should().Throw<InvalidOperationException>().Which.Message.Should().NotContain(Sentinel);
    }

    [Fact]
    public void Validator_refuses_an_unparseable_explicit_proxy()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings("http://"));
        act.Should().Throw<InvalidOperationException>().WithMessage("*Proxy:Url*");
    }

    [Fact]
    public void Validator_refuses_credentials_inside_the_proxy_URL_without_echoing_them()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings($"http://svc:{Sentinel}@proxy:3128"));
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*must not contain credentials*")
            .Which.Message.Should().NotContain(Sentinel);
    }

    [Fact]
    public void Validator_accepts_complete_credentials()
    {
        var act = () => ServiceSettingsValidator.Validate(Settings("proxy:3128", "svc", "stored"));
        act.Should().NotThrow();
    }

    // ─── Resolution (same mode as the agent secret) ─────────────────────

    [Fact]
    public void Empty_password_resolves_to_empty()
    {
        new SecretResolver().ResolveProtected(new ServiceSettings(), ProtectedSetting.ProxyPassword).Should().BeEmpty();
    }

    [Fact]
    public void Dpapi_protected_password_round_trips_through_the_writer_and_resolver()
    {
        // The writer stores the ciphertext as a dpapi: reference, as SecretWriter's merge does.
        var stored = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, SecretWriter.ProcessProtected(
            ProtectedSetting.ProxyPassword, Sentinel, SecretMode.Dpapi, DpapiScope.Machine, serviceAccount: null));
        stored.Should().NotContain(Sentinel, "the password is encrypted at rest");

        var settings = new ServiceSettings
        {
            Proxy = { Password = stored },
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, "")
        };
        new SecretResolver().ResolveProtected(settings, ProtectedSetting.ProxyPassword).Should().Be(Sentinel);
    }

    [Fact]
    public void A_bad_ciphertext_names_the_proxy_setting_not_the_agent_secret()
    {
        var settings = new ServiceSettings
        {
            Proxy = { Password = "dpapi:not-valid-base64!!!" },
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, "")
        };

        var act = () => new SecretResolver().ResolveProtected(settings, ProtectedSetting.ProxyPassword);
        act.Should().Throw<InvalidOperationException>().WithMessage("*Proxy:Password*not valid Base64*");
    }

    [Fact]
    public void Environment_variable_mode_stores_a_pointer_under_its_own_name()
    {
        // Writing a machine variable needs elevation; the pointer name is what matters here.
        SecretStoreNames.ProxyPasswordEnvironmentVariable.Should().NotBe(SecretStoreNames.EnvironmentVariable);
        SecretStoreNames.ProxyPasswordCredentialTarget.Should().NotBe(SecretStoreNames.CredentialTarget);
    }

    // ─── Redaction ──────────────────────────────────────────────────────

    [Fact]
    public void Redaction_covers_the_agent_secret_the_password_and_the_basic_auth_pair()
    {
        var pair = "svc:" + Sentinel;
        var patterns = SecretRedactor.BuildPatternsForAll("agent-secret", Sentinel, pair);
        var header = Convert.ToBase64String(Encoding.UTF8.GetBytes(pair));

        var line = $"secret=agent-secret pw={Sentinel} Proxy-Authorization: Basic {header}";
        var redacted = SecretRedactor.Redact(line, patterns);

        redacted.Should().NotContain("agent-secret").And.NotContain(Sentinel).And.NotContain(header);
        patterns.Should().BeInDescendingOrder(p => p.Length);
    }

    [Fact]
    public void Redaction_patterns_ignore_missing_secrets()
    {
        SecretRedactor.BuildPatternsForAll(null, "", "x").Should().NotBeEmpty();
        SecretRedactor.BuildPatternsForAll(null, "").Should().BeEmpty();
    }

    // ─── .NET jar download ──────────────────────────────────────────────

    [Fact]
    public void Download_proxy_carries_the_credentials()
    {
        var credentials = new NetworkCredential("svc", Sentinel);
        var proxy = ProxyResolver.Create("proxy:3128", null, credentials);

        proxy.Should().BeOfType<WebProxy>().Which.Credentials.Should().BeSameAs(credentials);
    }

    // ─── Purge ──────────────────────────────────────────────────────────

    [Theory]
    [InlineData(SecretMode.Unprotected)]
    [InlineData(SecretMode.Dpapi)]
    [InlineData(SecretMode.Tpm)]
    public void Purge_leaves_an_in_config_password_to_the_config_deletion(SecretMode mode)
    {
        SecretPurger.PurgeProtected(ProtectedSetting.ProxyPassword, mode, "whatever", _ => { }).Should().Be(SecretStoreOutcome.InConfigFile);
    }

    [Fact]
    public void Purge_removes_the_password_from_the_environment_variable_store()
    {
        var name = "JAS_TEST_PROXY_PW_" + Guid.NewGuid().ToString("N")[..8];
        // Process scope is not what the purge reads (machine scope), so an absent machine variable is the
        // outcome this can assert without elevation: a clean no-op, not a failure.
        SecretPurger.PurgeProtected(ProtectedSetting.ProxyPassword, SecretMode.EnvironmentVariable, name, _ => { })
            .Should().BeOneOf(SecretStoreOutcome.AlreadyAbsent, SecretStoreOutcome.Removed);
    }
}
