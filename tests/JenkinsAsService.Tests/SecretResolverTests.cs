// Copyright (c) 2024 All rights reserved
using System.Security.Cryptography; // NOSONAR — ProtectedData is from a NuGet package; standalone analysis can't resolve it
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class SecretResolverTests
{
    private readonly SecretResolver _sut = new();

    // ─── Unprotected ────────────────────────────────────────────────────

    [Fact]
    public void Unprotected_returns_plaintext()
    {
        var settings = new ServiceSettings
        {
            Secret = "my-plain-secret"
        };

        _sut.Resolve(settings).Should().Be("my-plain-secret");
    }

    // ─── DPAPI ──────────────────────────────────────────────────────────

    [Fact]
    public void Dpapi_decrypts_machine_scoped_secret()
    {
        const string plaintext = "dpapi-test-secret";
        var encrypted = ProtectedData.Protect(
            Encoding.UTF8.GetBytes(plaintext), SecretResolver.DpapiEntropy, DataProtectionScope.LocalMachine);
        var base64 = Convert.ToBase64String(encrypted);

        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, base64)
        };

        _sut.Resolve(settings).Should().Be(plaintext);
    }

    [Fact]
    public void Dpapi_decrypts_user_scoped_secret()
    {
        const string plaintext = "dpapi-user-secret";
        var encrypted = ProtectedData.Protect(
            Encoding.UTF8.GetBytes(plaintext), SecretResolver.DpapiEntropy, DataProtectionScope.CurrentUser);

        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.User, Convert.ToBase64String(encrypted))
        };

        _sut.Resolve(settings).Should().Be(plaintext);
    }

    [Fact]
    public void Dpapi_throws_on_invalid_base64()
    {
        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, "not-valid-base64!!!")
        };

        var act = () => _sut.Resolve(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*not valid Base64*");
    }

    // ─── Environment Variable ───────────────────────────────────────────

    [Fact]
    public void EnvironmentVariable_throws_when_variable_missing()
    {
        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.EnvironmentVariable, DpapiScope.Machine, "JAS_TEST_UNSET_VARIABLE")
        };

        var act = () => _sut.Resolve(settings);

        // Names the setting, never its value: Secret may hold the secret itself by mistake.
        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*named by Secret*not found*")
            .Which.Message.Should().NotContain("JAS_TEST_UNSET_VARIABLE");
    }

    // ─── Credential Manager ─────────────────────────────────────────────

    [Fact]
    public void CredentialManager_throws_when_credential_missing()
    {
        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.CredentialManager, DpapiScope.Machine, "JenkinsAsService/NonExistent_" + Guid.NewGuid().ToString("N")[..8])
        };

        var act = () => _sut.Resolve(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*not found*");
    }

    // ─── Empty secret ───────────────────────────────────────────────────

    [Fact]
    public void Throws_when_AgentSecret_is_empty()
    {
        var settings = new ServiceSettings
        {
            Secret = SecretReference.Format(SecretMode.Dpapi, DpapiScope.Machine, "")
        };

        var act = () => _sut.Resolve(settings);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*empty*");
    }
}
