// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The decrypted secrets the agent launch needs, resolved once at service start (#166 D11): the agent secret, the
/// proxy password (#122), and the HTTP Basic password and WebSocket headers (#120, #127). Each protected value is
/// checked once decrypted; the validator has already enforced which combinations are allowed. Also the redaction
/// patterns for all of them, computed once because redaction runs on every line of agent output.
/// </summary>
internal sealed class AgentConnectionSecrets
{
    private AgentConnectionSecrets(
        ServiceSettings settings, string agentSecret, string proxyPassword, string httpPassword,
        IReadOnlyList<KeyValuePair<string, string>> webSocketHeaders, string trustStorePassword)
    {
        AgentSecret = agentSecret;
        ProxyPassword = proxyPassword;
        HttpPassword = httpPassword;
        TrustStorePassword = trustStorePassword;
        WebSocketHeaders = webSocketHeaders;
        ProxyCredentialPair = HasProxyCredentials ? $"{settings.Proxy.Username}:{proxyPassword}" : null;
        HttpCredentialPair = HasHttpCredentials ? $"{settings.HttpAuth.Username}:{httpPassword}" : null;

        // Every encoded form of every secret. The user:password pairs are included because their Base64 is exactly
        // what a (Proxy-)Authorization header carries; each WebSocket header value on its own, as a server may echo
        // one back.
        RedactionPatterns = SecretRedactor.BuildPatternsForAll(
            [agentSecret, proxyPassword, ProxyCredentialPair, httpPassword, HttpCredentialPair, trustStorePassword,
             .. webSocketHeaders.Select(h => h.Value)]);
    }

    /// <summary>The agent secret, PLAINTEXT.</summary>
    public string AgentSecret { get; }

    /// <summary><c>Proxy:Password</c>, PLAINTEXT; empty without a proxy user name.</summary>
    public string ProxyPassword { get; }

    /// <summary><c>HttpAuth:Password</c>, PLAINTEXT; empty without an HTTP user name.</summary>
    public string HttpPassword { get; }

    /// <summary><c>TrustStore:Password</c>, PLAINTEXT; empty when unset or not read by the store's type.</summary>
    public string TrustStorePassword { get; }

    /// <summary><c>Inbound:WebSocketHeaders</c>, parsed; the values are secrets.</summary>
    public IReadOnlyList<KeyValuePair<string, string>> WebSocketHeaders { get; }

    public bool HasProxyCredentials => ProxyPassword.Length > 0;

    public bool HasHttpCredentials => HttpPassword.Length > 0;

    public bool HasTrustStorePassword => TrustStorePassword.Length > 0;

    /// <summary><c>user:password</c> for the proxy, or null without proxy credentials.</summary>
    public string? ProxyCredentialPair { get; }

    /// <summary><c>user:password</c> for HTTP Basic, or null without HTTP credentials.</summary>
    public string? HttpCredentialPair { get; }

    /// <summary>What <see cref="SecretRedactor"/> scrubs from logged output.</summary>
    public string[] RedactionPatterns { get; }

    /// <summary>
    /// Decrypts and checks every secret the settings name. Throws <see cref="InvalidOperationException"/> with a
    /// message that names the setting, never the value, when a decrypted value is unusable.
    /// </summary>
    public static AgentConnectionSecrets Resolve(ServiceSettings settings, ISecretResolver resolver)
    {
        var agentSecret = resolver.Resolve(settings);

        // A SecretReference of its own. The validator has already enforced that it comes with a user name
        // and an explicit proxy; the decrypted value is checked here.
        var proxyPassword = "";
        if (!string.IsNullOrEmpty(settings.Proxy.Username))
        {
            proxyPassword = ResolvePassword(settings, resolver, ProtectedSetting.ProxyPassword, ProxyCredentialRules.CheckPassword);
        }

        IReadOnlyList<KeyValuePair<string, string>> headers = [];
        if (!string.IsNullOrWhiteSpace(settings.Inbound.WebSocketHeaders))
        {
            headers = AgentConnectionOptions.ParseWebSocketHeaders(
                resolver.ResolveProtected(settings, ProtectedSetting.WebSocketHeaders), out var problem)
                ?? throw new InvalidOperationException(problem);
        }

        var httpPassword = "";
        if (!string.IsNullOrWhiteSpace(settings.HttpAuth.Username))
        {
            httpPassword = ResolvePassword(settings, resolver, ProtectedSetting.HttpPassword, AgentConnectionOptions.CheckHttpPassword);
        }

        var trustStorePassword = "";
        // Not resolved when Jvm:Arguments replaces the trust store: an unused password must not stop the service.
        if (settings.EffectiveTrustStore.TakesPassword && !string.IsNullOrWhiteSpace(settings.TrustStore.Password)
            && !AgentProxyJvmOptions.TrustStoreOverridden(settings))
        {
            trustStorePassword = ResolvePassword(settings, resolver, ProtectedSetting.TrustStorePassword, TrustStoreRules.CheckPassword);
        }

        return new AgentConnectionSecrets(settings, agentSecret, proxyPassword, httpPassword, headers, trustStorePassword);
    }

    private static string ResolvePassword(ServiceSettings settings, ISecretResolver resolver, ProtectedSetting setting,
        Func<string, string?> check)
    {
        var password = resolver.ResolveProtected(settings, setting);
        return check(password) is { } problem ? throw new InvalidOperationException(problem) : password;
    }
}
