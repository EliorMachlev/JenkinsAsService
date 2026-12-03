// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Validates the mandatory <see cref="ServiceSettings"/> required to start the agent: the controller URL
/// (present, parseable, with an explicit non-default port) and a non-empty secret, plus the proxy settings
/// (a parseable explicit <c>Connection:Proxy</c>, and proxy credentials only with one).
/// </summary>
internal static class ServiceSettingsValidator
{
    internal static void Validate(ServiceSettings settings)
    {
        if (string.IsNullOrWhiteSpace(settings.Connection.Url))
        {
            throw new InvalidOperationException("'Connection:Url' is a mandatory field.");
        }

        if (string.IsNullOrWhiteSpace(settings.Secret.Value))
        {
            throw new InvalidOperationException("'Secret:Value' is a mandatory field.");
        }

        // Validate the URL format up front with a friendly message (consistent with the other checks),
        // rather than letting a raw UriFormatException surface later from the worker/HTTP client. The rule
        // itself lives in ControllerUrl, shared with update-secret's verification before the value is written.
        var problem = ControllerUrl.Check(settings.Connection.Url);
        if (problem != ControllerUrl.Problem.None)
        {
            throw new InvalidOperationException(
                $"Connection:Url {ControllerUrl.Describe(problem)}. Example: {ControllerUrl.Example}");
        }

        ValidateProxy(settings.Connection);
    }

    /// <summary>
    /// An explicit <c>Connection:Proxy</c> must parse (it now also feeds the agent's JVM flags, so a bad value
    /// must stop the service rather than look like an unreachable controller), and the proxy credentials follow
    /// <see cref="ProxyCredentialRules"/>. The resolved password is checked by the worker after decryption.
    /// </summary>
    private static void ValidateProxy(ConnectionSettings connection)
    {
        if (ProxyResolver.ClassifyMode(connection.Proxy) == ProxyMode.Explicit)
        {
            ProxyResolver.ParseAddress(connection.Proxy); // throws InvalidOperationException with the reason
        }

        var problem = ProxyCredentialRules.CheckSettings(
            connection.Proxy, connection.ProxyUsername, !string.IsNullOrWhiteSpace(connection.ProxyPassword));
        if (problem is not null)
        {
            throw new InvalidOperationException(problem);
        }
    }
}
