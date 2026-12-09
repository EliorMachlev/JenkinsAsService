// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Validates the mandatory <see cref="ServiceSettings"/> required to start the agent: the controller URL
/// (present, parseable, with an explicit non-default port) and a non-empty secret, plus the proxy settings
/// (a parseable explicit <c>Connection:Proxy</c>, and proxy credentials only with one) and the format of the
/// native JVM settings (<c>Agent:MaxHeap</c>, <c>Agent:Encoding</c>) and the native remoting settings
/// (<c>Agent:InternalDir</c>, <c>Agent:NoReconnectAfter</c>, the agent folders, <c>Connection:Tunnel</c>).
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

        // The JVM options behind these are built at every agent start; a bad value fails here, once, with the
        // setting named, instead of as a JVM that refuses to start and a watchdog restarting it forever.
        // The value itself is not echoed (see CLAUDE.md: messages name the setting and say why).
        if (!AgentJvmOptions.IsValidMaxHeap(settings.Agent.MaxHeap))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.MaxHeapPath}' must be a whole number followed by k, m, g or t (e.g. 512m or 1g), " +
                "at least 2m. Leave it empty for the JVM default.");
        }

        if (!AgentJvmOptions.IsValidEncoding(settings.Agent.Encoding))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.EncodingPath}' must be a charset name such as UTF-8 (letters, digits and . : _ + -, " +
                "starting with a letter or digit). Leave it empty for the JVM default.");
        }

        ValidateRemoting(settings);
    }

    /// <summary>
    /// The native remoting settings: each is checked against what <c>agent.jar</c> itself accepts (see
    /// <see cref="AgentRemotingOptions"/>), so a bad value stops the service here instead of crash-looping the agent.
    /// </summary>
    private static void ValidateRemoting(ServiceSettings settings)
    {
        var agent = settings.Agent;
        if (!AgentRemotingOptions.IsValidInternalDir(agent.InternalDir))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.InternalDirPath}' must be one folder name of letters, digits and . _ - (not . or ..), " +
                "at most 64 characters. Leave it empty for remoting's default.");
        }

        if (!AgentRemotingOptions.IsValidNoReconnectAfter(agent.NoReconnectAfter))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Agent.NoReconnectAfterPath}' must be a duration of at least one minute: a whole " +
                "number with a unit (ns, ms, s, m, h or d, e.g. 10m) or ISO-8601 (e.g. PT10M). Leave it empty to " +
                "reconnect for ever.");
        }

        foreach (var (path, value) in new[]
                 {
                     (ConfigKeys.Agent.JarCacheDirectoryPath, agent.JarCacheDirectory),
                     (ConfigKeys.Agent.TempDirectoryPath, agent.TempDirectory),
                     (ConfigKeys.Agent.HomeDirectoryPath, agent.HomeDirectory),
                 })
        {
            if (!AgentDirectories.IsValid(value))
            {
                throw new InvalidOperationException(
                    $"'{path}' must be a folder under the data directory (e.g. temp) or a fully qualified path " +
                    "(e.g. D:\\agent\\temp), without \" < > | * ? and without .. climbing out of the data directory. " +
                    "Leave it empty for the default.");
            }
        }

        var tunnel = settings.Connection.Tunnel;
        if (!AgentRemotingOptions.IsValidTunnel(tunnel))
        {
            throw new InvalidOperationException(
                $"'{ConfigKeys.Connection.TunnelPath}' must be HOST:PORT, HOST: or :PORT (or [IPv6]:PORT), with a port " +
                "of 1-65535. Leave it empty for no tunnel.");
        }

        if (AgentRemotingOptions.TunnelConflict(tunnel, settings.Connection.Method) is { } conflict)
        {
            throw new InvalidOperationException(conflict);
        }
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
