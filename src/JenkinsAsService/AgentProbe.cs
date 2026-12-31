// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using System.Security.Cryptography;

namespace JenkinsAsService;

/// <summary>The agent's own attempt could not connect to <c>Inbound:Direct</c>; the bring-up is retried.</summary>
internal sealed class AgentProbeFailedException(string message) : Exception(message);

/// <summary>
/// <c>Inbound:DirectProbe</c> <c>Jvm</c> and <c>NativeThenJvm</c> (#191): a short run of <c>agent.jar</c> with the agent's java.exe, JVM
/// options, environment and proxy credentials, connecting to <c>Inbound:Direct</c> under a made-up name and secret. The
/// controller refuses that login, which is the point: a refusal shows the route works, and no node is touched.
/// </summary>
internal static class AgentProbe
{
    /// <summary>The name the probe logs in with, as the controller's log shows it.</summary>
    internal const string ProbeAgentName = "JenkinsAsService-DirectProbe";

    /// <summary>How long the probe may take before it is killed.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static readonly TimeSpan KillWait = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The probe's launch, from the <paramref name="agent"/>'s. Its secret, name and work directory are left out;
    /// <paramref name="jarCache"/> is the agent's own, since without a work directory remoting would create one in the
    /// account's profile. <paramref name="credentialsFile"/> holds the proxy credentials when the agent's own
    /// arguments do not show them; its <c>@file</c> is not passed on, as it may also hold a name or an address.
    /// </summary>
    internal static ProcessStartInfo StartInfo(ProcessStartInfo agent, InboundSettings inbound, string jarCache,
        string? credentialsFile = null)
    {
        var arguments = agent.ArgumentList.SkipWhile(a => a != JavaReport.JarOption).ToList();
        List<string> probe =
        [
            .. arguments.Take(2), // -jar and its path
            AgentConnectionOptions.DirectOption, inbound.Direct.Trim(),
            AgentConnectionOptions.InstanceIdentityOption, inbound.InstanceIdentity.Trim(),
            AgentRemotingOptions.SecretOption, RandomNumberGenerator.GetHexString(64, lowercase: true),
            AgentRemotingOptions.NameOption, ProbeAgentName,
            AgentRemotingOptions.JarCacheOption, jarCache,
            AgentRemotingOptions.NoReconnectOption,
        ];

        // Credentials given in Remoting:Arguments decide whether the proxy lets the agent through; it uses the last.
        var own = arguments.FindLastIndex(a => a == AgentProxyJvmOptions.ProxyCredentialsAgentOption
            || a.StartsWith(AgentProxyJvmOptions.ProxyCredentialsAgentOption + "=", StringComparison.Ordinal));
        if (credentialsFile is not null)
        {
            probe.Add("@" + credentialsFile);
        }
        else if (own >= 0)
        {
            probe.AddRange(arguments.Skip(own)
                .Take(arguments[own] == AgentProxyJvmOptions.ProxyCredentialsAgentOption ? 2 : 1));
        }

        return JavaReport.StartInfo(agent, probe);
    }

    /// <summary>
    /// Runs the probe and returns once it has connected. Throws <see cref="AgentProbeFailedException"/> when it could
    /// not. A run that shows neither (java.exe did not start, or logs nothing) is a warning: it says nothing about
    /// the route, and the agent, started next, logs what is wrong.
    /// </summary>
    internal static async Task RunAsync(IAgentProcessLauncher launcher, ProcessStartInfo probe, string direct,
        IReadOnlyList<string> secretPatterns, ILogger logger, TimeSpan timeout, CancellationToken cancellationToken)
    {
        logger.DirectProbeStarting(direct);
        var output = new AgentProbeOutput();
        string inconclusive;
        try
        {
            using var java = launcher.Start(probe, output.Read, AgentJobLimits.None with { EndWithService = true }, output.Read);
            try
            {
                // Decided by the first verdict: remoting waits 10 seconds before it exits.
                await Task.WhenAny(output.Verdict, java.Exited).WaitAsync(timeout, cancellationToken);
                inconclusive = java.HasExited ? $"java.exe exited with code {java.ExitCode}" : "";
            }
            catch (TimeoutException)
            {
                inconclusive = $"java.exe did not connect within {timeout.TotalSeconds:0} seconds";
                if (output.Connecting)
                {
                    output.Fail(inconclusive);
                }
            }
            finally
            {
                java.KillAll();
                await java.WaitForTreeExitAsync(KillWait, CancellationToken.None);
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            inconclusive = ex.Message;
        }

        switch (output.Result())
        {
            case { Connected: true }:
                logger.DirectProbeConnected(direct);
                break;
            case { Failure: { } failure }:
                throw new AgentProbeFailedException(
                    $"The agent's Java cannot reach {ConfigKeys.Inbound.DirectPath}: {SecretRedactor.Redact(failure, secretPatterns)}");
            default:
                logger.DirectProbeInconclusive(SecretRedactor.Redact(inconclusive, secretPatterns));
                break;
        }
    }
}

/// <summary>
/// Reads remoting's log for the first sign of whether its connection was made (jenkinsci/remoting
/// <c>JnlpAgentEndpoint.open</c>). Lines come from two reader threads.
/// </summary>
internal sealed class AgentProbeOutput
{
    private const string ConnectingText = "Connecting to ";
    private const string FailedText = "Failed to connect to ";
    private const string CauseText = "Caused by: ";
    private const string UnresolvedText = "java.nio.channels.UnresolvedAddressException";

    // Logged once the socket is open and, through a proxy, its CONNECT accepted.
    private static readonly string[] ConnectedTexts = ["Waiting for ProtocolStack to start", "Remote identity confirmed"];

    private readonly Lock _lock = new();
    private readonly TaskCompletionSource _verdict = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _connecting;
    private bool _connected;
    private string? _failure;

    /// <summary>Whether the connection was made and, if it was refused, why. Neither: not known.</summary>
    internal readonly record struct Outcome(bool Connected, string? Failure);

    /// <summary>Completes once the outcome is known.</summary>
    internal Task Verdict => _verdict.Task;

    /// <summary>Whether the connection was at least attempted.</summary>
    internal bool Connecting
    {
        get
        {
            lock (_lock)
            {
                return _connecting;
            }
        }
    }

    internal Outcome Result()
    {
        lock (_lock)
        {
            return new(_connected, _failure);
        }
    }

    /// <summary>Records a failure the log did not show, unless the outcome is known already.</summary>
    internal void Fail(string reason)
    {
        lock (_lock)
        {
            if (!_connected)
            {
                _failure ??= reason;
            }
        }
    }

    internal void Read(string line)
    {
        lock (_lock)
        {
            if (_verdict.Task.IsCompleted)
            {
                return;
            }

            if (_failure is not null)
            {
                // The reason follows its stack trace.
                if (line.StartsWith(CauseText, StringComparison.Ordinal))
                {
                    _failure += $" ({line[CauseText.Length..].Trim()})";
                    _verdict.TrySetResult();
                }
            }
            else if (Array.Exists(ConnectedTexts, t => line.Contains(t, StringComparison.Ordinal)))
            {
                _connected = true;
                _verdict.TrySetResult();
            }
            else if (line.IndexOf(FailedText, StringComparison.Ordinal) is >= 0 and var at)
            {
                _failure = line[at..].Trim();
            }
            else if (line.Contains(UnresolvedText, StringComparison.Ordinal))
            {
                _failure = "the name of the host, or of the proxy, does not resolve";
                _verdict.TrySetResult();
            }
            else if (line.Contains(ConnectingText, StringComparison.Ordinal))
            {
                _connecting = true;
            }
        }
    }
}
