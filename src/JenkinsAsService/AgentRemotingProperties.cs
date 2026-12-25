// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The <c>Remoting</c> tuning knobs (#119) that are JVM system properties of
/// <c>agent.jar</c>, not command-line options. Each is emitted only when it differs from remoting's own default, so
/// an untouched config launches the agent exactly as before. <see cref="AgentJvmOptions.Build"/> places them with the
/// other native options, so a property the operator sets in <c>Jvm:Arguments</c> wins.
/// </summary>
internal static class AgentRemotingProperties
{
    /// <summary>Remoting's default socket read timeout: 30 minutes (<c>Engine.SOCKET_TIMEOUT</c>).</summary>
    internal const int DefaultSocketTimeoutMs = 30 * 60 * 1000;

    internal static readonly Duration DefaultSocketTimeout = Duration.FromMilliseconds(DefaultSocketTimeoutMs);

    internal const string SocketTimeoutProperty = "hudson.remoting.Engine.socketTimeout";
    internal const string FailOnSocketTimeoutProperty = "hudson.remoting.SynchronousCommandTransport.failOnSocketTimeoutInReader";
    internal const string NioChannelHubDisabledProperty = "org.jenkinsci.remoting.nio.NioChannelHub.disabled";

    /// <summary>What <c>Remoting:SocketTimeout</c> accepts, in words: the validator's message and <c>update-secret</c>'s share it.</summary>
    internal const string SocketTimeoutFormat = "whole milliseconds greater than 0 and at most 24d, such as 30m";

    /// <summary>A socket timeout must be positive (remoting passes it to <c>Socket.setSoTimeout</c>, where 0 means
    /// never) and fit the Java <c>int</c> of milliseconds.</summary>
    internal static bool IsValidSocketTimeout(Duration value) =>
        value.Value.Ticks % TimeSpan.TicksPerMillisecond == 0 && value.TotalMilliseconds is > 0 and <= int.MaxValue;

    /// <summary>The <c>-D</c> options for <paramref name="remoting"/>, each with the setting it comes from.</summary>
    internal static IEnumerable<(string Setting, string Option)> Options(RemotingSettings remoting)
    {
        if (remoting.SocketTimeout != DefaultSocketTimeout)
        {
            yield return (ConfigKeys.Remoting.SocketTimeoutPath,
                $"-D{SocketTimeoutProperty}={(long)remoting.SocketTimeout.TotalMilliseconds}");
        }

        if (remoting.FailOnSocketTimeout)
        {
            yield return (ConfigKeys.Remoting.FailOnSocketTimeoutPath, $"-D{FailOnSocketTimeoutProperty}=true");
        }

        if (remoting.DisableNioChannelHub)
        {
            yield return (ConfigKeys.Remoting.DisableNioChannelHubPath, $"-D{NioChannelHubDisabledProperty}=true");
        }
    }
}
