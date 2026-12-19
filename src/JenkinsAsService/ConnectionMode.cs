// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Who starts the Jenkins agent (<c>Connection:Mode</c>, issue #113). Distinct from <see cref="ConnectionMethod"/>,
/// which is the inbound agent's transport and means nothing in <see cref="Ssh"/> mode.
/// </summary>
public enum ConnectionMode
{
    /// <summary>
    /// This service runs <c>agent.jar</c> and connects it to <c>Connection:Url</c> with the agent secret (the default).
    /// </summary>
    Inbound,

    /// <summary>
    /// The controller connects to this machine's OpenSSH Server (SSH Build Agents plugin) and starts the agent in
    /// the SSH session itself. The service starts no agent: it only checks that <c>sshd</c> runs and that
    /// <c>Agent:JavaPath</c> holds <c>java.exe</c>, and logs when either changes.
    /// </summary>
    Ssh,
}
