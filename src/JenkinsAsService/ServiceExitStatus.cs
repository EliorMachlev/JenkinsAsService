// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Whether the service is stopping because it failed rather than because it was asked to.
/// <para>
/// SCM runs the failure actions <see cref="ServiceRecoveryConfigurator"/> sets for a service that stops itself only
/// when it reports SERVICE_STOPPED with a non-zero exit code (and only because the same configurator turns on
/// fFailureActionsOnNonCrashFailures). The worker gives up by stopping the host cleanly, which on its own reports 0,
/// so SCM would never restart it. The worker marks the failure before it stops the host;
/// <see cref="PreshutdownServiceLifetime"/> copies it into the status it reports to SCM, and Program into the process
/// exit code (what a console run, or a process that never reached SCM, is judged by).
/// </para>
/// </summary>
public sealed class ServiceExitStatus
{
    /// <summary>The exit code of a failed service. SCM only tests it for non-zero.</summary>
    public const int FailureExitCode = 1;

    // Written by the worker's thread, read by the SCM thread that reports the stop.
    private volatile bool _failed;

    /// <summary>Whether <see cref="MarkFailed"/> has been called.</summary>
    public bool Failed => _failed;

    /// <summary><see cref="FailureExitCode"/> once failed, otherwise 0.</summary>
    public int ExitCode => _failed ? FailureExitCode : 0;

    /// <summary>Records that the service is stopping because it failed. Never call it for a requested stop.</summary>
    public void MarkFailed() => _failed = true;
}
