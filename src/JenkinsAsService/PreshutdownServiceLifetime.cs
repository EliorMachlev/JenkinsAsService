// Copyright (c) 2024 All rights reserved

using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;

namespace JenkinsAsService;

/// <summary>
/// The host's Windows service lifetime, plus SERVICE_CONTROL_PRESHUTDOWN.
/// <para>
/// At system shutdown SCM sends SERVICE_CONTROL_SHUTDOWN and gives every service a few seconds in total
/// (WaitToKillServiceTimeout) before the process is killed - far too little for a graceful agent stop. A service
/// that accepts SERVICE_CONTROL_PRESHUTDOWN is told first, and is waited for up to its own pre-shutdown timeout
/// (SERVICE_PRESHUTDOWN_INFO, set by <c>configure-recovery</c> from <c>Service:StopTimeout</c>). The
/// pre-shutdown is turned into an ordinary stop, so a reboot gets exactly the graceful stop a <c>sc stop</c> does.
/// </para>
/// <para>
/// <see cref="ServiceBase"/> has no CanPreshutdown, so the accept flag is OR-ed into its private
/// <c>_acceptedCommands</c> (copied into the status it reports when the service starts) through an
/// <see cref="UnsafeAccessorAttribute"/>. That is a private field: a package update that renames it makes the
/// accessor throw <see cref="MissingFieldException"/>, which is caught - the service then runs exactly as the
/// stock lifetime would, with the short SHUTDOWN budget - and <c>PreshutdownServiceLifetimeTests</c> fails, so
/// the rename is noticed at build time rather than at the next reboot. An unrecognised control code reaches
/// <see cref="OnCustomCommand"/>, which is how the pre-shutdown arrives.
/// </para>
/// <para>
/// It also reports a failed service's exit code (<see cref="ServiceExitStatus"/>) in the SERVICE_STOPPED status, which
/// is what SCM's recovery actions are triggered by when the service stops itself.
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PreshutdownServiceLifetime : WindowsServiceLifetime
{
    /// <summary>SERVICE_ACCEPT_PRESHUTDOWN.</summary>
    internal const int AcceptPreshutdown = 0x00000100;

    /// <summary>SERVICE_CONTROL_PRESHUTDOWN.</summary>
    internal const int ControlPreshutdown = 0x0000000F;

    // The host's wait is _stopWaitHint long; SCM's hung-service clock must outlast it, or a stop that uses its
    // whole budget races SCM's own timeout.
    private static readonly TimeSpan StopWaitHintMargin = TimeSpan.FromSeconds(10);

    private readonly TimeSpan _stopWaitHint;
    private readonly ServiceExitStatus _exitStatus;

    public PreshutdownServiceLifetime(IHostEnvironment environment, IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory, IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor, ServiceExitStatus exitStatus)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        _stopWaitHint = optionsAccessor.Value.ShutdownTimeout;
        _exitStatus = exitStatus;
        AcceptsPreshutdown = TryAcceptPreshutdown(this);
    }

    /// <summary>Whether the pre-shutdown flag could be set; false only after a breaking package change.</summary>
    internal bool AcceptsPreshutdown { get; }

    /// <summary>
    /// Adds SERVICE_ACCEPT_PRESHUTDOWN to the controls <paramref name="service"/> reports. False when the private
    /// field it lives in no longer exists.
    /// </summary>
    internal static bool TryAcceptPreshutdown(ServiceBase service)
    {
        try
        {
            ref var accepted = ref AcceptedCommands(service);
            accepted |= AcceptPreshutdown;
            return true;
        }
        catch (MissingFieldException)
        {
            return false;
        }
    }

    /// <summary>The controls <paramref name="service"/> will report as accepted (for tests).</summary>
    internal static int AcceptedCommandsOf(ServiceBase service) => AcceptedCommands(service);

    /// <summary>
    /// Puts a failed service's exit code into the status <paramref name="service"/> reports when it stops
    /// (<see cref="ServiceBase.ExitCode"/> is that status's dwWin32ExitCode). A service that did not fail keeps its 0.
    /// </summary>
    internal static void ReportExitStatus(ServiceBase service, ServiceExitStatus status)
    {
        if (status.Failed)
        {
            service.ExitCode = ServiceExitStatus.FailureExitCode;
        }
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_acceptedCommands")]
    private static extern ref int AcceptedCommands(ServiceBase service);

    protected override void OnCustomCommand(int command)
    {
        if (command == ControlPreshutdown)
        {
            // An ordinary stop: STOP_PENDING, OnStop (which waits for the host), then STOPPED - reported while
            // SCM is still waiting on the pre-shutdown timeout.
            Stop();
            return;
        }

        base.OnCustomCommand(command);
    }

    protected override void OnStop()
    {
        // The stop can take the stop timeout plus the margin; say so, so SCM reports the service as stopping
        // rather than hung. RequestAdditionalTime throws outside a pending state, which a stop always is - the
        // guard is for the unexpected, and must not turn a stop into a failed one.
        try
        {
            RequestAdditionalTime(_stopWaitHint + StopWaitHintMargin);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentOutOfRangeException)
        {
            // Fall through to the stop itself.
        }

        // Waits for the host to finish stopping, so a failure the worker marked on its way down is already recorded.
        base.OnStop();

        // ServiceBase reports SERVICE_STOPPED with this exit code as soon as OnStop returns.
        ReportExitStatus(this, _exitStatus);
    }
}
