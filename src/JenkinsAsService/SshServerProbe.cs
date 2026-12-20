// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.ServiceProcess;

namespace JenkinsAsService;

/// <summary>What <see cref="ISshServerProbe"/> found for the OpenSSH Server service.</summary>
internal enum SshServerState
{
    /// <summary>The <c>sshd</c> service is running (or starting), so the controller can connect.</summary>
    Running,

    /// <summary>The service exists but is not running.</summary>
    NotRunning,

    /// <summary>No <c>sshd</c> service: the OpenSSH Server capability is not installed.</summary>
    NotInstalled,

    /// <summary>The state could not be read (access denied, not Windows, ...).</summary>
    Unknown,
}

/// <summary>Reads the state of the OpenSSH Server service; a seam so the health loop is testable off Windows.</summary>
internal interface ISshServerProbe
{
    SshServerState Probe();
}

/// <summary>
/// Production probe: the SCM state of the <c>sshd</c> service, which the OpenSSH Server capability installs. Reading a
/// service's status needs only SERVICE_QUERY_STATUS, which the default service DACL grants every authenticated user, so
/// the service's virtual account can do it.
/// </summary>
internal sealed class WindowsSshServerProbe : ISshServerProbe
{
    /// <summary>The service name the Windows OpenSSH Server capability registers.</summary>
    internal const string ServiceName = "sshd";

    // ERROR_SERVICE_DOES_NOT_EXIST.
    private const int ServiceDoesNotExist = 1060;

    public SshServerState Probe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return SshServerState.Unknown;
        }

        try
        {
            using var service = new ServiceController(ServiceName);
            return service.Status is ServiceControllerStatus.Running or ServiceControllerStatus.StartPending
                ? SshServerState.Running
                : SshServerState.NotRunning;
        }
        catch (InvalidOperationException ex) when (ex.InnerException is Win32Exception { NativeErrorCode: ServiceDoesNotExist })
        {
            return SshServerState.NotInstalled;
        }
        catch (Exception)
        {
            // Access denied, an RPC failure, ...: unknown, never a reason for the health worker to stop.
            return SshServerState.Unknown;
        }
    }
}
