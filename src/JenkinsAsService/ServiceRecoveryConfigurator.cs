// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace JenkinsAsService;

/// <summary>
/// Sets the SCM failure actions for the installed service: restart on each of the first three consecutive
/// failures, resetting the count after a day without one. Optionally also the lifecycle settings from
/// <c>Jenkins:Service</c> that live in the SCM rather than in this process: the pre-shutdown timeout,
/// delayed auto-start and the service dependencies (see <see cref="ServiceLifecycle"/>).
/// <para>
/// The outer half of the recovery story — the in-process watchdog handles a crashed <em>agent</em>, these
/// handle a crashed or given-up <em>service</em>. That is why <c>JenkinsAgentWorker</c> calls
/// <c>StopApplication()</c> on give-up rather than just returning: SCM must see a stopped service to act. A give-up
/// is a clean stop, which SCM only counts as a failure because the actions are also enabled for non-crash failures
/// (fFailureActionsOnNonCrashFailures) and the stop reports a non-zero exit code (<see cref="ServiceExitStatus"/>).
/// </para>
/// <para>Set through the SCM API rather than by WiX; see the installer .wixproj for why neither WiX route works.
/// The lifecycle settings follow for the same reason and one more: the config file is their source of truth,
/// so install, upgrade, repair and a manual re-run after editing it all go through this one code path.</para>
/// </summary>
public static class ServiceRecoveryConfigurator
{
    /// <summary>Restart the service on each of the first three consecutive failures.</summary>
    internal const int RestartAttempts = 3;

    /// <summary>Delay before each restart, in milliseconds.</summary>
    internal const int RestartDelayMs = 10_000;

    /// <summary>Seconds without a failure after which the failure count resets (one day).</summary>
    internal const int ResetPeriodSeconds = 86_400;

    /// <summary>
    /// Configures the failure actions for <paramref name="serviceName"/>. No-op on non-Windows platforms.
    /// </summary>
    /// <returns><see langword="true"/> when applied (or not applicable to this platform).</returns>
    public static bool Configure(string serviceName, Action<string>? log = null) =>
        Configure(serviceName, lifecycle: null, log);

    /// <summary>
    /// Configures the failure actions and, when <paramref name="lifecycle"/> is given, the pre-shutdown
    /// timeout, delayed auto-start and dependencies. Every named dependency is checked to exist before
    /// anything is changed, so a typo fails the run instead of leaving a service that SCM refuses to start.
    /// </summary>
    internal static bool Configure(string serviceName, ServiceLifecycleOptions? lifecycle, Action<string>? log)
    {
        if (!OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            if (lifecycle is not null)
            {
                // A service name is not a secret, and naming the missing one is the whole point of the message
                // (the exemption for non-secret names in CLAUDE.md's error-message rule).
                var missing = FindMissingServices(lifecycle.Dependencies);
                if (missing.Count > 0)
                {
                    log?.Invoke(
                        $"Error: {ConfigKeys.Service.DependenciesPath} names a service that does not exist: {string.Join(", ", missing)}. "
                        + "Nothing was changed.");
                    return false;
                }
            }

            ConfigureWindows(serviceName, lifecycle);
            log?.Invoke(
                $"Configured '{serviceName}' to restart on each of the first {RestartAttempts} failures " +
                $"({RestartDelayMs / 1000}s apart), including a stop with a failure exit code.");
            if (lifecycle is not null)
            {
                log?.Invoke(DescribeLifecycle(lifecycle));
            }

            return true;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            log?.Invoke($"Error: could not configure recovery actions for the --service service: {ex.Message} "
                + "(settings applied before the failure were not rolled back)");
            return false;
        }
    }

    internal static string DescribeLifecycle(ServiceLifecycleOptions lifecycle) =>
        $"Pre-shutdown timeout {ServiceLifecycle.PreshutdownTimeoutMs(lifecycle.StopTimeoutSeconds) / 1000}s " +
        $"(stop timeout {lifecycle.StopTimeoutSeconds}s + {ServiceLifecycle.ShutdownMarginSeconds}s); " +
        $"delayed auto-start {(lifecycle.DelayedAutoStart ? "on" : "off")}; " +
        $"dependencies: {(lifecycle.Dependencies.Count == 0 ? "none" : string.Join(", ", lifecycle.Dependencies))}.";

    /// <summary>
    /// The names in <paramref name="serviceNames"/> that the SCM does not know. Any other failure to open one
    /// (access denied, for instance) means it exists, so only ERROR_SERVICE_DOES_NOT_EXIST and
    /// ERROR_INVALID_NAME count as missing.
    /// </summary>
    internal static IReadOnlyList<string> FindMissingServices(IEnumerable<string> serviceNames)
    {
        var names = serviceNames.ToList();
        if (names.Count == 0 || !OperatingSystem.IsWindows())
        {
            return [];
        }

        using var manager = OpenManager();
        var missing = new List<string>();
        foreach (var name in names)
        {
            using var service = NativeMethods.OpenService(manager, name, NativeMethods.ServiceQueryStatus);
            if (service.IsInvalid
                && Marshal.GetLastWin32Error() is NativeMethods.ErrorServiceDoesNotExist or NativeMethods.ErrorInvalidName)
            {
                missing.Add(name);
            }
        }

        return missing;
    }

    /// <summary>
    /// The <c>lpDependencies</c> argument of ChangeServiceConfig: the names separated by NULs, ending in a NUL.
    /// The marshaller appends the final terminator, so the result is the double-NUL-terminated list the API
    /// expects - and for an empty list a lone NUL, which is the API's "no dependencies" (null would mean
    /// "leave them unchanged", and the config is the source of truth here).
    /// </summary>
    internal static string BuildDependencyList(IReadOnlyList<string> dependencies) =>
        string.Concat(dependencies.Select(d => d + '\0')) is { Length: > 0 } list ? list : "\0";

    [SupportedOSPlatform("windows")]
    private static NativeMethods.ServiceHandle OpenManager()
    {
        var manager = NativeMethods.OpenSCManager(null, null, NativeMethods.ScManagerConnect);
        if (manager.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            manager.Dispose();
            throw new Win32Exception(error, "OpenSCManager failed.");
        }

        return manager;
    }

    [SupportedOSPlatform("windows")]
    private static void ConfigureWindows(string serviceName, ServiceLifecycleOptions? lifecycle)
    {
        using var manager = OpenManager();

        // SERVICE_CHANGE_CONFIG is not sufficient on its own: ChangeServiceConfig2 additionally requires
        // SERVICE_START whenever the actions include SC_ACTION_RESTART, which all of ours do.
        using var service = NativeMethods.OpenService(
            manager, serviceName, NativeMethods.ServiceChangeConfig | NativeMethods.ServiceStart);
        if (service.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenService failed for the --service name.");
        }

        ApplyFailureActions(service);
        ApplyFailureActionsFlag(service);

        if (lifecycle is not null)
        {
            ApplyLifecycle(service, lifecycle);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyFailureActions(NativeMethods.ServiceHandle service)
    {
        // SERVICE_FAILURE_ACTIONS holds a raw pointer to the SC_ACTION array, so it cannot be a managed
        // array that the GC is free to move.
        var actionSize = Marshal.SizeOf<NativeMethods.ScAction>();
        var actions = Marshal.AllocHGlobal(actionSize * RestartAttempts);

        try
        {
            for (var i = 0; i < RestartAttempts; i++)
            {
                Marshal.StructureToPtr(
                    new NativeMethods.ScAction { Type = NativeMethods.ScActionRestart, Delay = RestartDelayMs },
                    actions + (i * actionSize),
                    fDeleteOld: false);
            }

            var failureActions = new NativeMethods.ServiceFailureActions
            {
                ResetPeriod = ResetPeriodSeconds,
                // Null leaves the current value alone, which is what we want for both.
                RebootMessage = null,
                Command = null,
                ActionCount = RestartAttempts,
                Actions = actions,
            };

            if (!NativeMethods.ChangeServiceConfig2(
                    service, NativeMethods.ServiceConfigFailureActions, ref failureActions))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig2 failed.");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(actions);
        }
    }

    /// <summary>
    /// Without this flag SCM runs the failure actions only when the process dies without reporting SERVICE_STOPPED.
    /// The service gives up by stopping cleanly with a non-zero exit code, which counts as a failure only with it set.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static void ApplyFailureActionsFlag(NativeMethods.ServiceHandle service)
    {
        var flag = new NativeMethods.ServiceFailureActionsFlag { FailureActionsOnNonCrashFailures = true };
        if (!NativeMethods.ChangeServiceConfig2(service, NativeMethods.ServiceConfigFailureActionsFlag, ref flag))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig2 (failure actions flag) failed.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ApplyLifecycle(NativeMethods.ServiceHandle service, ServiceLifecycleOptions lifecycle)
    {
        // How long a system shutdown waits for this service once it has sent SERVICE_CONTROL_PRESHUTDOWN.
        // Only consulted because the service accepts that control (PreshutdownServiceLifetime).
        var preshutdown = new NativeMethods.ServicePreshutdownInfo
        {
            PreshutdownTimeoutMs = ServiceLifecycle.PreshutdownTimeoutMs(lifecycle.StopTimeoutSeconds),
        };
        if (!NativeMethods.ChangeServiceConfig2(service, NativeMethods.ServiceConfigPreshutdownInfo, ref preshutdown))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig2 (pre-shutdown timeout) failed.");
        }

        // Written whether on or off, so turning it off in the config turns it off here. SCM ignores the flag
        // unless the start type is automatic, which is how the MSI registers the service.
        var delayed = new NativeMethods.ServiceDelayedAutoStartInfo { DelayedAutostart = lifecycle.DelayedAutoStart };
        if (!NativeMethods.ChangeServiceConfig2(service, NativeMethods.ServiceConfigDelayedAutoStartInfo, ref delayed))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig2 (delayed auto-start) failed.");
        }

        // Everything else is left as it is: SERVICE_NO_CHANGE for the three numbers, null for the strings.
        if (!NativeMethods.ChangeServiceConfig(
                service, NativeMethods.ServiceNoChange, NativeMethods.ServiceNoChange, NativeMethods.ServiceNoChange,
                binaryPathName: null, loadOrderGroup: null, tagId: IntPtr.Zero,
                dependencies: BuildDependencyList(lifecycle.Dependencies),
                serviceStartName: null, password: null, displayName: null))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig (dependencies) failed.");
        }
    }

    private static class NativeMethods
    {
        internal const int ScManagerConnect = 0x0001;
        internal const int ServiceChangeConfig = 0x0002;
        internal const int ServiceQueryStatus = 0x0004;
        internal const int ServiceStart = 0x0010;
        internal const int ServiceConfigFailureActions = 2;
        internal const int ServiceConfigDelayedAutoStartInfo = 3;
        internal const int ServiceConfigFailureActionsFlag = 4;
        internal const int ServiceConfigPreshutdownInfo = 7;
        internal const int ScActionRestart = 1;
        internal const uint ServiceNoChange = 0xFFFFFFFF;
        internal const int ErrorInvalidName = 123;
        internal const int ErrorServiceDoesNotExist = 1060;

        [StructLayout(LayoutKind.Sequential)]
        internal struct ScAction
        {
            internal int Type;
            internal int Delay;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct ServiceFailureActions
        {
            internal int ResetPeriod;
            [MarshalAs(UnmanagedType.LPWStr)] internal string? RebootMessage;
            [MarshalAs(UnmanagedType.LPWStr)] internal string? Command;
            internal int ActionCount;
            internal IntPtr Actions;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ServicePreshutdownInfo
        {
            internal int PreshutdownTimeoutMs;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ServiceDelayedAutoStartInfo
        {
            [MarshalAs(UnmanagedType.Bool)] internal bool DelayedAutostart;
        }

        [StructLayout(LayoutKind.Sequential)]
        internal struct ServiceFailureActionsFlag
        {
            [MarshalAs(UnmanagedType.Bool)] internal bool FailureActionsOnNonCrashFailures;
        }

        [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern ServiceHandle OpenSCManager(string? machineName, string? databaseName, int access);

        [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern ServiceHandle OpenService(ServiceHandle manager, string serviceName, int access);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig2(
            ServiceHandle service, int infoLevel, ref ServiceFailureActions info);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig2(
            ServiceHandle service, int infoLevel, ref ServicePreshutdownInfo info);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig2(
            ServiceHandle service, int infoLevel, ref ServiceDelayedAutoStartInfo info);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig2(
            ServiceHandle service, int infoLevel, ref ServiceFailureActionsFlag info);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig(
            ServiceHandle service, uint serviceType, uint startType, uint errorControl,
            string? binaryPathName, string? loadOrderGroup, IntPtr tagId, string? dependencies,
            string? serviceStartName, string? password, string? displayName);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CloseServiceHandle(IntPtr handle);

        /// <summary>SCM handles are closed with CloseServiceHandle, not CloseHandle.</summary>
        internal sealed class ServiceHandle() : SafeHandle(IntPtr.Zero, ownsHandle: true)
        {
            public override bool IsInvalid => handle == IntPtr.Zero;

            protected override bool ReleaseHandle() => CloseServiceHandle(handle);
        }
    }
}
