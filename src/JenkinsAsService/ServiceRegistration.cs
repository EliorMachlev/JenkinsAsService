// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json.Nodes;

namespace JenkinsAsService;

/// <summary>
/// The service's SCM registration: created, updated and deleted here rather than by the MSI's ServiceInstall.
/// <para>
/// ServiceInstall belongs to a component, so a major upgrade, which removes the old product before it installs the
/// new one, deleted the service and created it again. Windows never gives a service's password back, so every
/// upgrade of a password-based account needed SERVICE_PASSWORD again, and one run without it left a service that
/// could not log on. The <c>register-service</c> custom action updates the existing registration in place instead:
/// the path, start type and display name are rewritten, the account only when it changes, and the stored password
/// is kept unless a new one is given. The old product's removal no longer deletes the service; only a real
/// uninstall does (<c>unregister-service</c>).
/// </para>
/// </summary>
internal static class ServiceRegistration
{
    internal const string DisplayName = "Jenkins Agent Service";

    internal const string Description =
        "Runs a Jenkins inbound (JNLP) agent as a native Windows Service with auto-recovery.";

    internal const uint OwnProcess = 0x10;
    internal const uint AutoStart = 2;
    internal const uint ErrorNormal = 1;

    /// <summary>The settings a rollback puts back: everything <c>register-service</c> may change but the password.</summary>
    internal sealed record State(uint ServiceType, uint StartType, uint ErrorControl, string BinaryPath, string Account, string DisplayName)
    {
        private const string ServiceTypeKey = "serviceType";
        private const string StartTypeKey = "startType";
        private const string ErrorControlKey = "errorControl";
        private const string BinaryPathKey = "binaryPath";
        private const string AccountKey = "account";
        private const string DisplayNameKey = "displayName";

        internal string ToJson() => new JsonObject
        {
            [ServiceTypeKey] = ServiceType,
            [StartTypeKey] = StartType,
            [ErrorControlKey] = ErrorControl,
            [BinaryPathKey] = BinaryPath,
            [AccountKey] = Account,
            [DisplayNameKey] = DisplayName,
        }.ToJsonString();

        /// <summary>Null when <paramref name="json"/> is not a complete state, so a damaged file restores nothing.</summary>
        internal static State? FromJson(string json)
        {
            try
            {
                return JsonNode.Parse(json) is JsonObject o
                       && o[ServiceTypeKey]?.GetValue<uint>() is { } type
                       && o[StartTypeKey]?.GetValue<uint>() is { } start
                       && o[ErrorControlKey]?.GetValue<uint>() is { } errorControl
                       && o[BinaryPathKey]?.GetValue<string>() is { Length: > 0 } path
                       && o[AccountKey]?.GetValue<string>() is { } account
                       && o[DisplayNameKey]?.GetValue<string>() is { } displayName
                    ? new State(type, start, errorControl, path, account, displayName)
                    : null;
            }
            catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException or FormatException)
            {
                return null;
            }
        }
    }

    /// <summary>
    /// True when <paramref name="account"/> logs on with a password: not a virtual account (<c>NT SERVICE\</c>), a
    /// built-in one (<c>NT AUTHORITY\</c>, <c>LocalSystem</c>) or a gMSA (ending in <c>$</c>). The installer's
    /// FlagAccountNeedsPassword applies the same test (InstallLocation.wxs); an empty account is the default
    /// virtual one.
    /// </summary>
    internal static bool NeedsPassword(string? account)
    {
        var name = account?.Trim() ?? string.Empty;
        return name.Length > 0
               && !name.StartsWith(AccountSid.VirtualServicePrefix, StringComparison.OrdinalIgnoreCase)
               && !name.StartsWith("NT AUTHORITY\\", StringComparison.OrdinalIgnoreCase)
               && !name.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
               && !name.EndsWith('$');
    }

    /// <summary>
    /// Whether two spellings name one account: equal ignoring case, else the same SID (<c>.\user</c> against
    /// <c>HOST\user</c>, <c>LocalSystem</c> against <c>NT AUTHORITY\SYSTEM</c>). An account that cannot be resolved
    /// is a different one, so the change is applied rather than skipped.
    /// </summary>
    internal static bool SameAccount(string a, string b)
    {
        if (string.Equals(a.Trim(), b.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(b))
        {
            return false;
        }

        try
        {
            return AccountSid.Resolve(a) == AccountSid.Resolve(b);
        }
        catch (Exception ex) when (ex is System.Security.Principal.IdentityNotMappedException or ArgumentException or SystemException)
        {
            return false;
        }
    }

    /// <summary>The SCM image path for <paramref name="exePath"/>: quoted, since it sits under Program Files.</summary>
    internal static string BinaryPathFor(string exePath) => $"\"{exePath}\"";

    /// <summary>The registration of <paramref name="serviceName"/>, or null when there is no such service.</summary>
    [SupportedOSPlatform("windows")]
    internal static State? Query(string serviceName)
    {
        using var manager = OpenManager(NativeMethods.ScManagerConnect);
        using var service = NativeMethods.OpenService(manager, serviceName, NativeMethods.ServiceQueryConfig);
        if (service.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            return error == NativeMethods.ErrorServiceDoesNotExist
                ? null
                : throw new Win32Exception(error, "OpenService failed.");
        }

        return QueryConfig(service);
    }

    /// <summary>
    /// Creates the service, or updates the existing one in place. The account is passed to the SCM only when it
    /// changes, and the password only when given or when the account changes, so an unchanged password-based
    /// account keeps the password Windows stored for it.
    /// </summary>
    /// <param name="serviceName">The service to register.</param>
    /// <param name="exePath">The service binary.</param>
    /// <param name="account">The account the service logs on as.</param>
    /// <param name="password">Its password; null or empty when none was given.</param>
    /// <param name="allowMissingPassword">
    /// Register a password-based account without one (a rollback's best effort: the service then needs its
    /// password set before it can start). Otherwise that is an error, and nothing is changed.
    /// </param>
    /// <param name="log">Progress and errors; errors start with <c>Error:</c>.</param>
    [SupportedOSPlatform("windows")]
    internal static bool Register(string serviceName, string exePath, string account, string? password,
        bool allowMissingPassword, Action<string> log)
    {
        var hasPassword = !string.IsNullOrEmpty(password);
        try
        {
            var current = Query(serviceName);
            var accountChanges = current is null || !SameAccount(current.Account, account);
            if (accountChanges && NeedsPassword(account) && !hasPassword)
            {
                if (!allowMissingPassword)
                {
                    log($"Error: the service would log on as {account}, which needs a password, and none was given "
                        + "(SERVICE_PASSWORD). Windows does not give a stored password back. Nothing was changed.");
                    return false;
                }

                log($"Warning: {account} was registered without its password; set it in services.msc before starting the service.");
            }

            var desired = new State(OwnProcess, AutoStart, ErrorNormal, BinaryPathFor(exePath), account, DisplayName);
            if (current is null)
            {
                Create(serviceName, desired, hasPassword ? password : null);
                log($"Created the '{serviceName}' service, logging on as {account}.");
            }
            else
            {
                Change(serviceName, desired, accountChanges, hasPassword ? password : null);
                log(accountChanges
                    ? $"Updated the '{serviceName}' service; it now logs on as {account}."
                    : $"Updated the '{serviceName}' service; it still logs on as {current.Account}"
                      + (hasPassword ? ", with the password given." : ", with its stored password."));
            }

            return true;
        }
        catch (Win32Exception ex)
        {
            log($"Error: could not register the '{serviceName}' service: {ex.Message}"
                + (ex.NativeErrorCode == NativeMethods.ErrorServiceMarkedForDelete
                    ? " A previous registration is still marked for deletion; close Services (services.msc) and any other tool holding it, then retry."
                    : string.Empty));
            return false;
        }
    }

    /// <summary>
    /// Puts back a registration saved before an install changed it: <paramref name="previous"/> null means there
    /// was none, so the service the install created is deleted. A service that has disappeared meanwhile is
    /// created again; a password-based account then has no password, which no rollback can recover.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static bool Restore(string serviceName, State? previous, Action<string> log)
    {
        try
        {
            if (previous is null)
            {
                return Delete(serviceName, log);
            }

            var current = Query(serviceName);
            if (current is null)
            {
                Create(serviceName, previous, password: null);
                ServiceRecoveryConfigurator.Configure(serviceName, log);
                log($"Re-created the '{serviceName}' service as it was before the install"
                    + (NeedsPassword(previous.Account) ? $"; set the password of {previous.Account} before starting it." : "."));
                return true;
            }

            Change(serviceName, previous, !SameAccount(current.Account, previous.Account), password: null);
            log($"Restored the '{serviceName}' service registration to what it was before the install.");
            return true;
        }
        catch (Win32Exception ex)
        {
            log($"Error: could not restore the '{serviceName}' service registration: {ex.Message}");
            return false;
        }
    }

    /// <summary>Deletes the service. One that does not exist is not an error.</summary>
    [SupportedOSPlatform("windows")]
    internal static bool Delete(string serviceName, Action<string> log)
    {
        try
        {
            using var manager = OpenManager(NativeMethods.ScManagerConnect);
            using var service = NativeMethods.OpenService(manager, serviceName, NativeMethods.Delete);
            if (service.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == NativeMethods.ErrorServiceDoesNotExist)
                {
                    log($"The '{serviceName}' service is not registered; nothing to delete.");
                    return true;
                }

                throw new Win32Exception(error, "OpenService failed.");
            }

            if (!NativeMethods.DeleteService(service)
                && Marshal.GetLastWin32Error() is var deleteError and not NativeMethods.ErrorServiceMarkedForDelete)
            {
                throw new Win32Exception(deleteError, "DeleteService failed.");
            }

            log($"Deleted the '{serviceName}' service.");
            return true;
        }
        catch (Win32Exception ex)
        {
            log($"Error: could not delete the '{serviceName}' service: {ex.Message}");
            return false;
        }
    }

    [SupportedOSPlatform("windows")]
    private static void Create(string serviceName, State state, string? password)
    {
        using var manager = OpenManager(NativeMethods.ScManagerConnect | NativeMethods.ScManagerCreateService);
        using var service = NativeMethods.CreateService(
            manager, serviceName, state.DisplayName, NativeMethods.ServiceAllAccess,
            state.ServiceType, state.StartType, state.ErrorControl, state.BinaryPath,
            loadOrderGroup: null, tagId: IntPtr.Zero, dependencies: null,
            serviceStartName: AccountOrNull(state.Account), password: password);
        if (service.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateService failed.");
        }

        SetDescription(service);
    }

    [SupportedOSPlatform("windows")]
    private static void Change(string serviceName, State state, bool accountChanges, string? password)
    {
        using var manager = OpenManager(NativeMethods.ScManagerConnect);
        using var service = NativeMethods.OpenService(
            manager, serviceName, NativeMethods.ServiceChangeConfig | NativeMethods.ServiceQueryConfig);
        if (service.IsInvalid)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenService failed.");
        }

        // Dependencies stay as configure-recovery set them (null = unchanged). A new account takes the password
        // given, or an empty one, which is what the passwordless identities need; an unchanged account is not
        // passed at all, and its stored password is replaced only by one that was given.
        if (!NativeMethods.ChangeServiceConfig(
                service, state.ServiceType, state.StartType, state.ErrorControl, state.BinaryPath,
                loadOrderGroup: null, tagId: IntPtr.Zero, dependencies: null,
                serviceStartName: accountChanges ? AccountOrNull(state.Account) ?? "LocalSystem" : null,
                password: accountChanges ? password ?? string.Empty : password,
                displayName: state.DisplayName))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig failed.");
        }

        SetDescription(service);
    }

    private static string? AccountOrNull(string account) => string.IsNullOrWhiteSpace(account) ? null : account.Trim();

    [SupportedOSPlatform("windows")]
    private static void SetDescription(NativeMethods.ServiceHandle service)
    {
        var info = new NativeMethods.ServiceDescription { Description = Description };
        if (!NativeMethods.ChangeServiceConfig2(service, NativeMethods.ServiceConfigDescription, ref info))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ChangeServiceConfig2 (description) failed.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static State QueryConfig(NativeMethods.ServiceHandle service)
    {
        NativeMethods.QueryServiceConfig(service, IntPtr.Zero, 0, out var needed);
        var error = Marshal.GetLastWin32Error();
        if (error != NativeMethods.ErrorInsufficientBuffer)
        {
            throw new Win32Exception(error, "QueryServiceConfig failed.");
        }

        var buffer = Marshal.AllocHGlobal(needed);
        try
        {
            if (!NativeMethods.QueryServiceConfig(service, buffer, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "QueryServiceConfig failed.");
            }

            var config = Marshal.PtrToStructure<NativeMethods.QueryServiceConfigW>(buffer);
            return new State(
                config.ServiceType, config.StartType, config.ErrorControl,
                Marshal.PtrToStringUni(config.BinaryPathName) ?? string.Empty,
                Marshal.PtrToStringUni(config.ServiceStartName) ?? string.Empty,
                Marshal.PtrToStringUni(config.DisplayName) ?? string.Empty);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [SupportedOSPlatform("windows")]
    private static NativeMethods.ServiceHandle OpenManager(int access)
    {
        var manager = NativeMethods.OpenSCManager(null, null, access);
        if (manager.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            manager.Dispose();
            throw new Win32Exception(error, "OpenSCManager failed.");
        }

        return manager;
    }

    private static class NativeMethods
    {
        internal const int ScManagerConnect = 0x0001;
        internal const int ScManagerCreateService = 0x0002;
        internal const int ServiceQueryConfig = 0x0001;
        internal const int ServiceChangeConfig = 0x0002;
        internal const int Delete = 0x0001_0000;
        internal const int ServiceAllAccess = 0x000F_01FF;
        internal const int ServiceConfigDescription = 1;
        internal const int ErrorInsufficientBuffer = 122;
        internal const int ErrorServiceDoesNotExist = 1060;
        internal const int ErrorServiceMarkedForDelete = 1072;

        [StructLayout(LayoutKind.Sequential)]
        internal struct QueryServiceConfigW
        {
            internal uint ServiceType;
            internal uint StartType;
            internal uint ErrorControl;
            internal IntPtr BinaryPathName;
            internal IntPtr LoadOrderGroup;
            internal uint TagId;
            internal IntPtr Dependencies;
            internal IntPtr ServiceStartName;
            internal IntPtr DisplayName;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct ServiceDescription
        {
            [MarshalAs(UnmanagedType.LPWStr)] internal string? Description;
        }

        [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern ServiceHandle OpenSCManager(string? machineName, string? databaseName, int access);

        [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern ServiceHandle OpenService(ServiceHandle manager, string serviceName, int access);

        [DllImport("advapi32.dll", EntryPoint = "CreateServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern ServiceHandle CreateService(
            ServiceHandle manager, string serviceName, string displayName, int access,
            uint serviceType, uint startType, uint errorControl, string binaryPathName,
            string? loadOrderGroup, IntPtr tagId, string? dependencies, string? serviceStartName, string? password);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfigW", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig(
            ServiceHandle service, uint serviceType, uint startType, uint errorControl,
            string? binaryPathName, string? loadOrderGroup, IntPtr tagId, string? dependencies,
            string? serviceStartName, string? password, string? displayName);

        [DllImport("advapi32.dll", EntryPoint = "ChangeServiceConfig2W", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool ChangeServiceConfig2(ServiceHandle service, int infoLevel, ref ServiceDescription info);

        [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool QueryServiceConfig(ServiceHandle service, IntPtr buffer, int bufferSize, out int bytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteService(ServiceHandle service);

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
