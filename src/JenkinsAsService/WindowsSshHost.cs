// Copyright (c) 2024 All rights reserved

using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using Microsoft.Win32;

namespace JenkinsAsService;

/// <summary>
/// The production <see cref="ISshHost"/>: DISM, the service manager, NetUserAdd/NetUserDel, <c>sshd -t</c>, netsh and the
/// registry. Runs elevated (the installer's custom action runs as SYSTEM). Not covered by the xUnit suite, which drives
/// <see cref="SshSetup"/> through a fake; checked by hand on a real install.
/// </summary>
internal sealed class WindowsSshHost : ISshHost
{
    private const string CapabilityName = "OpenSSH.Server~~~~0.0.1.0";
    private const string OpenSshRegistryKey = @"SOFTWARE\OpenSSH";
    private const string DefaultShellValue = "DefaultShell";
    private static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan CapabilityTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan ToolTimeout = TimeSpan.FromMinutes(2);

    // NetUserAdd: USER_PRIV_USER, UF_SCRIPT (required) | UF_PASSWD_CANT_CHANGE | UF_DONT_EXPIRE_PASSWD.
    private const uint UserPrivilegeUser = 1;
    private const uint UserFlags = 0x0001 | 0x0040 | 0x10000;
    private const int NerrUserExists = 2224;
    private const int ErrorMemberInAlias = 1378;
    private const int NerrUserNotFound = 2221;
    private const int ErrorFileNotFound = 2;

    public string ConfigDirectory { get; } =
        Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ssh");

    public SshServerState ServerState() => new WindowsSshServerProbe().Probe();

    public string? InstallServer()
    {
        // 3010: installed, a restart is pending. sshd runs without it.
        var (exit, output) = RunTool(SystemTool("dism.exe"),
            $"/Online /Add-Capability /CapabilityName:{CapabilityName} /NoRestart", CapabilityTimeout);
        return exit is 0 or 3010 ? null : $"DISM exited with {exit}. {LastLines(output)}";
    }

    public string? StartServer()
    {
        var (exit, output) = RunTool(SystemTool("sc.exe"), $"config {WindowsSshServerProbe.ServiceName} start= auto", ToolTimeout);
        if (exit != 0)
        {
            return $"sc config exited with {exit}. {LastLines(output)}";
        }

        return ServiceAction(service =>
        {
            if (service.Status is not (ServiceControllerStatus.Running or ServiceControllerStatus.StartPending))
            {
                service.Start();
            }

            service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
        });
    }

    public string? RestartServer() => ServiceAction(service =>
    {
        if (service.Status != ServiceControllerStatus.Stopped)
        {
            service.Stop();
            service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
        }

        service.Start();
        service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
    });

    public string? AccountWindowsName(SshAgentAccount account)
    {
        try
        {
            return ((NTAccount)AccountSid.Resolve(account.LookupName).Translate(typeof(NTAccount))).Value;
        }
        catch (Exception ex) when (ex is IdentityNotMappedException or SystemException)
        {
            return null;
        }
    }

    public bool AccountExists(SshAgentAccount account)
    {
        try
        {
            _ = AccountSid.Resolve(account.LookupName);
            return true;
        }
        catch (IdentityNotMappedException)
        {
            return false;
        }
    }

    public string? RemoveServer()
    {
        // Stopped first, so DISM does not wait on a running service (or leave it to a restart).
        var stopError = ServiceAction(service =>
        {
            if (service.Status != ServiceControllerStatus.Stopped)
            {
                service.Stop();
                service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
            }
        });
        if (stopError is not null)
        {
            return $"the sshd service could not be stopped: {stopError}";
        }

        // 3010: removed, a restart is pending to finish it.
        var (exit, output) = RunTool(SystemTool("dism.exe"),
            $"/Online /Remove-Capability /CapabilityName:{CapabilityName} /NoRestart", CapabilityTimeout);
        return exit is 0 or 3010 ? null : $"DISM exited with {exit}. {LastLines(output)}";
    }

    public string? DeleteLocalUser(string user, out string? warning)
    {
        warning = null;
        SecurityIdentifier sid;
        try
        {
            sid = AccountSid.Resolve(".\\" + user);
        }
        catch (IdentityNotMappedException)
        {
            return null; // deleted already
        }

        var status = NativeMethods.NetUserDel(null, user);
        if (status != 0 && status != NerrUserNotFound)
        {
            return $"NetUserDel failed with {status} ({new Win32Exception(status).Message}).";
        }

        // The profile (C:\Users\<user> and its ProfileList entry) exists only once the account has logged on.
        if (!NativeMethods.DeleteProfile(sid.Value, null, null))
        {
            var error = Marshal.GetLastPInvokeError();
            if (error != ErrorFileNotFound)
            {
                warning = $"its profile could not be deleted ({error}: {new Win32Exception(error).Message}); remove it in "
                    + "System Properties > Advanced > User Profiles.";
            }
        }

        return null;
    }

    /// <summary>
    /// The security descriptor sshd gives <c>%ProgramData%\ssh</c> when its first start creates it
    /// (<c>create_prgdata_ssh_folder</c> in Win32-OpenSSH's <c>wmain_sshd.c</c>); it checks a folder that exists already.
    /// </summary>
    internal const string ConfigDirectorySddl = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)";

    public string? CreateConfigDirectory()
    {
        if (Directory.Exists(ConfigDirectory))
        {
            return null;
        }

        try
        {
            var security = new DirectorySecurity();
            security.SetSecurityDescriptorSddlForm(ConfigDirectorySddl);

            // SeRestorePrivilege: the owner is the Administrators group, which SYSTEM may not otherwise assign.
            SecurityPrivileges.Run(() => new DirectoryInfo(ConfigDirectory).Create(security));
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or System.Security.SecurityException)
        {
            return ex.Message;
        }
    }

    /// <summary>Rights that let a holder change the folder or what is in it.</summary>
    private const FileSystemRights WriteRights = FileSystemRights.WriteData | FileSystemRights.AppendData
        | FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes
        | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete | FileSystemRights.ChangePermissions
        | FileSystemRights.TakeOwnership;

    /// <summary>The owners and writers a safe %ProgramData%\ssh may have: SYSTEM, Administrators, TrustedInstaller.</summary>
    private static readonly HashSet<string> TrustedSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    };

    public string? ConfigDirectoryProblem()
    {
        try
        {
            var info = new DirectoryInfo(ConfigDirectory);
            if (!info.Exists)
            {
                return File.Exists(ConfigDirectory) ? "it is a file, not a folder." : null;
            }

            return DirectoryProblem(info.Attributes, info.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException
            or PlatformNotSupportedException)
        {
            return $"its owner and permissions could not be read ({ex.Message}).";
        }
    }

    /// <summary>
    /// The reason a folder (or file) with these attributes and security is not safe to write into, or run, as SYSTEM;
    /// or null.
    /// </summary>
    internal static string? DirectoryProblem(FileAttributes attributes, FileSystemSecurity security) =>
        DirectoryProblem(attributes, security, WriteRights);

    private static string? DirectoryProblem(FileAttributes attributes, FileSystemSecurity security, FileSystemRights refused)
    {
        if (attributes.HasFlag(FileAttributes.ReparsePoint))
        {
            return "it is a link (reparse point), not a plain folder.";
        }

        var owner = security.GetOwner(typeof(SecurityIdentifier))?.Value;
        if (owner is null || !TrustedSids.Contains(owner))
        {
            return $"it is owned by {owner ?? "no one"}, not by SYSTEM or Administrators.";
        }

        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = rule.IdentityReference.Value;
            var inheritOnly = rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly);

            // CREATOR OWNER applies only to what is created inside, which SYSTEM and Administrators then own.
            if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & refused) == 0
                || TrustedSids.Contains(sid) || (inheritOnly && (sid == "S-1-3-0" || refused != WriteRights)))
            {
                continue;
            }

            return $"{sid} may write to it ({rule.FileSystemRights}).";
        }

        return null;
    }

    /// <summary>
    /// The reason a folder above one that passed <see cref="DirectoryProblem"/> lets someone else put another in its
    /// place, or null. Creating a new entry beside it, which users may do in a drive's root, is not one;
    /// nor is the right to delete the root itself (<paramref name="isRoot"/>), which Windows never does.
    /// </summary>
    internal static string? AncestorProblem(FileAttributes attributes, FileSystemSecurity security, bool isRoot)
    {
        const FileSystemRights replaceRights = FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        return DirectoryProblem(attributes, security, isRoot ? replaceRights : replaceRights | FileSystemRights.Delete);
    }

    public string? LocalUserSid(string user)
    {
        try
        {
            return AccountSid.Resolve(".\\" + user).Value;
        }
        catch (IdentityNotMappedException)
        {
            return null;
        }
    }

    public string? CreateLocalUser(string user, out string? sid)
    {
        sid = null;
        var info = new UserInfo1
        {
            Name = user,
            Password = RandomPassword(),
            Privilege = UserPrivilegeUser,
            Comment = "Jenkins SSH agent (JenkinsAsService); logs on with the controller's key only",
            Flags = UserFlags,
        };
        var status = NativeMethods.NetUserAdd(null, 1, ref info, out _);
        if (status == NerrUserExists)
        {
            // Created meanwhile by someone else (AccountExists asked first): used, but not this call's to record.
            return null;
        }

        if (status != 0)
        {
            return $"NetUserAdd failed with {status} ({new Win32Exception(status).Message}).";
        }

        // Users membership: a workstation adds it on its own, a server does not; sshd needs it on neither, but
        // without it the account cannot read most of the machine and builds fail in confusing ways.
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var groupName = ((NTAccount)usersSid.Translate(typeof(NTAccount))).Value.Split('\\')[^1];
        var userSid = AccountSid.Resolve(".\\" + user);
        var sidBytes = new byte[userSid.BinaryLength];
        userSid.GetBinaryForm(sidBytes, 0);
        var handle = GCHandle.Alloc(sidBytes, GCHandleType.Pinned);
        try
        {
            var member = new LocalGroupMembersInfo0 { Sid = handle.AddrOfPinnedObject() };
            var added = NativeMethods.NetLocalGroupAddMembers(null, groupName, 0, ref member, 1);
            if (added is 0 or ErrorMemberInAlias)
            {
                sid = userSid.Value;
                return null;
            }

            // Deleted again, so a retry creates it afresh and adds it then; kept (and recorded) only if that fails.
            var reason = $"adding it to {groupName} failed with {added} ({new Win32Exception(added).Message})";
            var deleted = NativeMethods.NetUserDel(null, user);
            if (deleted is 0 or NerrUserNotFound)
            {
                return $"{reason}, so it was deleted again.";
            }

            sid = userSid.Value;
            return $"the user was created, but {reason}, and deleting it again failed with {deleted} "
                + $"({new Win32Exception(deleted).Message}). Add it to {groupName} by hand.";
        }
        finally
        {
            handle.Free();
        }
    }

    public string? ReadText(string path) => File.Exists(path) ? File.ReadAllText(path) : null;

    public void WriteText(string path, string text) => File.WriteAllText(path, text, new UTF8Encoding(false));

    public void WriteAuthorizedKeys(string path, string text, SshAgentAccount reader)
    {
        // sshd refuses a keys file that anyone but SYSTEM, Administrators or the user can write, or that another
        // account owns. Written beside it, given its DACL and owner, then moved over the old one.
        var temp = path + SshSetup.CandidateSuffix;
        WriteText(temp, text);
        var security = ServiceAcl.ProtectedFile(AccountSid.Resolve(reader.LookupName), FileSystemRights.Read);
        security.SetOwner(ServiceAcl.Administrators);
        new FileInfo(temp).SetAccessControl(security);
        File.Move(temp, path, overwrite: true);
    }

    public bool DeleteFile(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        File.Delete(path);
        return true;
    }

    public void ReplaceFile(string source, string destination, string backup) =>
        File.Replace(source, destination, backup, ignoreMetadataErrors: false);

    public string? ValidateConfig(string configPath)
    {
        var (exit, output) = RunTool(SystemTool(Path.Join("OpenSSH", "sshd.exe")), $"-t -f \"{configPath}\"", ToolTimeout);
        return exit == 0 ? null : $"exit code {exit}. {LastLines(output)}";
    }

    // remote comes from SshFirewallRemote.Normalize: addresses, subnets, ranges and LocalSubnet only, no spaces or quotes.
    public void SetFirewallRule(string name, IReadOnlyList<int> ports, string? remote)
    {
        // A rule that could not be deleted would stay beside the new one, and may admit more than it.
        _ = RemoveFirewallRule(name, out var removeError);
        if (removeError is not null)
        {
            throw new InvalidOperationException(removeError);
        }

        var scope = remote is null ? "profile=domain,private" : $"profile=any remoteip={remote}";
        var (exit, output) = RunTool(SystemTool("netsh.exe"),
            $"advfirewall firewall add rule name=\"{name}\" dir=in action=allow protocol=TCP localport={string.Join(",", ports)} {scope}",
            ToolTimeout);
        if (exit != 0)
        {
            throw new InvalidOperationException($"netsh could not add the firewall rule (exit code {exit}). {LastLines(output)}");
        }
    }

    // Through the firewall's COM policy, not netsh: netsh exits 1 both for "no such rule" and for a failure, and its
    // output is localized. The script prints the count, then an end marker, so anything else is a failed lookup.
    public bool? FirewallRuleExists(string name, out string? error)
    {
        var (exit, output) = RunTool(WindowsPowerShell, EncodedPowerShell(
            $"$ErrorActionPreference = 'Stop'; $n = '{name}'; @((New-Object -ComObject HNetCfg.FwPolicy2).Rules | Where-Object {{ $_.Name -eq $n }}).Count; '{EndMarker}'"),
            ToolTimeout);
        var lines = ScriptLines(output);
        if (exit == 0 && lines is [.., var count] && int.TryParse(count, CultureInfo.InvariantCulture, out var found))
        {
            error = null;
            return found > 0;
        }

        error = $"the firewall rule '{name}' could not be looked up (exit code {exit}). {LastLines(output)}";
        return null;
    }

    // Enabled inbound allow rules for TCP (or any protocol) on one of the ports, or on every port, whose program is
    // any or sshd.exe, whose service is any or sshd, and that is no app package's or user's (a Store app's rule admits
    // only that app's processes, and Windows has dozens on every port): what lets a connection reach sshd besides ours.
    // Disabled rules are skipped, so OpenSSH's stock rule counts only while it is enabled. Read from the active store
    // (Group Policy rules included) through NetSecurity's bulk filter queries: the COM policy's rule object does not
    // show its package to Windows PowerShell (LocalAppPackageId is INetFwRule3's, and the adapter sees INetFwRule).
    public IReadOnlyList<string>? OtherAllowRules(IReadOnlyList<int> ports, out string? error)
    {
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $ports = @({{string.Join(",", ports)}}); $ours = '{{SshSetup.FirewallRuleName}}'
            $sshd = Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'
            $rules = @{}
            # Filtered here: a filtered Get-NetFirewallRule that matches nothing is an error, not an empty answer.
            foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore)) {
                if ("$($r.Enabled)" -ne 'True' -or "$($r.Direction)" -ne 'Inbound' -or "$($r.Action)" -ne 'Allow') { continue }
                # A per-user rule (an app package's, installed for one user) applies to that user's processes; sshd
                # listens as SYSTEM.
                if ($r.DisplayName -ne $ours -and -not $r.Owner) { $rules[[string]$r.Name] = $r }
            }
            foreach ($f in @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -All)) {
                $app = [Environment]::ExpandEnvironmentVariables([string]$f.Program)
                if ($f.Package -or ($app -and $app -ne 'Any' -and $app -ne $sshd)) { $rules.Remove([string]$f.InstanceID) }
            }
            foreach ($f in @(Get-NetFirewallServiceFilter -PolicyStore ActiveStore -All)) {
                $svc = [string]$f.Service
                if ($svc -and $svc -ne 'Any' -and $svc -ne '*' -and $svc -ne 'sshd') { $rules.Remove([string]$f.InstanceID) }
            }
            foreach ($f in @(Get-NetFirewallPortFilter -PolicyStore ActiveStore -All)) {
                $id = [string]$f.InstanceID
                if (-not $rules.ContainsKey($id)) { continue }
                if ($f.Protocol -ne 'TCP' -and $f.Protocol -ne 'Any' -and $f.Protocol -ne '6') { continue }
                $hit = $false
                foreach ($part in @($f.LocalPort)) {
                    $part = ([string]$part).Trim()
                    if ($part -eq '' -or $part -eq 'Any') { $hit = $true }
                    elseif ($part -match '^(\d+)-(\d+)$') { $hit = $hit -or @($ports | Where-Object { $_ -ge [int]$Matches[1] -and $_ -le [int]$Matches[2] }).Count -gt 0 }
                    elseif ($part -match '^\d+$') { $hit = $hit -or $ports -contains [int]$part }
                }
                if (-not $hit) { continue }
                # Read again through the rule itself: the bulk answer is matched by ID, this one cannot be mismatched.
                $app = $rules[$id] | Get-NetFirewallApplicationFilter
                $program = [Environment]::ExpandEnvironmentVariables([string]$app.Program)
                if ($app.Package -or ($program -and $program -ne 'Any' -and $program -ne $sshd)) { continue }
                'RULE ' + $rules[$id].DisplayName
            }
            '{{EndMarker}}'
            """;
        var (exit, output) = RunTool(WindowsPowerShell, EncodedPowerShell(script), ToolTimeout);
        var lines = ScriptLines(output);
        if (exit == 0 && lines is not null)
        {
            error = null;
            return [.. lines.Where(l => l.StartsWith("RULE ", StringComparison.Ordinal)).Select(l => l[5..])];
        }

        error = $"the Windows Firewall rules could not be read (exit code {exit}). {LastLines(output)}";
        return null;
    }

    public string? EffectiveConfig(string configPath, string user, out string? error)
    {
        var (exit, output) = RunTool(SystemTool(Path.Join("OpenSSH", "sshd.exe")),
            $"-T -f \"{configPath}\" -C \"user={user},host=localhost,addr=127.0.0.1\"", ToolTimeout);
        error = exit == 0 ? null : $"exit code {exit}. {LastLines(output)}";
        return exit == 0 ? output : null;
    }

    public string? EffectiveConfigAsSystem(string user, out string? error) => SshdSystemCheck.Run(user, out error);

    public bool RunsAsSystem
    {
        get
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
        }
    }

    public string? ReadBanner(string address, int port, TimeSpan wait, out string? error)
    {
        var deadline = DateTime.UtcNow + wait;
        error = "no answer";
        while (true)
        {
            try
            {
                using var client = new TcpClient(address.Contains(':', StringComparison.Ordinal)
                    ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
                client.ReceiveTimeout = 5000;
                if (!client.ConnectAsync(address, port).Wait(TimeSpan.FromSeconds(5)))
                {
                    throw new SocketException((int)SocketError.TimedOut);
                }

                using var reader = new StreamReader(client.GetStream(), Encoding.ASCII);
                // RFC 4253 4.2: lines before the identification line are allowed; it starts with "SSH-".
                for (var i = 0; i < 20 && reader.ReadLine() is { } line; i++)
                {
                    if (line.StartsWith("SSH-", StringComparison.Ordinal))
                    {
                        error = null;
                        return line.Length > 255 ? line[..255] : line;
                    }
                }

                error = "the server on the port did not identify itself as SSH";
            }
            catch (Exception ex) when (ex is SocketException or IOException or AggregateException)
            {
                error = (ex as AggregateException)?.InnerException?.Message ?? ex.Message;
            }

            if (DateTime.UtcNow >= deadline)
            {
                return null;
            }

            Thread.Sleep(TimeSpan.FromSeconds(1));
        }
    }

    public bool FileExists(string path) => File.Exists(path);

    public string? MachineVariable(string name) =>
        Environment.GetEnvironmentVariable(name, EnvironmentVariableTarget.Machine) is { Length: > 0 } value ? value : null;

    // netsh exits 1 both for "no rule matches" and for a failure, so a failed delete is told apart by asking again.
    public bool RemoveFirewallRule(string name, out string? error)
    {
        error = null;
        var (exit, output) = RunTool(SystemTool("netsh.exe"), $"advfirewall firewall delete rule name=\"{name}\"", ToolTimeout);
        if (exit == 0)
        {
            return true;
        }

        switch (FirewallRuleExists(name, out var lookupError))
        {
            case false:
                return false;
            case true:
                error = $"netsh could not delete the firewall rule '{name}' (exit code {exit}). {LastLines(output)}";
                return false;
            default:
                error = $"netsh could not delete the firewall rule '{name}' (exit code {exit}), and whether it is still "
                    + $"there is unknown: {lookupError} {LastLines(output)}";
                return false;
        }
    }

    // By the rule's name (its ID), which unlike the display name netsh matches is never localized; the answer is
    // PowerShell's enum name, not localized output either.
    public bool? FirewallRuleEnabled(string id, out string? error)
    {
        error = null;
        var (exit, output) = RunTool(WindowsPowerShell, PowerShellCommand(
            $"$r = Get-NetFirewallRule -Name '{id}' -ErrorAction SilentlyContinue; if ($r) {{ [string]$r.Enabled }} else {{ 'None' }}"),
            ToolTimeout);
        var answer = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).LastOrDefault();
        switch (exit == 0 ? answer : null)
        {
            case "True":
                return true;
            case "False":
                return false;
            case "None":
                return null;
            default:
                error = $"Get-NetFirewallRule could not read the firewall rule '{id}' (exit code {exit}). {LastLines(output)}";
                return null;
        }
    }

    public string? EnableFirewallRule(string id, bool enabled)
    {
        var (exit, output) = RunTool(WindowsPowerShell,
            PowerShellCommand($"{(enabled ? "Enable" : "Disable")}-NetFirewallRule -Name '{id}' -ErrorAction Stop"), ToolTimeout);
        return exit == 0 ? null : $"exit code {exit}. {LastLines(output)}";
    }

    public void CopyFile(string source, string destination)
    {
        // The DACL goes with it, and the owner when it is SYSTEM or Administrators (any other owner is left to the
        // default): sshd refuses a keys file anyone else can write or own. A FileSecurity read and written back
        // unchanged persists nothing, so the sections are set explicitly. Only SYSTEM may make SYSTEM the owner
        // unaided; an administrator re-running setup-ssh needs SeRestorePrivilege, which it holds disabled, so the
        // write runs with it enabled (CI's key-rotation step: "not allowed to be the owner of this object").
        var sourceSecurity = new FileInfo(source).GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var sections = sourceSecurity.GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner
            && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
            ? AccessControlSections.Access | AccessControlSections.Owner
            : AccessControlSections.Access;
        var security = new FileSecurity();
        security.SetSecurityDescriptorBinaryForm(sourceSecurity.GetSecurityDescriptorBinaryForm(), sections);
        var temp = destination + SshSetup.CandidateSuffix;
        File.Copy(source, temp, overwrite: true);
        try
        {
            SecurityPrivileges.Run(() => new FileInfo(temp).SetAccessControl(security));
            File.Move(temp, destination, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    public string? DefaultShell
    {
        get
        {
            // The 64-bit view: sshd is native, and the x86 build must not read the WOW6432Node copy.
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(OpenSshRegistryKey);
            return key?.GetValue(DefaultShellValue) is string { Length: > 0 } value ? value : null;
        }
        set
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.CreateSubKey(OpenSshRegistryKey);
            if (value is null)
            {
                key.DeleteValue(DefaultShellValue, throwOnMissingValue: false);
            }
            else
            {
                key.SetValue(DefaultShellValue, value, RegistryValueKind.String);
            }
        }
    }

    private static string WindowsPowerShell => SystemTool(Path.Join("WindowsPowerShell", "v1.0", "powershell.exe"));

    internal const string EndMarker = "JAS-END";

    // A script of any quoting, as UTF-16LE Base64: nothing in it is reparsed by the command line. Names in it are this
    // program's constants and ports are integers. Progress is off: with output redirected, Windows PowerShell writes
    // progress records ("Preparing modules for first use") to stderr as CLIXML.
    private static string EncodedPowerShell(string script) =>
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "
        + Convert.ToBase64String(Encoding.Unicode.GetBytes("$ProgressPreference = 'SilentlyContinue'\n" + script));

    // The script's stdout lines before its end marker, or null when the marker is missing (it stopped part-way).
    // RunTool puts stderr after stdout, so anything PowerShell wrote there comes after the marker and is ignored.
    internal static string[]? ScriptLines(string output)
    {
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var end = Array.IndexOf(lines, EndMarker);
        return end < 0 ? null : lines[..end];
    }

    // The command has no double quotes of its own; ids and names are this program's constants.
    private static string PowerShellCommand(string command) =>
        $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{command}\"";

    /// <summary>A tool in System32 as a 64-bit process sees it: an x86 build on 64-bit Windows goes through Sysnative.</summary>
    private static string SystemTool(string relativePath)
    {
        var system = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess ? "Sysnative" : "System32";
        return Path.Join(Environment.GetFolderPath(Environment.SpecialFolder.Windows), system, relativePath);
    }

    private static string? ServiceAction(Action<ServiceController> action)
    {
        try
        {
            using var service = new ServiceController(WindowsSshServerProbe.ServiceName);
            action(service);
            return null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ServiceProcess.TimeoutException or Win32Exception)
        {
            return ex.InnerException is { } inner ? $"{ex.Message} {inner.Message}" : ex.Message;
        }
    }

    private static (int ExitCode, string Output) RunTool(string fileName, string arguments, TimeSpan timeout)
    {
        var start = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        try
        {
            using var process = Process.Start(start)!;
            var stdout = process.StandardOutput.ReadToEndAsync();
            var stderr = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(timeout))
            {
                process.Kill(entireProcessTree: true);
                return (-1, $"{Path.GetFileName(fileName)} did not finish within {timeout.TotalMinutes:0} minute(s).");
            }

            return (process.ExitCode, (stdout.Result + "\n" + stderr.Result).Trim());
        }
        catch (Win32Exception ex)
        {
            return (-1, $"{fileName} could not be started: {ex.Message}");
        }
    }

    private static string LastLines(string output) =>
        string.Join(" ", output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).TakeLast(5));

    /// <summary>
    /// 32 characters with every character class, so any local password policy accepts it. Never shown or stored:
    /// sshd logs a key-authenticated user on without it, and an administrator can reset it.
    /// </summary>
    private static string RandomPassword()
    {
        const string upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        const string lower = "abcdefghijkmnopqrstuvwxyz";
        const string digits = "23456789";
        const string symbols = "!#$%()*+-.:;=?@[]^_{}~";
        var chars = new List<char>
        {
            RandomNumberGenerator.GetItems<char>(upper, 1)[0],
            RandomNumberGenerator.GetItems<char>(lower, 1)[0],
            RandomNumberGenerator.GetItems<char>(digits, 1)[0],
            RandomNumberGenerator.GetItems<char>(symbols, 1)[0],
        };
        chars.AddRange(RandomNumberGenerator.GetItems<char>(upper + lower + digits + symbols, 28));
        var shuffled = chars.ToArray();
        RandomNumberGenerator.Shuffle<char>(shuffled);
        return new string(shuffled);
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo1
    {
        public string Name;
        public string Password;
        public uint PasswordAge;
        public uint Privilege;
        public string? HomeDir;
        public string? Comment;
        public uint Flags;
        public string? ScriptPath;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LocalGroupMembersInfo0
    {
        public IntPtr Sid;
    }

    private static class NativeMethods
    {
        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int NetUserAdd(string? serverName, int level, ref UserInfo1 buffer, out int parmError);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int NetLocalGroupAddMembers(string? serverName, string groupName, int level,
            ref LocalGroupMembersInfo0 buffer, int totalEntries);

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        internal static extern int NetUserDel(string? serverName, string userName);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool DeleteProfile(string sidString, string? profilePath, string? computerName);
    }
}
