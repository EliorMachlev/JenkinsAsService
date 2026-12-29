// Copyright (c) 2024 All rights reserved

using System.Buffers;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Xml.Linq;

namespace JenkinsAsService;

/// <summary>
/// Runs <c>sshd -T</c> as SYSTEM for an elevated administrator (#212): it looks up the account's groups with an S4U
/// logon only SYSTEM may make. A one-time scheduled task starts this executable's <see cref="SshdConfigReportCommand"/>,
/// which sends the answer back over a named pipe.
/// <list type="bullet">
/// <item>Nothing touches the disk: the pipe has a random name, is created first or not at all, admits one client, and
/// only SYSTEM may connect. The client gives this side no right to impersonate it.</item>
/// <item>SYSTEM runs nothing a non-administrator could have replaced: this executable and every folder above it are
/// checked first, and no shell or script is involved. Nothing Task Scheduler would expand reaches the task.</item>
/// <item>The verb gives up every privilege but <see cref="Privileges"/> before it starts sshd. The task cannot do that
/// itself: Task Scheduler refuses RequiredPrivileges for SYSTEM.</item>
/// <item>The task never overwrites one of the same name, can be read and changed by SYSTEM and Administrators only,
/// and is stopped and deleted however the check ends. A failed deletion is reported as an error. If that happens, or
/// this process dies first, Windows ends the task at <see cref="TimeLimit"/> and deletes it once it expires,
/// <see cref="Expiry"/> after it was registered.</item>
/// </list>
/// </summary>
internal static class SshdSystemCheck
{
    internal const string PipePrefix = "JenkinsAsService-sshd-";
    internal const string TaskPrefix = "JenkinsAsService sshd check ";

    private const int IdLength = 32;
    private static readonly SearchValues<char> LowercaseHex = SearchValues.Create("0123456789abcdef");
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private const int MaxReplyBytes = 1024 * 1024;
    private const string Succeeded = "OK";
    private const string Failed = "ERROR";

    // A protected DACL: SYSTEM and Administrators, full control. Other users cannot read, run or change the task.
    private const string TaskSecurity = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    private const string LocalSystemSid = "S-1-5-18";

    // CLSID_TaskScheduler. By CLSID, not the "Schedule.Service" name, so no lookup of the name is trusted.
    private static readonly Guid TaskSchedulerClass = new("0f87369f-a4e5-4cfc-bd3e-73e6154572dd");
    private const int TaskCreate = 2;
    private const int TaskLogonServiceAccount = 5;

    internal static readonly TimeSpan TimeLimit = TimeSpan.FromMinutes(2);
    internal static readonly TimeSpan Expiry = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromMinutes(1);

    /// <summary>
    /// What the verb's token keeps: acting as part of the operating system and impersonation, for the S4U logon, and
    /// folder traversal, which every account has.
    /// </summary>
    internal static readonly IReadOnlyList<string> Privileges =
        ["SeTcbPrivilege", "SeImpersonatePrivilege", "SeChangeNotifyPrivilege"];

    /// <summary><c>sshd -T</c>'s output for <paramref name="user"/>, or null with the reason in <paramref name="error"/>.</summary>
    internal static string? Run(string user, out string? error)
    {
        var executable = Environment.ProcessPath;
        error = !IsUser(user) ? "the account name cannot be passed to sshd." : ExecutableProblem(executable);
        if (error is not null)
        {
            return null;
        }

        try
        {
            return ReadReply(AskAsSystem(executable!, user), out error);
        }
        catch (OperationCanceledException)
        {
            error = "the scheduled task did not answer in time.";
        }
        catch (Exception ex) when (ex is COMException or IOException or UnauthorizedAccessException or ArgumentException
            or InvalidOperationException or Win32Exception)
        {
            error = $"the scheduled task could not be used (0x{ex.HResult:X8}): {ex.Message}";
        }

        return null;
    }

    /// <summary>
    /// The other end, as SYSTEM: connects to the waiting <see cref="Run"/>, and only then runs <paramref name="read"/>
    /// (<c>sshd -T</c>) and sends its answer.
    /// </summary>
    internal static void Reply(string pipeName, Func<(string? Effective, string? Error)> read)
    {
        // Anonymous: the server may not act as, or even identify, the SYSTEM account that connects.
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.None, TokenImpersonationLevel.Anonymous);
        pipe.Connect(ConnectTimeout);
        var (effective, error) = read();
        pipe.Write(Encoding.UTF8.GetBytes(FormatReply(effective, error)));
    }

    internal static string FormatReply(string? effective, string? error) =>
        $"{(effective is null ? Failed : Succeeded)}\n{effective ?? error}\n{WindowsSshHost.EndMarker}";

    /// <summary>The answer in a reply. One that is cut short is an error, never a shorter config.</summary>
    internal static string? ReadReply(string reply, out string? error)
    {
        const string end = "\n" + WindowsSshHost.EndMarker;
        var newline = reply.IndexOf('\n', StringComparison.Ordinal);
        var status = newline < 0 ? string.Empty : reply[..newline];
        if (status is not (Succeeded or Failed) || !reply.EndsWith(end, StringComparison.Ordinal)
            || reply.Length - end.Length <= newline)
        {
            error = "the scheduled task's answer was incomplete.";
            return null;
        }

        var text = reply[(newline + 1)..^end.Length];
        error = status == Failed ? text : null;
        return status == Failed ? null : text;
    }

    /// <summary>True for a pipe name <see cref="Run"/> makes; the verb connects to no other.</summary>
    internal static bool IsPipeName(string name) =>
        name.Length == PipePrefix.Length + IdLength && name.StartsWith(PipePrefix, StringComparison.Ordinal)
            && name.AsSpan(PipePrefix.Length).IndexOfAnyExcept(LowercaseHex) < 0;

    /// <summary>
    /// True for a name that stays one value on a command line and in sshd's comma-separated <c>-C</c> list.
    /// </summary>
    internal static bool IsUser(string user) =>
        user.Length > 0 && user[0] != '-' && user[^1] != '\\'
            && !user.Any(c => c is '"' or ',' or '=' || char.IsWhiteSpace(c) || char.IsControl(c));

    /// <summary>
    /// The name in hexadecimal (UTF-8), for the task's command line: Task Scheduler expands <c>%name%</c> and
    /// <c>$(Arg0)</c> there, and an account name may hold either.
    /// </summary>
    internal static string EncodeUser(string user) => Convert.ToHexString(Encoding.UTF8.GetBytes(user));

    /// <summary>The name <see cref="EncodeUser"/> encoded, or null when it is not one <see cref="IsUser"/> accepts.</summary>
    internal static string? DecodeUser(string encoded)
    {
        try
        {
            var user = StrictUtf8.GetString(Convert.FromHexString(encoded));
            return IsUser(user) ? user : null;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>True for a path Task Scheduler runs as it is written, with nothing in it to expand.</summary>
    internal static bool IsLiteralPath(string path) =>
        !path.Contains('%', StringComparison.Ordinal) && !path.Contains("$(", StringComparison.Ordinal);

    /// <summary>The task's definition. <paramref name="now"/> is UTC.</summary>
    internal static string TaskXml(string executable, string pipeName, string user, DateTime now)
    {
        XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        static string Boundary(DateTime time) =>
            time.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture);

        return new XElement(ns + "Task",
            new XAttribute("version", "1.3"),
            new XElement(ns + "RegistrationInfo",
                new XElement(ns + "Description", "One-time check of sshd's configuration by JenkinsAsService setup-ssh. Deleted when it is done.")),

            // Its start is already past, so it never fires: it is there because only a task with an end can expire.
            new XElement(ns + "Triggers",
                new XElement(ns + "TimeTrigger",
                    new XElement(ns + "Enabled", true),
                    new XElement(ns + "StartBoundary", Boundary(now.AddHours(-1))),
                    new XElement(ns + "EndBoundary", Boundary(now + Expiry)))),
            new XElement(ns + "Principals",
                new XElement(ns + "Principal",
                    new XAttribute("id", "System"),
                    new XElement(ns + "UserId", LocalSystemSid),
                    new XElement(ns + "RunLevel", "HighestAvailable"))),
            new XElement(ns + "Settings",
                new XElement(ns + "MultipleInstancesPolicy", "IgnoreNew"),
                new XElement(ns + "DisallowStartIfOnBatteries", false),
                new XElement(ns + "StopIfGoingOnBatteries", false),
                new XElement(ns + "AllowHardTerminate", true),
                new XElement(ns + "StartWhenAvailable", false),
                new XElement(ns + "AllowStartOnDemand", true),
                new XElement(ns + "Enabled", true),
                new XElement(ns + "Hidden", true),
                new XElement(ns + "WakeToRun", false),
                new XElement(ns + "ExecutionTimeLimit", System.Xml.XmlConvert.ToString(TimeLimit)),
                new XElement(ns + "DeleteExpiredTaskAfter", "PT0S")),
            new XElement(ns + "Actions",
                new XAttribute("Context", "System"),
                new XElement(ns + "Exec",
                    new XElement(ns + "Command", $"\"{executable}\""),
                    new XElement(ns + "Arguments",
                        $"{SshdConfigReportCommand.Name} {SshdConfigReportCommand.PipeOption} {pipeName} {SshdConfigReportCommand.UserOption} {EncodeUser(user)}")))).ToString();
    }

    // The same rule as for %ProgramData%\ssh: a file or folder someone else can write is not run as SYSTEM.
    private static string? ExecutableProblem(string? executable)
    {
        if (executable is null || Path.GetDirectoryName(executable) is not { } folder)
        {
            return "this program's own path is not known.";
        }

        // The checks below read the path as it is written; Task Scheduler would run what it expands to.
        if (!IsLiteralPath(executable))
        {
            return $"{executable} holds a % or $( that Task Scheduler would expand. Install to a folder without them.";
        }

        const AccessControlSections sections = AccessControlSections.Owner | AccessControlSections.Access;
        try
        {
            var file = new FileInfo(executable);
            var directory = new DirectoryInfo(folder);
            var checks = new List<(string Path, string? Problem)>
            {
                (folder, WindowsSshHost.DirectoryProblem(directory.Attributes, directory.GetAccessControl(sections))),
                (executable, WindowsSshHost.DirectoryProblem(file.Attributes, file.GetAccessControl(sections))),
            };
            for (var above = directory.Parent; above is not null; above = above.Parent)
            {
                checks.Add((above.FullName, WindowsSshHost.AncestorProblem(above.Attributes, above.GetAccessControl(sections),
                    isRoot: above.Parent is null)));
            }

            foreach (var (path, problem) in checks)
            {
                if (problem is not null)
                {
                    return $"{path} is not safe to run as SYSTEM: {problem} Run setup-ssh from the install folder, with only "
                        + "SYSTEM and Administrators able to change it.";
                }
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            return $"the owner and permissions of {executable} could not be read ({ex.Message}).";
        }
    }

    private static string AskAsSystem(string executable, string user)
    {
        var id = RandomNumberGenerator.GetHexString(IdLength, lowercase: true);
        var pipeName = PipePrefix + id;
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(ServiceAcl.LocalSystem, PipeAccessRights.FullControl, AccessControlType.Allow));

        // One instance: .NET then asks for the first of that name, so a pipe already there is an error.
        using var pipe = NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.In, maxNumberOfServerInstances: 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous, inBufferSize: 0, outBufferSize: 0, security);
        using var timeout = new CancellationTokenSource(TimeLimit);

        dynamic scheduler = Activator.CreateInstance(Type.GetTypeFromCLSID(TaskSchedulerClass, throwOnError: true)!)!;
        scheduler.Connect();
        var folder = scheduler.GetFolder("\\");
        var taskName = TaskPrefix + id;
        var task = folder.RegisterTask(taskName, TaskXml(executable, pipeName, user, DateTime.UtcNow), TaskCreate,
            LocalSystemSid, null, TaskLogonServiceAccount, TaskSecurity);
        try
        {
            task.Run(null);
            return ReadAll(pipe, timeout.Token).GetAwaiter().GetResult();
        }
        finally
        {
            // Deleting a task leaves a running instance alone, so it is stopped first. It has normally ended by now,
            // which may be reported as an error; one that cannot be stopped is ended by the task's own time limit.
            try
            {
                task.Stop(0);
            }
            catch (COMException)
            {
            }
            finally
            {
                folder.DeleteTask(taskName, 0);
            }
        }
    }

    private static async Task<string> ReadAll(NamedPipeServerStream pipe, CancellationToken cancel)
    {
        using (var connect = CancellationTokenSource.CreateLinkedTokenSource(cancel))
        {
            connect.CancelAfter(ConnectTimeout);
            await pipe.WaitForConnectionAsync(connect.Token).ConfigureAwait(false);
        }

        using var reply = new MemoryStream();
        var buffer = new byte[4096];
        int read;
        while ((read = await pipe.ReadAsync(buffer, cancel).ConfigureAwait(false)) > 0)
        {
            if (reply.Length + read > MaxReplyBytes)
            {
                throw new InvalidOperationException("the answer is too long.");
            }

            reply.Write(buffer, 0, read);
        }

        return Encoding.UTF8.GetString(reply.ToArray());
    }
}
