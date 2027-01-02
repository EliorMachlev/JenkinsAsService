// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using System.Globalization;

namespace JenkinsAsService;

/// <summary>Who a running agent process is: its PID, image name and start time (UTC). PIDs are reused, the
/// three together are not.</summary>
public readonly record struct AgentProcessIdentity(int Id, string Name, DateTime StartTimeUtc);

/// <summary>
/// The runaway-agent guard - this service's counterpart of WinSW's Runaway Process Killer (JENKINS-39231).
/// <para>
/// When this service dies without a stop (a crash, a kill from Task Manager), the agent's job object ends
/// <c>java.exe</c> and its builds with it (see <see cref="AgentJobObject"/>). Where Windows refused that job they
/// keep running, still connected, and the next start would launch a second agent under the same name,
/// which the controller refuses or which fights the first over the workspace. So every started agent is recorded
/// in <see cref="FileName"/> in the data folder's service-only subfolder (<see cref="PathIn"/>), the record is dropped when the agent is killed, and a record found
/// at start-up names an agent the previous run left behind: its tree is killed before a new one starts. A record whose
/// agent is gone is reported: it is the only trace of that death in this service's own log.
/// </para>
/// <para>
/// The process is killed only when PID, image name and start time all still match, so a reused PID never costs an
/// unrelated process. Builds that outlived the dead <c>java.exe</c> are out of reach (their job handle died with
/// the service), as with WinSW.
/// </para>
/// <para>
/// The subfolder (<see cref="DataPaths.ServiceFolderName"/>) grants SYSTEM and the service account only, and one
/// that is a link or owned by anyone else is neither written nor read: so no other user, administrators included,
/// can plant a record that names a process to kill, or point the record at a file of theirs that start-up would
/// delete. Build steps run as the service account and are not kept out; that is the account's own trust boundary.
/// </para>
/// </summary>
internal static class AgentPidFile
{
    internal const string FileName = "agent.pid";

    /// <summary>How long start-up waits for a killed leftover tree to be gone.</summary>
    internal static readonly TimeSpan KillWait = TimeSpan.FromSeconds(10);

    /// <summary>Where the record lives: <c>&lt;data&gt;\service\agent.pid</c>.</summary>
    internal static string PathIn(string dataDirectory) =>
        Path.Join(DataPaths.ServiceFolderPath(dataDirectory), FileName);

    /// <summary>
    /// Records <paramref name="identity"/>, through a temp file moved over the record, so a crash mid-write leaves
    /// the old record or the new one, never a torn one. Never throws: a missing record only costs the guard.
    /// </summary>
    internal static void Write(string dataDirectory, AgentProcessIdentity identity, Action<string> warn)
    {
        var path = PathIn(dataDirectory);
        if (PrepareFolder(dataDirectory) is { } problem)
        {
            warn($"Could not record the agent's PID: {problem}; if this service dies without stopping, the next " +
                 "start cannot stop the agent it leaves running.");
            return;
        }

        var temp = path + "." + Path.GetRandomFileName() + ".tmp";
        try
        {
            File.WriteAllText(temp, Format(identity));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            TryDeleteFile(temp);
            warn($"Could not record the agent's PID in {path} ({ex.Message}); if this service dies without " +
                 "stopping, the next start cannot stop the agent it leaves running.");
        }
    }

    /// <summary>Drops the record. Never throws.</summary>
    internal static void Delete(string dataDirectory)
    {
        if (dataDirectory.Length != 0 && DataPaths.FolderTrustProblem(DataPaths.ServiceFolderPath(dataDirectory)) is null)
        {
            // Harmless when it fails: a stale record is ignored once its process has gone (start time no longer matches).
            TryDeleteFile(PathIn(dataDirectory));
        }
    }

    // Creates the service-only folder, or re-applies its owner and DACL, so the record sits where nobody but SYSTEM
    // and this account can create, alias or replace a file. The service needs only to tell its own agent apart, so an
    // administrator has no entry: a configured file of theirs can never be (or link to) the record. Returns why it
    // cannot be used, or null.
    private static string? PrepareFolder(string dataDirectory)
    {
        var folder = DataPaths.ServiceFolderPath(dataDirectory);
        if (DataPaths.FolderTrustProblem(folder) is { } problem)
        {
            return $"the folder {folder} {problem}. Delete it so the service re-creates it";
        }

        try
        {
            if (!OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(folder);
                return null;
            }

            var security = ServiceAcl.ServiceOnlyDirectory(ServiceFolderAcl.CurrentUser());
            var info = new DirectoryInfo(folder);
            if (info.Exists)
            {
                info.SetAccessControl(security);
            }
            else
            {
                info.Create(security);
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException
                                       or System.Security.SecurityException or InvalidOperationException
                                       or System.Security.Principal.IdentityNotMappedException)
        {
            return $"the folder {folder} could not be created or restricted to the service ({ex.Message})";
        }
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Left for the next write or purge.
        }
    }

    /// <summary>
    /// Kills the agent a previous run recorded, when it is still running, and drops the record. Returns what was
    /// killed (null when nothing was: no record, an unreadable one, or no matching process). A process running under
    /// the recorded image name whose identity this account cannot read counts as the agent, not as gone; one whose
    /// identity reads but that cannot be held open is told apart by it, and is never killed.
    /// <para>
    /// The process is opened once and that handle is both checked and killed, so a PID reused between the check and
    /// the kill cannot cost another process. When the matching agent cannot be stopped, the record is kept and
    /// <see cref="LeftoverAgentException"/> thrown: starting a second agent beside it is what this guard prevents.
    /// </para>
    /// </summary>
    internal static AgentProcessIdentity? KillLeftover(string dataDirectory, Action<string> warn,
        Func<int, ILeftoverProcess?>? open = null)
    {
        var path = PathIn(dataDirectory);
        if (DataPaths.FolderTrustProblem(DataPaths.ServiceFolderPath(dataDirectory)) is { } problem)
        {
            // Not read: whoever can write there could name any process this account may kill.
            warn($"Not reading {path}: the folder {problem}. An agent left running by a previous run is not " +
                 "stopped. Delete the folder so the service re-creates it.");
            return null;
        }

        string text;
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            text = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warn($"Could not read {path} ({ex.Message}); an agent left running by a previous run is not stopped.");
            return null;
        }

        if (Parse(text) is not { } recorded)
        {
            Delete(dataDirectory);
            return null;
        }

        using (var process = (open ?? Open)(recorded.Id))
        {
            var identity = process?.Identity;
            if (process is null || (identity is not null && identity != recorded)
                || (identity is null && !string.Equals(process.Name, recorded.Name, StringComparison.OrdinalIgnoreCase)))
            {
                // Gone, or the PID now belongs to something else. A stop deletes the record, so there was most likely
                // none, but the delete can fail. The wording has to fit a power loss and a machine restart too.
                warn($"The previous run of this service may have ended without a normal stop (a crash, a kill, or the " +
                     $"machine going down): it left the record of its agent ({recorded.Name}, PID {recorded.Id}), " +
                     "which is no longer running. Builds that were running on it may have been lost.");
                Delete(dataDirectory);
                return null;
            }

            if (identity is null || !process.Held)
            {
                // Unreadable under the recorded image name: it may well be the agent, and treating it as gone would
                // start a second one beside it. Confirmed but not held: killing by PID instead of through a held
                // handle could hit a process that took the PID after the agent exited.
                throw new LeftoverAgentException(
                    $"The agent a previous run of this service left running ({recorded.Name}, PID {recorded.Id}) " +
                    $"could not be opened to {(identity is null ? "check or stop" : "stop")} it. Not starting a " +
                    "second agent beside it: end that process, then start the service again.");
            }

            string? failure = null;
            try
            {
                process.KillTree(KillWait);
            }
            catch (Exception ex)
            {
                failure = ex.Message;
            }

            if (failure is not null || !process.HasExited)
            {
                throw new LeftoverAgentException(
                    $"The agent a previous run of this service left running ({recorded.Name}, PID {recorded.Id}) " +
                    $"could not be stopped ({failure ?? $"still running after {KillWait.TotalSeconds:0}s"}). Not " +
                    "starting a second agent beside it: end that process, then start the service again.");
            }
        }

        Delete(dataDirectory);
        return recorded;
    }

    internal static string Format(AgentProcessIdentity identity) =>
        string.Join('\n', identity.Id.ToString(CultureInfo.InvariantCulture), identity.Name,
            identity.StartTimeUtc.Ticks.ToString(CultureInfo.InvariantCulture));

    internal static AgentProcessIdentity? Parse(string text)
    {
        var lines = text.Split('\n', StringSplitOptions.TrimEntries);
        return lines.Length == 3
               && int.TryParse(lines[0], NumberStyles.None, CultureInfo.InvariantCulture, out var id) && id > 0
               && lines[1].Length > 0
               && long.TryParse(lines[2], NumberStyles.None, CultureInfo.InvariantCulture, out var ticks)
               && ticks is > 0 and <= 3155378975999999999 // DateTime.MaxValue.Ticks
            ? new AgentProcessIdentity(id, lines[1], new DateTime(ticks, DateTimeKind.Utc))
            : null;
    }

    /// <summary>The identity of <paramref name="process"/>, or null when it cannot be read (exited, access denied).</summary>
    internal static AgentProcessIdentity? IdentityOf(Process process)
    {
        try
        {
            return new AgentProcessIdentity(process.Id, process.ProcessName, process.StartTime.ToUniversalTime());
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                                       or NotSupportedException)
        {
            return null;
        }
    }

    // Opens the PID and keeps its handle (SafeHandle, full access), so the identity read and the kill act on one
    // process. Null only when no process has the PID. One that runs but cannot be opened that way is returned not
    // held: its identity may still read (StartTime opens its own query-only handle) and its image name always does
    // (from the system's process list), which tells a reused PID from the agent; it is never killed.
    private static SystemLeftoverProcess? Open(int id)
    {
        Process process;
        try
        {
            process = Process.GetProcessById(id);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or NotSupportedException)
        {
            return null;
        }

        try
        {
            _ = process.SafeHandle;
            return new SystemLeftoverProcess(process, held: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception
                                       or NotSupportedException)
        {
            return new SystemLeftoverProcess(process, held: false);
        }
    }

    private sealed class SystemLeftoverProcess(Process process, bool held) : ILeftoverProcess
    {
        public AgentProcessIdentity? Identity => IdentityOf(process);
        public bool Held => held;

        public string? Name
        {
            get
            {
                try
                {
                    return process.ProcessName;
                }
                catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException
                                               or System.ComponentModel.Win32Exception)
                {
                    return null; // exited
                }
            }
        }

        public bool HasExited => process.HasExited;

        public void KillTree(TimeSpan wait)
        {
            process.Kill(entireProcessTree: true);
            process.WaitForExit(wait);
        }

        public void Dispose() => process.Dispose();
    }
}

/// <summary>A process opened by PID and held, for <see cref="AgentPidFile.KillLeftover"/>; a seam for tests.</summary>
internal interface ILeftoverProcess : IDisposable
{
    /// <summary>Null when it cannot be read: exited, or not even queryable by this account.</summary>
    AgentProcessIdentity? Identity { get; }

    /// <summary>Whether a full-access handle is held, so <see cref="KillTree"/> acts on the process checked.</summary>
    bool Held { get; }

    /// <summary>Its image name, readable without opening it; null once it has exited.</summary>
    string? Name { get; }

    bool HasExited { get; }
    void KillTree(TimeSpan wait);
}

/// <summary>An agent left running by a previous run could not be stopped; the service must not start another.</summary>
internal sealed class LeftoverAgentException(string message) : Exception(message);
