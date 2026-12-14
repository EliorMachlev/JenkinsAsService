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
/// The agent's job object deliberately has no kill-on-close (see <see cref="AgentJobObject"/>), so when this
/// service dies without a stop (a crash, a kill from Task Manager, a failed <c>sc stop</c>), <c>java.exe</c> and
/// its builds keep running, still connected. The next start would launch a second agent under the same name,
/// which the controller refuses or which fights the first over the workspace. So every started agent is recorded
/// in <see cref="FileName"/> in the data folder, the record is dropped when the agent is killed, and a record found
/// at start-up names an agent the previous run left behind: its tree is killed before a new one starts.
/// </para>
/// <para>
/// The process is killed only when PID, image name and start time all still match, so a reused PID never costs an
/// unrelated process. Builds that outlived the dead <c>java.exe</c> are out of reach (their job handle died with
/// the service), as with WinSW.
/// </para>
/// </summary>
internal static class AgentPidFile
{
    internal const string FileName = "agent.pid";

    /// <summary>How long start-up waits for a killed leftover tree to be gone.</summary>
    internal static readonly TimeSpan KillWait = TimeSpan.FromSeconds(10);

    /// <summary>Records <paramref name="identity"/>. Never throws: a missing record only costs the guard.</summary>
    internal static void Write(string dataDirectory, AgentProcessIdentity identity, Action<string> warn)
    {
        var path = Path.Join(dataDirectory, FileName);
        try
        {
            File.WriteAllText(path, Format(identity));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warn($"Could not record the agent's PID in {path} ({ex.Message}); if this service dies without " +
                 "stopping, the next start cannot stop the agent it leaves running.");
        }
    }

    /// <summary>Drops the record. Never throws.</summary>
    internal static void Delete(string dataDirectory)
    {
        if (dataDirectory.Length == 0)
        {
            return;
        }

        try
        {
            File.Delete(Path.Join(dataDirectory, FileName));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Harmless: a stale record is ignored once its process has gone (start time no longer matches).
        }
    }

    /// <summary>
    /// Kills the agent a previous run recorded, when it is still running, and drops the record. Returns what was
    /// killed (null when nothing was: no record, an unreadable one, or no matching process).
    /// <para>
    /// The process is opened once and that handle is both checked and killed, so a PID reused between the check and
    /// the kill cannot cost another process. When the matching agent cannot be stopped, the record is kept and
    /// <see cref="LeftoverAgentException"/> thrown: starting a second agent beside it is what this guard prevents.
    /// </para>
    /// </summary>
    internal static AgentProcessIdentity? KillLeftover(string dataDirectory, Action<string> warn,
        Func<int, ILeftoverProcess?>? open = null)
    {
        var path = Path.Join(dataDirectory, FileName);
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
            if (process is null || process.Identity != recorded)
            {
                Delete(dataDirectory); // gone, or the PID now belongs to something else
                return null;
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

    // Opens the PID and keeps its handle (SafeHandle), so the identity read and the kill act on one process.
    // A process that cannot be opened is not one this service started (it runs as the service account).
    private static ILeftoverProcess? Open(int id)
    {
        Process? process = null;
        try
        {
            process = Process.GetProcessById(id);
            _ = process.SafeHandle;
            return new SystemLeftoverProcess(process);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException
                                       or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            process?.Dispose();
            return null;
        }
    }

    private sealed class SystemLeftoverProcess(Process process) : ILeftoverProcess
    {
        public AgentProcessIdentity? Identity => IdentityOf(process);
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
    AgentProcessIdentity? Identity { get; }
    bool HasExited { get; }
    void KillTree(TimeSpan wait);
}

/// <summary>An agent left running by a previous run could not be stopped; the service must not start another.</summary>
internal sealed class LeftoverAgentException(string message) : Exception(message);
