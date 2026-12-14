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
    /// killed (null when nothing was). Never throws.
    /// </summary>
    internal static AgentProcessIdentity? KillLeftover(string dataDirectory, Action<string> warn,
        Func<int, AgentProcessIdentity?>? lookup = null, Action<int>? killTree = null)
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

        AgentProcessIdentity? killed = null;
        if (Parse(text) is { } recorded && (lookup ?? Lookup)(recorded.Id) is { } running && running == recorded)
        {
            try
            {
                (killTree ?? KillTree)(recorded.Id);
                killed = recorded;
            }
            catch (Exception ex)
            {
                warn($"Could not stop the agent a previous run left running ({recorded.Name}, PID {recorded.Id}): " +
                     $"{ex.Message}");
            }
        }

        Delete(dataDirectory);
        return killed;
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

    private static AgentProcessIdentity? Lookup(int id)
    {
        try
        {
            using var process = Process.GetProcessById(id);
            return IdentityOf(process);
        }
        catch (ArgumentException)
        {
            return null; // not running
        }
    }

    private static void KillTree(int id)
    {
        using var process = Process.GetProcessById(id);
        process.Kill(entireProcessTree: true);
        process.WaitForExit(KillWait);
    }
}
