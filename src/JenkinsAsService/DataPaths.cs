// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Resolves the writable <em>data</em> directory, kept separate from the read-only install directory
/// (where the signed binary lives). Runtime artifacts the service must write live here so the install
/// folder can stay non-writable by the agent identity, closing the "agent overwrites its own .exe"
/// privilege-escalation vector. Within the data directory the cached agent binary lives in the
/// <see cref="AgentFolderName"/> subfolder and the Jenkins <c>-workDir</c> in <see cref="WorkFolderName"/>,
/// so build/workspace churn (git clean, workspace collisions) can never clobber <c>agent.jar</c> or its
/// integrity metadata. Default root: <c>%ProgramData%\JenkinsAsService</c> (the MSI grants the service
/// account write on it); override via the <c>DataDirectory</c> setting.
/// </summary>
internal static class DataPaths
{
    internal const string AppFolderName = "JenkinsAsService";

    /// <summary>Subfolder holding the cached <c>agent.jar</c> plus its ETag and SHA-256 sidecars — isolated
    /// from the work directory so a build step can't tamper with or corrupt the binary the watchdog launches.</summary>
    internal const string AgentFolderName = "agent";

    /// <summary>Subfolder used as the Jenkins agent <c>-workDir</c> (remoting/, workspace/, build output).</summary>
    internal const string WorkFolderName = "work";

    /// <summary>The service's own log in the data folder (text form); Serilog rolls it into <c>agent_NNN.log</c>.</summary>
    internal const string TextLogFileName = "agent.log";

    /// <summary>The service's own log in the data folder (<c>Logging:CompactLog</c> form), rolled like the text one.</summary>
    internal const string CompactLogFileName = "agent.clef";

    /// <summary>
    /// Returns the absolute data directory (creating it best-effort): the configured value if set
    /// (environment variables expanded), otherwise <c>%ProgramData%\JenkinsAsService</c>.
    /// </summary>
    internal static string ResolveDataDirectory(string? configured) =>
        EnsureDirectory(ComputeDataDirectory(configured));

    /// <summary>
    /// Why <paramref name="dataDirectory"/> may not hold the data, or null. The service account gets inheritable
    /// Modify on the data folder, so one that is, or contains, the install folder would let a build replace
    /// <c>JenkinsAsService.exe</c>, which the next repair, upgrade or uninstall runs as SYSTEM.
    /// </summary>
    internal static string? InstallFolderOverlap(string dataDirectory, string? installFolder = null)
    {
        var install = PathRules.Normalize(installFolder ?? AppContext.BaseDirectory);
        var data = PathRules.Normalize(Environment.ExpandEnvironmentVariables(dataDirectory.Trim()));
        return PathRules.SamePath(data, install) || PathRules.IsStrictlyInside(install, data)
            ? "The data folder must not be the install folder or a folder that contains it: the service account can "
              + "change everything in the data folder."
            : null;
    }

    /// <summary>
    /// Why <paramref name="configured"/> cannot be <c>Agent:DataDirectory</c>, or null when it can (empty means the
    /// default). The value must be fully qualified once environment variables are expanded: a relative one resolves
    /// against the working folder, which for a service is <c>C:\Windows\System32</c>, so the agent's data, logs and
    /// workspaces would be written there. Also refuses the drive-relative <c>C:data</c> form.
    /// </summary>
    internal static string? DataDirectoryProblem(string? configured) =>
        string.IsNullOrWhiteSpace(configured)
        || Path.IsPathFullyQualified(Environment.ExpandEnvironmentVariables(configured.Trim()))
            ? null
            : $"'{ConfigKeys.Agent.DataDirectoryPath}' must be a full path, such as D:\\JenkinsData or "
              + "%ProgramData%\\JenkinsAsService: a relative path would resolve against the service's working folder "
              + "(C:\\Windows\\System32). Leave it empty for the default.";

    /// <summary>
    /// The data directory path, <em>without</em> creating it. Uninstall cleanup needs the location of a
    /// directory it is about to delete — resolving through <see cref="ResolveDataDirectory"/> there would
    /// re-create the very tree being removed.
    /// </summary>
    internal static string ComputeDataDirectory(string? configured) =>
        string.IsNullOrWhiteSpace(configured)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                AppFolderName)
            : Environment.ExpandEnvironmentVariables(configured.Trim());

    /// <summary>Returns (creating best-effort) the agent-binary cache subfolder under the data directory.</summary>
    internal static string ResolveAgentDirectory(string dataDirectory) =>
        EnsureDirectory(Path.Combine(dataDirectory, AgentFolderName));

    /// <summary>Returns (creating best-effort) the agent work subfolder under the data directory.</summary>
    internal static string ResolveWorkDirectory(string dataDirectory) =>
        EnsureDirectory(ComputeWorkDirectory(dataDirectory));

    /// <summary>
    /// The agent work subfolder, <em>without</em> creating it: with <c>Agent:FailIfWorkDirIsMissing</c> a missing
    /// folder is the error to report, not something to paper over.
    /// </summary>
    internal static string ComputeWorkDirectory(string dataDirectory) => Path.Combine(dataDirectory, WorkFolderName);

    /// <summary>Subfolder the agent JVM writes heap dumps into when <c>Agent:HeapDumpOnOutOfMemory</c> is on.
    /// Inside the data directory, so uninstall's purge removes it with the rest of the tree.</summary>
    internal const string HeapDumpFolderName = "heapdumps";

    /// <summary>Returns (creating best-effort) the heap-dump subfolder under the data directory.</summary>
    internal static string ResolveHeapDumpDirectory(string dataDirectory) =>
        EnsureDirectory(HeapDumpFolderPath(dataDirectory));

    /// <summary>The heap-dump subfolder, without creating it.</summary>
    internal static string HeapDumpFolderPath(string dataDirectory) => Path.Combine(dataDirectory, HeapDumpFolderName);

    /// <summary>Subfolder for what only the service itself may read or write (<see cref="AgentPidFile"/>): SYSTEM
    /// and the service account, no one else (<see cref="ServiceAcl.ServiceOnlyDirectory"/>).</summary>
    internal const string ServiceFolderName = "service";

    /// <summary>The service-only subfolder, without creating it.</summary>
    internal static string ServiceFolderPath(string dataDirectory) => Path.Join(dataDirectory, ServiceFolderName);

    /// <summary>
    /// Why an existing folder the service keeps to itself (heap dumps, <see cref="ServiceFolderName"/>) cannot be
    /// used, or <see langword="null"/> when it can (or does not exist). A link would send what is written there (and
    /// any clean-up) wherever it points; a folder owned by another principal (for example created by a local user
    /// before the service first ran) lets that owner re-grant itself access to whatever lands in it, whatever DACL the
    /// service sets.
    /// </summary>
    internal static string? UntrustedFolderProblem(string directory)
    {
        var info = new DirectoryInfo(directory);
        try
        {
            if (!info.Exists)
            {
                return null;
            }

            if (info.Attributes.HasFlag(FileAttributes.ReparsePoint))
            {
                return "is a link (junction or symbolic link)";
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return $"cannot be inspected ({ex.Message})";
        }

        return OperatingSystem.IsWindows() && !ServiceFolderAcl.IsOwnedByService(info)
            ? "is not owned by SYSTEM, Administrators or the service account"
            : null;
    }

    /// <summary>
    /// Returns <paramref name="dir"/>, creating it best-effort: a failure is swallowed, and the file operation that
    /// needs the folder reports it.
    /// </summary>
    internal static string EnsureDirectory(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            // Best-effort: a managed install pre-creates and ACLs this folder, so creation here is a
            // fallback for portable/manual deployments. If it fails, downstream file ops surface the error.
        }

        return dir;
    }
}
