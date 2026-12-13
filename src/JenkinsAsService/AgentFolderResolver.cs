// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The agent's folders beyond the data, <c>agent.jar</c> cache and work folders the worker derives itself:
/// <c>Agent:JarCacheDirectory</c>, <c>TempDirectory</c> and <c>HomeDirectory</c> (resolved and created at start,
/// re-created before each bring-up), and the work and internal folders remoting really uses once the overrides in
/// <c>Agent:CustomArguments</c> apply. Built once per service run, by the worker's settings validation.
/// </summary>
internal sealed class AgentFolderResolver(
    ServiceSettings settings,
    string dataDir,
    string agentDir,
    string workDir,
    AgentRemotingOptions.CustomOverrides overrides,
    ILogger logger)
{
    /// <summary>The resolved <c>Agent:JarCacheDirectory</c>, or null for remoting's default. Set by <see cref="Resolve"/>.</summary>
    internal string? JarCacheDir { get; private set; }

    /// <summary>The resolved <c>Agent:TempDirectory</c>, or null for the account's. Set by <see cref="Resolve"/>.</summary>
    internal string? TempDir { get; private set; }

    /// <summary>The resolved <c>Agent:HomeDirectory</c>, or null for the account's. Set by <see cref="Resolve"/>.</summary>
    internal string? HomeDir { get; private set; }

    // Agent:JarCacheDirectory, TempDirectory and HomeDirectory: resolved and created at service start (and
    // re-created before each bring-up, EnsureAll). The temp folder is also emptied here, before any agent
    // runs, when it is safely a folder of its own; a stop request cancels that.
    internal void Resolve(CancellationToken cancellationToken)
    {
        var agent = settings.Agent;
        JarCacheDir = PrepareAgentFolder(agent.JarCacheDirectory, ConfigKeys.Agent.JarCacheDirectoryPath);
        TempDir = PrepareAgentFolder(agent.TempDirectory, ConfigKeys.Agent.TempDirectoryPath);
        HomeDir = PrepareAgentFolder(agent.HomeDirectory, ConfigKeys.Agent.HomeDirectoryPath);
        if (JarCacheDir is null && TempDir is null && HomeDir is null)
        {
            return;
        }

        logger.LogInformation("Agent folders: jar cache {JarCache}, temp {Temp}, home {Home}",
            JarCacheDir ?? "(remoting default)", TempDir ?? "(account default)", HomeDir ?? "(account default)");

        if (TempDir is null)
        {
            return;
        }

        // The remoting internal folder (work\remoting by default) is listed on its own: it sits inside the work
        // directory, so a temp folder pointed at it would pass the "holds none of these" test on work\ alone.
        // Every folder but work\ also owns its whole tree: a temp folder inside one would empty part of it. The home
        // folder is the one the JVM really gets, so a -Duser.home in Agent:JvmArguments (which wins) counts. So do
        // the -workDir, -internalDir and -jar-cache of Agent:CustomArguments, which go last and so win too.
        var internalDir = Path.Join(workDir, AgentRemotingOptions.EffectiveInternalDir(agent.InternalDir));
        var effectiveWorkDir = EffectiveWorkDirectory();
        string?[] owned =
        [
            agentDir, internalDir, JarCacheDir, HomeDir, EffectiveUserHome(workDir, agent.JvmArguments),
            DataPaths.HeapDumpFolderPath(dataDir), EffectiveInternalDirectory(), JarCacheOverride(),
        ];
        // The files the agent reads or keeps (#121, #125) must not be inside it either: cleanup runs before they
        // are resolved, and the remoting log's backups sit beside the log.
        string?[] inUse =
        [
            workDir, effectiveWorkDir, .. owned,
            AgentDirectories.Resolve(dataDir, settings.Connection.CaCertificate),
            AgentDirectories.Resolve(dataDir, agent.LoggingConfig),
            AgentDirectories.Resolve(dataDir, agent.RemotingLogFile),
        ];
        if (AgentDirectories.MayClean(TempDir, dataDir, inUse, owned))
        {
            // The old tree is moved aside - one rename, so start-up never waits for a large delete and the agent
            // never sees it - and deleted in the background once the agent runs (StartBackgroundCleanup). Trees
            // an earlier run left aside are deleted then too. A folder that cannot be moved is emptied in place.
            _pendingAside.AddRange(AgentDirectories.FindAside(TempDir));
            if (!AgentDirectories.TrySetAside(TempDir, out var aside))
            {
                AgentDirectories.Clean(TempDir, msg => logger.LogWarning("{Warning}", msg), cancellationToken);
            }
            else if (aside is not null)
            {
                _pendingAside.Add(aside);
                // The folder the agent gets is protected like the one Clean protects in place.
                if (OperatingSystem.IsWindows() && ServiceFolderAcl.Restrict(TempDir) is { } aclError)
                {
                    logger.LogWarning("{Setting}: the new folder's access could not be restricted to the service ({Error}).",
                        ConfigKeys.Agent.TempDirectoryPath, aclError);
                }
            }
        }
        else
        {
            logger.LogInformation(
                "{Setting} is not a folder of its own inside the data directory, so it is not emptied at start",
                ConfigKeys.Agent.TempDirectoryPath);
        }
    }

    private readonly List<string> _pendingAside = [];
    private readonly Lock _cleanupLock = new();
    private Task? _backgroundCleanup;

    /// <summary>
    /// Deletes, off the calling thread, the temp trees <see cref="Resolve"/> moved aside (and any an earlier run
    /// left). Called once the agent is running; later calls return the same task. A stop request ends it between
    /// items and never throws: what is left is found and deleted at the next start.
    /// </summary>
    internal Task StartBackgroundCleanup(CancellationToken cancellationToken)
    {
        lock (_cleanupLock)
        {
            if (_backgroundCleanup is not null)
            {
                return _backgroundCleanup;
            }

            var pending = _pendingAside.ToArray();
            return _backgroundCleanup = pending.Length == 0
                ? Task.CompletedTask
                : Task.Run(() =>
                {
                    try
                    {
                        foreach (var folder in pending)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            AgentDirectories.RemoveAside(folder, msg => logger.LogWarning("{Warning}", msg), cancellationToken);
                        }

                        logger.LogInformation("Removed {Count} old temp folder(s) in the background", pending.Length);
                    }
                    catch (OperationCanceledException)
                    {
                        // Stopping: the rest is deleted at the next start.
                    }
                }, CancellationToken.None);
        }
    }

    private string? PrepareAgentFolder(string configured, string setting)
    {
        var folder = AgentDirectories.Resolve(dataDir, configured);
        if (folder is not null)
        {
            EnsureAgentFolder(folder, setting);
        }

        return folder;
    }

    // Before each bring-up: a folder deleted while the service runs (a disk cleanup emptying temp folders) would
    // otherwise fail every relaunch, the JVM refusing a missing java.io.tmpdir or -jar-cache.
    internal void EnsureAll()
    {
        EnsureAgentFolder(JarCacheDir, ConfigKeys.Agent.JarCacheDirectoryPath);
        EnsureAgentFolder(TempDir, ConfigKeys.Agent.TempDirectoryPath);
        EnsureAgentFolder(HomeDir, ConfigKeys.Agent.HomeDirectoryPath);
    }

    // Best-effort, like the rest of DataPaths: the agent is still started, but the reason it may fail is logged
    // here rather than left to a JVM error naming no setting.
    private void EnsureAgentFolder(string? folder, string setting)
    {
        if (folder is null || Directory.Exists(DataPaths.EnsureDirectory(folder)))
        {
            return;
        }

        logger.LogWarning("{Setting}: the folder {Folder} does not exist and could not be created; the agent may fail " +
            "to start. Check that the service account may create it.", setting, folder);
    }

    // The work directory the agent really uses: a -workDir in Agent:CustomArguments (resolved against the agent's
    // working directory, the service's work folder) wins over the service's own.
    internal string EffectiveWorkDirectory() => FullPathOrNull(overrides.WorkDir, workDir) ?? workDir;

    // Remoting's internal folder inside the effective work directory, named by the last -internalDir.
    internal string EffectiveInternalDirectory() => Path.Join(EffectiveWorkDirectory(),
        AgentRemotingOptions.EffectiveInternalDir(overrides.InternalDir ?? settings.Agent.InternalDir));

    // The -jar-cache of Agent:CustomArguments, resolved against the agent's working directory; null when none.
    internal string? JarCacheOverride() => FullPathOrNull(overrides.JarCache, workDir);

    private static string? FullPathOrNull(string? path, string baseDirectory)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(path, baseDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    /// <summary>
    /// The full path of the last <c>-Duser.home=</c> in <paramref name="jvmArguments"/> (<c>Agent:JvmArguments</c>,
    /// which overrides <c>Agent:HomeDirectory</c>), resolved like the JVM does against its working directory
    /// <paramref name="workDir"/>; null when there is none or it is unusable.
    /// </summary>
    internal static string? EffectiveUserHome(string workDir, string? jvmArguments)
    {
        var value = AgentJvmOptions.LastPropertyValue(AgentArgumentParser.Parse(jvmArguments),
            AgentJvmOptions.HomeDirectoryProperty);
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        try
        {
            return Path.GetFullPath(value, workDir);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    // Agent:FailIfWorkDirIsMissing: checked before every start, because a volume can go away while the service
    // runs. Not a retryable bring-up failure - retrying cannot mount a disk - so it stops the service. Remoting's
    // -failIfWorkDirIsMissing also fails on a missing internal folder, so that is checked too: otherwise the agent
    // would exit at once on every relaunch.
    internal void EnsureWorkDirectoryPresent()
    {
        // A -failIfWorkDirIsMissing, -workDir or -internalDir in Agent:CustomArguments counts too: remoting acts on
        // the last of each, and those go last.
        if ((settings.Agent.FailIfWorkDirIsMissing || overrides.FailIfWorkDirIsMissing)
            && MissingWorkFolder(EffectiveWorkDirectory(),
                overrides.InternalDir ?? settings.Agent.InternalDir) is { } missing)
        {
            throw new WorkDirectoryMissingException(
                $"The agent {missing.Kind} {missing.Path} does not exist and {ConfigKeys.Agent.FailIfWorkDirIsMissingPath} " +
                "is on, so the agent is not started. Restore the folder (or the volume it is on), or run " +
                $"'JenkinsAsService {GrantDataAccessCommand.Name}' to create it, then start the service.");
        }
    }

    /// <summary>
    /// The default work folder is always the agent's starting folder (relative <c>-workDir</c> and <c>-jar-cache</c>
    /// values are resolved against it), even when a <c>-workDir</c> elsewhere is the one remoting uses or the
    /// missing-folder check is off. Missing, it would fail <c>Process.Start</c> with a bare "directory name is
    /// invalid". Called inside the bring-up, so a failure here (a volume still mounting) is retried.
    /// </summary>
    internal void EnsureStartingFolder()
    {
        if (Directory.Exists(workDir))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(workDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException(
                $"The agent's starting folder {workDir} does not exist and could not be created ({ex.Message}).", ex);
        }
    }

    /// <summary>
    /// The first folder remoting's <c>-failIfWorkDirIsMissing</c> would find missing - the work directory, then the
    /// internal folder in it (<c>Agent:InternalDir</c>, default <c>remoting</c>) - or null when both exist.
    /// </summary>
    internal static (string Kind, string Path)? MissingWorkFolder(string workDir, string? internalDir)
    {
        if (!Directory.Exists(workDir))
        {
            return ("work directory", workDir);
        }

        var internalPath = Path.Join(workDir, AgentRemotingOptions.EffectiveInternalDir(internalDir));
        return Directory.Exists(internalPath)
            ? null
            : ($"remoting internal folder ({ConfigKeys.Agent.InternalDirPath})", internalPath);
    }
}
