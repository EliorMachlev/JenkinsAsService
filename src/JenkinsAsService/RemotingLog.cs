// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Remoting's own logging (#125): <c>Agent:RemotingLogFile</c> (<c>-agentLog</c>), which remoting truncates at every
/// agent start, and the generated <c>-loggingConfig</c> used in debug mode.
/// </summary>
internal static class RemotingLog
{
    internal const string AgentLogOption = "-agentLog";
    internal const string LoggingConfigOption = "-loggingConfig";

    /// <summary>The generated configuration's file name, in the data folder (not a secret).</summary>
    internal const string DebugConfigFileName = "remoting-debug-logging.properties";

    /// <summary>
    /// <c>java.util.logging</c> configuration for <c>Logging:DebugMode</c> with no <c>Agent:LoggingConfig</c>:
    /// remoting's own loggers at FINE, to the console the service reads (each line arrives as <c>FINE: ...</c>
    /// and is logged at Debug), everything else at INFO as before.
    /// </summary>
    internal const string DebugConfig =
        "handlers=java.util.logging.ConsoleHandler\n" +
        "java.util.logging.ConsoleHandler.level=FINE\n" +
        ".level=INFO\n" +
        "hudson.remoting.level=FINE\n" +
        "org.jenkinsci.remoting.level=FINE\n" +
        "jenkins.slaves.level=FINE\n";

    /// <summary>
    /// Creates the folder of the remoting log <paramref name="logPath"/> if needed and returns null, or returns why the
    /// folder cannot hold the log. Remoting opens the log for writing as the service account and <see cref="Rotate"/>
    /// moves and deletes in that folder, so a link there would send both wherever it points; inside
    /// <paramref name="dataDirectory"/> every folder below it is checked, elsewhere the log's own folder. On Windows
    /// an existing folder must also be owned by SYSTEM, Administrators or the service identity: its owner could
    /// otherwise plant a link at the log's name. A folder the service creates gets the service-only DACL
    /// (<see cref="ServiceFolderAcl"/>); a failure to set it is reported to <paramref name="warn"/>.
    /// </summary>
    internal static string? PrepareFolder(string logPath, string dataDirectory, Action<string>? warn = null)
    {
        var setting = ConfigKeys.Agent.RemotingLogFilePath;
        var folder = Path.GetDirectoryName(Path.GetFullPath(logPath));
        if (string.IsNullOrEmpty(folder))
        {
            return null;
        }

        var dataRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dataDirectory));
        if (string.Equals(folder, dataRoot, StringComparison.OrdinalIgnoreCase))
        {
            return null; // the data folder itself: the service's own, and an operator may well have made it a link
        }

        try
        {
            // Inside the data folder every folder below it is checked; elsewhere the log's own folder only.
            var insideData = folder.StartsWith(dataRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
            for (var current = folder;
                 current is not null && (insideData ? current.Length > dataRoot.Length : current == folder);
                 current = Path.GetDirectoryName(current))
            {
                var info = new DirectoryInfo(current);
                if (info.Exists && (info.Attributes.HasFlag(FileAttributes.ReparsePoint) || info.LinkTarget is not null))
                {
                    return $"'{setting}': the folder {current} is a link (junction or symbolic link), so the remoting " +
                           "log would be written wherever it points. Use a real folder.";
                }
            }

            // The topmost missing folder is the one the service creates, and so restricts.
            string? created = null;
            for (var current = folder; current is not null && !Directory.Exists(current); current = Path.GetDirectoryName(current))
            {
                created = current;
            }

            if (created is null)
            {
                return OperatingSystem.IsWindows() && !ServiceFolderAcl.IsOwnedByService(new DirectoryInfo(folder))
                    ? $"'{setting}': the folder {folder} is not owned by SYSTEM, Administrators or the service account, " +
                      "so another user could redirect the remoting log. Make Administrators its owner or choose another folder."
                    : null;
            }

            Directory.CreateDirectory(folder);
            if (OperatingSystem.IsWindows() && ServiceFolderAcl.Restrict(created) is { } aclError)
            {
                warn?.Invoke($"'{setting}': could not restrict the new folder {created} to the service: {aclError}");
            }

            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return $"'{setting}': the folder {folder} cannot be prepared ({ex.Message}).";
        }
    }

    /// <summary>
    /// Keeps the previous runs' logs before remoting truncates <paramref name="path"/>: <c>NAME.EXT</c> becomes
    /// <c>NAME.1.EXT</c>, <c>NAME.1.EXT</c> becomes <c>NAME.2.EXT</c>, and so on, so that at most
    /// <paramref name="retained"/> files exist counting the one about to be written (<c>Logging:RetainedLogs</c>,
    /// as for the service log). Best effort: a file that cannot be moved is reported to <paramref name="warn"/> and
    /// the agent still starts. Never throws.
    /// </summary>
    internal static void Rotate(string path, int retained, Action<string>? warn = null)
    {
        try
        {
            if (!File.Exists(path))
            {
                return;
            }

            var keep = Math.Max(retained - 1, 0);

            // Backups beyond the limit, left by a larger Logging:RetainedLogs earlier, never expire otherwise.
            for (var i = keep + 1; File.Exists(Numbered(path, i)); i++)
            {
                File.Delete(Numbered(path, i));
            }

            if (keep == 0)
            {
                File.Delete(path);
                return;
            }

            File.Delete(Numbered(path, keep));
            for (var i = keep - 1; i >= 1; i--)
            {
                var from = Numbered(path, i);
                if (File.Exists(from))
                {
                    File.Move(from, Numbered(path, i + 1), overwrite: true);
                }
            }

            File.Move(path, Numbered(path, 1), overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            warn?.Invoke($"{ConfigKeys.Agent.RemotingLogFilePath}: the previous log could not be kept ({ex.Message}).");
        }
    }

    /// <summary>
    /// The name of the first input in <paramref name="inputs"/> that <see cref="Rotate"/> could move or delete, or
    /// <see langword="null"/>: the log path itself, or any of its numbered backups <c>NAME.n.EXT</c> (any n, since
    /// rotation also prunes backups beyond the retained count). Such an input (the logging configuration, the CA
    /// certificate, a launch file) would be destroyed before the agent starts. Compared as full paths,
    /// case-insensitively (Windows file names).
    /// </summary>
    internal static string? InputClash(string logPath, IEnumerable<(string Name, string? Path)> inputs)
    {
        var log = Path.GetFullPath(logPath);
        foreach (var (name, path) in inputs)
        {
            if (!string.IsNullOrEmpty(path) && IsRotatedBy(log, Path.GetFullPath(path)))
            {
                return name;
            }
        }

        return null;
    }

    // log itself, or Numbered(log, n) for some n >= 1; both full paths.
    private static bool IsRotatedBy(string log, string file)
    {
        if (string.Equals(log, file, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (!string.Equals(Path.GetDirectoryName(log), Path.GetDirectoryName(file), StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var prefix = Path.GetFileNameWithoutExtension(log) + ".";
        var suffix = Path.GetExtension(log);
        var fileName = Path.GetFileName(file);
        if (fileName.Length <= prefix.Length + suffix.Length
            || !fileName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            || !fileName.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var number = fileName[prefix.Length..^suffix.Length];
        return number.All(char.IsAsciiDigit) && number.TrimStart('0').Length > 0;
    }

    /// <summary><c>NAME.EXT</c> → <c>NAME.n.EXT</c> (<c>NAME</c> → <c>NAME.n</c> without an extension).</summary>
    internal static string Numbered(string path, int n)
    {
        var directory = Path.GetDirectoryName(path) ?? "";
        var extension = Path.GetExtension(path);
        return Path.Join(directory, $"{Path.GetFileNameWithoutExtension(path)}.{n}{extension}");
    }
}
