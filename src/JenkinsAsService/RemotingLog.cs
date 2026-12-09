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
    /// The name of the first input in <paramref name="inputs"/> that <paramref name="logPath"/> resolves to, or
    /// <see langword="null"/>. <see cref="Rotate"/> moves or deletes the log path before the agent starts, so a log
    /// path that is also an input (the logging configuration, the CA certificate, a launch file) would destroy it.
    /// Compared as full paths, case-insensitively (Windows file names).
    /// </summary>
    internal static string? InputClash(string logPath, IEnumerable<(string Name, string? Path)> inputs)
    {
        var log = Path.GetFullPath(logPath);
        foreach (var (name, path) in inputs)
        {
            if (!string.IsNullOrEmpty(path) && string.Equals(log, Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase))
            {
                return name;
            }
        }

        return null;
    }

    /// <summary><c>NAME.EXT</c> → <c>NAME.n.EXT</c> (<c>NAME</c> → <c>NAME.n</c> without an extension).</summary>
    internal static string Numbered(string path, int n)
    {
        var directory = Path.GetDirectoryName(path) ?? "";
        var extension = Path.GetExtension(path);
        return Path.Join(directory, $"{Path.GetFileNameWithoutExtension(path)}.{n}{extension}");
    }
}
