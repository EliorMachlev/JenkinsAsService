// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;

namespace JenkinsAsService;

/// <summary>
/// What the agent's JVM runs with, logged once per service start when <c>Logging:Level</c> is <c>Verbose</c> (#190):
/// every JVM flag (<c>-XX:+PrintFlagsFinal</c>) and the JVM's own settings (<c>-XshowSettings:all</c>). Both print and
/// exit, so they come from a java.exe of their own, given the agent's JVM options and environment. It is gone before the
/// agent starts: the two never share a port, a log file or the machine's memory.
/// <para>
/// The lines are logged as the JVM prints them, so nothing a later JDK adds goes missing. Only the service's own secrets
/// are redacted, as in all agent output; what an administrator puts in a JVM option is shown.
/// </para>
/// </summary>
internal static class JavaReport
{
    /// <summary>How long java.exe may take before it is killed: a <c>-version</c> run takes about a second.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    // A kill takes effect a moment later; bounded, so a java.exe that cannot be killed does not hold up the agent.
    private static readonly TimeSpan KillWait = TimeSpan.FromSeconds(5);

    /// <summary>How much of the end of an earlier JVM log is logged: a longer one would push out the service's own log.</summary>
    internal const int JvmLogTailBytes = 1024 * 1024;

    private const string LogOption = "-Xlog:";
    private const string GcLogOption = "-Xloggc:";
    private const string LogFileKey = "file=";
    private const string JarOption = "-jar";

    private static readonly string[] ReportOptions = ["-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version"];

    /// <summary>The report's launch, from the <paramref name="agent"/>'s: its java.exe, JVM options and environment.</summary>
    internal static ProcessStartInfo StartInfo(ProcessStartInfo agent)
    {
        var report = new ProcessStartInfo(agent.FileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = agent.StandardOutputEncoding,
            StandardErrorEncoding = agent.StandardErrorEncoding,
            CreateNoWindow = true,
            WorkingDirectory = agent.WorkingDirectory,
        };

        report.Environment.Clear();
        foreach (var (name, value) in agent.Environment)
        {
            report.Environment[name] = value;
        }

        foreach (var option in agent.ArgumentList.TakeWhile(a => a != JarOption).Concat(ReportOptions))
        {
            report.ArgumentList.Add(option);
        }

        return report;
    }

    /// <summary>
    /// Runs java.exe, logs its report at Debug and returns once it has exited or been killed. Never throws: a report
    /// that fails is a warning.
    /// </summary>
    internal static async Task RunAsync(IAgentProcessLauncher launcher, ProcessStartInfo agent,
        IReadOnlyList<string> secretPatterns, ILogger logger, TimeSpan timeout, CancellationToken cancellationToken)
    {
        try
        {
            // A log that cannot be read stops the report, not the agent.
            LogEarlierJvmLogs(agent, secretPatterns, logger);

            // Concurrent: the reader threads can still deliver a line after the exit is reported.
            var flags = new ConcurrentQueue<string>();
            var settings = new ConcurrentQueue<string>();
            using var java = launcher.Start(StartInfo(agent), flags.Enqueue, onErrorLine: settings.Enqueue);
            try
            {
                await java.Exited.WaitAsync(timeout, cancellationToken);
            }
            catch
            {
                java.KillAll();
                await java.WaitForTreeExitAsync(KillWait, CancellationToken.None);
                throw;
            }

            if (java.ExitCode != 0)
            {
                // The agent, given the same options, logs what java.exe said.
                logger.JavaReportFailed($"java.exe exited with code {java.ExitCode}");
                return;
            }

            foreach (var line in settings.Concat(flags).Where(l => !string.IsNullOrWhiteSpace(l)))
            {
                logger.JavaReportLine(SecretRedactor.Redact(line.TrimEnd(), secretPatterns));
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // The service is stopping.
        }
        catch (TimeoutException)
        {
            logger.JavaReportFailed($"java.exe did not finish within {timeout.TotalSeconds:0} seconds");
        }
        catch (Exception ex)
        {
            logger.JavaReportFailed(ex.Message);
        }
    }

    // Every java.exe rotates or overwrites the log files its options name, so the report's would cost the previous
    // agent run its log. Its lines go to the service log first.
    private static void LogEarlierJvmLogs(ProcessStartInfo agent, IReadOnlyList<string> secretPatterns, ILogger logger)
    {
        foreach (var file in agent.ArgumentList.TakeWhile(a => a != JarOption).Select(LogFileIn).OfType<string>())
        {
            var log = Path.Combine(Path.GetFullPath(agent.WorkingDirectory), file);
            if (!File.Exists(log))
            {
                continue; // no earlier run, stdout or stderr, or a name with %p or %t, which no other run reuses
            }

            using var stream = new FileStream(log, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var skipped = Math.Max(stream.Length - JvmLogTailBytes, 0);
            stream.Position = skipped;
            using var reader = new StreamReader(stream);
            if (skipped > 0)
            {
                reader.ReadLine(); // the rest of a line cut in two
            }

            logger.EarlierJvmLog(log, skipped);
            while (reader.ReadLine() is { } line)
            {
                logger.EarlierJvmLogLine(SecretRedactor.Redact(line, secretPatterns));
            }
        }
    }

    /// <summary>
    /// The output a JVM logging option names (<c>-Xlog:what:output:decorators:options</c>, <c>-Xloggc:file</c>), or
    /// null. The colon of a drive letter does not end it.
    /// </summary>
    internal static string? LogFileIn(string option)
    {
        if (option.StartsWith(GcLogOption, StringComparison.Ordinal))
        {
            return option[GcLogOption.Length..].Trim('"');
        }

        if (!option.StartsWith(LogOption, StringComparison.Ordinal)
            || option.IndexOf(':', LogOption.Length) is not (>= 0 and var what))
        {
            return null;
        }

        var output = option[(what + 1)..];
        if (output.StartsWith(LogFileKey, StringComparison.Ordinal))
        {
            output = output[LogFileKey.Length..];
        }

        if (output.StartsWith('"'))
        {
            return output[1..].Split('"')[0];
        }

        var drive = output.Length > 2 && output[1] == ':' && output[2] is ('\\' or '/') ? 2 : 0;
        var end = output.IndexOf(':', drive);
        return end < 0 ? output : output[..end];
    }
}
