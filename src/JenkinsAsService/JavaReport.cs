// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// What the agent's JVM runs with, written to <see cref="FileName"/> once per service start when <c>Logging:Level</c>
/// is <c>Verbose</c> (#190): every JVM flag (<c>-XX:+PrintFlagsFinal</c>) and the JVM's own settings
/// (<c>-XshowSettings:all</c>). Both print and exit, so they come from a java.exe of their own, given the agent's JVM
/// options and environment. It is gone before the agent starts: the two never share a port, a log file or the
/// machine's memory.
/// <para>
/// The lines are written as the JVM prints them, so nothing a later JDK adds goes missing. Only the service's own secrets
/// are redacted; what an administrator puts in a JVM option is shown. So the report has a file of its own, readable as
/// the launch files are, and never goes through the service log, which may be sent to a monitoring system.
/// </para>
/// </summary>
internal static class JavaReport
{
    /// <summary>The report in the data folder, replaced by the next one. Not <c>.log</c>: a collector of <c>*.log</c>
    /// must not pick it up.</summary>
    internal const string FileName = "jvm-report.txt";

    /// <summary>How long java.exe may take before it is killed: a <c>-version</c> run takes about a second.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    // A kill takes effect a moment later; bounded, so a java.exe that cannot be killed does not hold up the agent.
    private static readonly TimeSpan KillWait = TimeSpan.FromSeconds(5);

    /// <summary>How much of the end of an earlier JVM log is kept: the JVM does not have to limit its size.</summary>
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
    /// Runs java.exe, writes its report and returns once it has exited or been killed. Never throws: a report
    /// that fails is a warning.
    /// </summary>
    internal static async Task RunAsync(IAgentProcessLauncher launcher, ProcessStartInfo agent,
        string dataDirectory, IReadOnlyList<string> secretPatterns, ILogger logger, TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        try
        {
            // On disk before java.exe can replace those logs. One that cannot be kept stops the report, not the agent.
            var earlierLogs = EarlierJvmLogs(agent, secretPatterns);
            AgentSecretFile.Write(dataDirectory, FileName, earlierLogs);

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

            var report = new StringBuilder();
            foreach (var line in settings.Concat(flags).Where(l => !string.IsNullOrWhiteSpace(l)))
            {
                report.AppendLine(SecretRedactor.Redact(line.TrimEnd(), secretPatterns));
            }

            logger.JavaReportWritten(AgentSecretFile.Write(dataDirectory, FileName, report.Append(earlierLogs).ToString()));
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
    // agent run its log. Its lines are kept in the report.
    private static string EarlierJvmLogs(ProcessStartInfo agent, IReadOnlyList<string> secretPatterns)
    {
        var kept = new StringBuilder();
        foreach (var file in agent.ArgumentList.TakeWhile(a => a != JarOption).Select(LogFileIn)
                     .OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase))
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

            kept.AppendLine().AppendLine(CultureInfo.InvariantCulture, $"Earlier JVM log {log} (first {skipped} bytes left out):");
            while (reader.ReadLine() is { } line)
            {
                kept.AppendLine(SecretRedactor.Redact(line, secretPatterns));
            }
        }

        return kept.ToString();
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
