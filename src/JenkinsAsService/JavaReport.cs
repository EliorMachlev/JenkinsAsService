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
}
