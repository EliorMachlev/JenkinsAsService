// Copyright (c) 2024 All rights reserved

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace JenkinsAsService;

/// <summary>
/// What the agent's JVM runs with, written to <see cref="FileName"/> once per service start when <c>Logging:Level</c>
/// is <c>Verbose</c> (#190): every JVM flag (<c>-XX:+PrintFlagsFinal</c>) and the JVM's own settings
/// (<c>-XshowSettings:all</c>). Both print and exit, so they come from a java.exe of their own, given the agent's JVM
/// options and environment. It is gone before the agent starts: the two never share a port or the machine's memory.
/// A file those options write (a GC log, a flight recording) is rotated or replaced once more, as each agent start does.
/// <para>
/// The lines are written as the JVM prints them, so nothing a later JDK adds goes missing. Only the service's own secrets
/// are redacted; what an administrator puts in a JVM option is shown. So the report has a file of its own, readable as
/// the launch files are, and never goes through the service log, which may be sent to a monitoring system.
/// </para>
/// </summary>
internal static class JavaReport
{
    /// <summary>The report in the data folder, replaced by the next one and deleted once the level is no longer
    /// <c>Verbose</c> (<see cref="DeleteFinished"/>). Not <c>.log</c>: a collector of <c>*.log</c>
    /// must not pick it up.</summary>
    internal const string FileName = "jvm-report.txt";

    /// <summary>How long java.exe may take before it is killed: a <c>-version</c> run takes about a second.</summary>
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    // A kill takes effect a moment later; bounded, so a java.exe that cannot be killed does not hold up the agent.
    private static readonly TimeSpan KillWait = TimeSpan.FromSeconds(5);

    private const string JarOption = "-jar";

    private static readonly string[] ReportOptions = ["-XX:+PrintFlagsFinal", "-XshowSettings:all", "-version"];

    /// <summary>
    /// Deletes the report: at another level the look into the JVM is over, and the file can hold secrets. Never throws.
    /// <paramref name="settings"/> are the running service's, so a data folder changed in the file since is not touched.
    /// </summary>
    internal static void DeleteFinished(ServiceSettings settings)
    {
        try
        {
            // A relative folder would resolve against the working folder (System32 for a service): not ours.
            if (DataPaths.DataDirectoryProblem(settings.Folders.Data) is not null)
            {
                return;
            }

            var dataDirectory = DataPaths.ComputeDataDirectory(settings.Folders.Data);
            var path = Path.Join(dataDirectory, FileName);
            if (!IsInput(settings.CaCertificate) && !IsInput(settings.Remoting.LoggingConfig))
            {
                AgentSecretFile.Delete(path);
            }

            // A configured file of that name is an administrator's: the worker refuses the start over it.
            bool IsInput(string? value) =>
                AgentDirectories.Resolve(dataDirectory, value) is { } input && PathRules.SamePath(input, path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException
                                       or UnauthorizedAccessException or NotSupportedException
                                       or System.Security.SecurityException)
        {
            // A folder that cannot be worked out holds no report; validation names the problem.
        }
    }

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
            // If this one fails, an earlier start's must not pass for it.
            AgentSecretFile.Delete(Path.Join(dataDirectory, FileName));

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

            logger.JavaReportWritten(AgentSecretFile.Write(dataDirectory, FileName, report.ToString()));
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
