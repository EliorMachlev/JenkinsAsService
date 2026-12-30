// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// The file of the <see cref="JavaReport"/>, shared by the worker that writes it and the <see cref="LogLevelController"/>
/// that deletes it once <c>Logging:Level</c> is no longer <c>Verbose</c>. One lock covers both, so a report still being
/// made when the level changes is not written after the delete.
/// </summary>
public sealed class JavaReportFile
{
    private readonly Lock _lock = new();
    private bool _wanted = true; // the worker asks for a report only when it started at Verbose
    private bool _leftReported;

    /// <summary>False once the level was changed from <c>Verbose</c>.</summary>
    internal bool Wanted
    {
        get
        {
            lock (_lock)
            {
                return _wanted;
            }
        }
    }

    /// <summary>The level is <c>Verbose</c>.</summary>
    internal void Want()
    {
        lock (_lock)
        {
            _wanted = true;
        }
    }

    /// <summary>Writes the report and returns its path, or null when it is no longer wanted.</summary>
    internal string? Write(string dataDirectory, string report)
    {
        lock (_lock)
        {
            return _wanted ? AgentSecretFile.Write(dataDirectory, JavaReport.FileName, report) : null;
        }
    }

    /// <summary>
    /// The level is not <c>Verbose</c>: the look into the JVM is over, and the report can hold secrets. Never throws; a
    /// file that stays (open in another program) is one warning. <paramref name="settings"/> are the running service's,
    /// so a data folder changed in the file since is not touched.
    /// </summary>
    internal void Delete(ServiceSettings settings, ILogger logger)
    {
        lock (_lock)
        {
            _wanted = false;
            var left = DeleteIn(settings);
            if (left is not null && !_leftReported)
            {
                logger.JavaReportNotDeleted(left);
            }

            _leftReported = left is not null; // a single save can be reported more than once
        }
    }

    // The path, if the file is still there.
    private static string? DeleteIn(ServiceSettings settings)
    {
        try
        {
            // A relative folder would resolve against the working folder (System32 for a service): not ours.
            if (DataPaths.DataDirectoryProblem(settings.Folders.Data) is not null)
            {
                return null;
            }

            var dataDirectory = DataPaths.ComputeDataDirectory(settings.Folders.Data);
            var path = Path.Join(dataDirectory, JavaReport.FileName);
            if (IsInput(settings.CaCertificate) || IsInput(settings.Remoting.LoggingConfig))
            {
                return null;
            }

            AgentSecretFile.Delete(path);
            return File.Exists(path) ? path : null;

            // A configured file of that name is an administrator's: the worker refuses the start over it.
            bool IsInput(string? value) =>
                AgentDirectories.Resolve(dataDirectory, value) is { } input && PathRules.SamePath(input, path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or IOException
                                       or UnauthorizedAccessException or NotSupportedException
                                       or System.Security.SecurityException)
        {
            return null; // A folder that cannot be worked out holds no report; validation names the problem.
        }
    }
}
