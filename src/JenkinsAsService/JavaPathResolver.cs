// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Locates <c>java.exe</c> from the configured path or <c>JAVA_HOME</c>, trying the directory itself and
/// its <c>bin</c> sub-folder. Throws when none of the candidates contain the executable.
/// </summary>
internal static class JavaPathResolver
{
    private const int MaxCandidates = 3;
    private const string JavaExeFilename = "java.exe";
    private const string JavaBinFolder = "bin";

    internal static string Resolve(string? configuredPath, string? javaHome)
    {
        var candidates = new List<string>(MaxCandidates);

        if (!string.IsNullOrWhiteSpace(configuredPath))
        {
            candidates.Add(configuredPath);
        }

        if (!string.IsNullOrWhiteSpace(javaHome))
        {
            candidates.Add(javaHome);
            candidates.Add(Path.Combine(javaHome, JavaBinFolder));
        }

        foreach (var path in candidates)
        {
            var exe = Path.Combine(path, JavaExeFilename);
            if (File.Exists(exe))
            {
                return exe;
            }
        }

        throw new InvalidOperationException(
            $"Cannot find java.exe. Set '{ConfigKeys.Agent.JavaPathPath}' in appsettings.json or the JAVA_HOME environment variable.");
    }

    /// <summary>Which of <see cref="Resolve"/>'s candidates <paramref name="resolvedExe"/> came from.</summary>
    internal static JavaSource SourceOf(string? configuredPath, string? javaHome, string resolvedExe)
    {
        bool Is(string folder) =>
            string.Equals(Path.Combine(folder, JavaExeFilename), resolvedExe, StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(configuredPath) && Is(configuredPath))
        {
            return JavaSource.JavaPath;
        }

        return !string.IsNullOrWhiteSpace(javaHome) && Is(javaHome) ? JavaSource.JavaHome : JavaSource.JavaHomeBin;
    }

    /// <summary>True when a Java path was configured but <paramref name="resolvedExe"/> came from <c>JAVA_HOME</c>.</summary>
    internal static bool FellBackFrom(string? configuredPath, string resolvedExe)
    {
        if (string.IsNullOrWhiteSpace(configuredPath))
        {
            return false;
        }

        var configured = Path.Combine(configuredPath, JavaExeFilename);
        return !string.Equals(configured, resolvedExe, StringComparison.OrdinalIgnoreCase);
    }
}
