// Copyright (c) 2024 All rights reserved
using System.Xml.Linq;

namespace JenkinsAsService.Tests;

/// <summary>
/// Files of the repository the tests read (the shipped <c>appsettings.json</c>, the installer's <c>.wxs</c>), found
/// by walking up from the test binary to the folder that holds them.
/// </summary>
internal static class RepoFiles
{
    /// <summary>The full path of the repository file at <paramref name="segments"/>, relative to the repo root.</summary>
    internal static string Find(params string[] segments)
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            var candidate = Path.GetFullPath(Path.Join([dir.FullName, .. segments]));
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        throw new FileNotFoundException($"Could not find {string.Join('/', segments)} above the test binary.");
    }

    /// <summary>The <c>appsettings.json</c> the service ships with.</summary>
    internal static string ShippedAppSettings => Find("src", "JenkinsAsService", ConfigKeys.FileName);

    /// <summary>
    /// The installer source <paramref name="file"/>, relative to <c>src/JenkinsAsService.Installer</c> (so
    /// <c>../JenkinsAsService.Bundle/Bundle.wxs</c> reaches the bundle).
    /// </summary>
    internal static XDocument Installer(string file) =>
        XDocument.Load(Find("src", "JenkinsAsService.Installer", file));
}
