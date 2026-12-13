// Copyright (c) 2024 All rights reserved

using System.Runtime.Versioning;
using Microsoft.Win32;

namespace JenkinsAsService;

/// <summary>
/// The installer's record of where it put things (<c>HKLM\SOFTWARE\JenkinsAsService\&lt;platform&gt;</c>, written by
/// InstallLocation.wxs). A major upgrade recovers <c>DATAFOLDER</c> from its <c>DataPath</c> value, re-creates that
/// folder and grants the service account Modify on it; so a data directory moved with <c>--set-data-dir</c> must be
/// recorded there too, or the next upgrade brings the old folder back and re-grants it while the config points
/// elsewhere (and the uninstall purge, which follows the config, then leaves it behind).
/// </summary>
internal static class InstallRegistry
{
    private const string KeyPrefix = @"SOFTWARE\JenkinsAsService\";
    private const string DataPathValue = "DataPath";

    // Each package writes its own platform's key, the x86 one through the 32-bit view.
    private static readonly (string Platform, RegistryView View)[] Keys =
    [
        ("x64", RegistryView.Registry64),
        ("arm64", RegistryView.Registry64),
        ("x86", RegistryView.Registry32),
    ];

    /// <summary>
    /// Points every installer record that already holds a <c>DataPath</c> at <paramref name="dataDirectory"/>. Creates
    /// nothing: a manual install has no record and needs none. Best effort; a failure is reported, not thrown, since
    /// the config itself has been written by then.
    /// </summary>
    internal static void UpdateDataPath(string dataDirectory, Action<string> warn)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        // As the installer writes a directory property: expanded, absolute, with a trailing backslash.
        var value = PathRules.Normalize(Environment.ExpandEnvironmentVariables(dataDirectory.Trim())) + @"\";
        foreach (var (platform, view) in Keys)
        {
            TryUpdate(platform, view, value, warn);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void TryUpdate(string platform, RegistryView view, string value, Action<string> warn)
    {
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = hklm.OpenSubKey(KeyPrefix + platform, writable: true);
            if (key?.GetValue(DataPathValue) is null)
            {
                return;
            }

            key.SetValue(DataPathValue, value, RegistryValueKind.String);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            warn($"Warning: the installer's record of the data directory (HKLM\\{KeyPrefix}{platform}) could not be " +
                 "updated; run this elevated, or the next upgrade will grant the service account the previous folder again.");
        }
    }
}
