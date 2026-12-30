// Copyright (c) 2024 All rights reserved

using Microsoft.Extensions.Configuration;

namespace JenkinsAsService;

/// <summary>
/// The <c>Jenkins:Logging</c> values <c>Program.cs</c> reads before the logger exists, to build it. That read runs
/// outside the host's error handling, so it must not throw: a hand-edited value that does not parse (
/// <c>"Retained": "three"</c>, <c>"Level": "Loud"</c>) or a retained count Serilog refuses (below 1) is
/// replaced by its default here, only so that the logger can be built: the start then fails, with the setting
/// named in the log, through <see cref="ConfigValueTypes"/> (a value that does not parse) or the bound-settings
/// validation (a count below 1), instead of the process dying with nothing logged.
/// </summary>
internal sealed record BootLoggingSettings(bool DebugMode, bool CompactLog, int RetainedLogs)
{
    /// <summary>Reads the three values from the <c>Jenkins</c> section, each unusable one as its default.</summary>
    internal static BootLoggingSettings Read(IConfiguration jenkinsSection)
    {
        var debugMode = LoggingSettings.IsDebug(
            ReadOrDefault(jenkinsSection, ConfigKeys.Logging.LevelPath, ServiceLogLevel.Information));
        var compactLog = ReadOrDefault(jenkinsSection, ConfigKeys.Logging.CompactPath, false);
        var retainedLogs = ReadOrDefault(jenkinsSection, ConfigKeys.Logging.RetainedPath,
            LoggingSettings.DefaultRetained);

        if (!LoggingSettings.IsValidRetained(retainedLogs))
        {
            retainedLogs = LoggingSettings.DefaultRetained;
        }

        return new BootLoggingSettings(debugMode, compactLog, retainedLogs);
    }

    private static T ReadOrDefault<T>(IConfiguration section, string key, T fallback)
        where T : struct
    {
        try
        {
            return section.GetValue<T?>(key) ?? fallback;
        }
        catch (InvalidOperationException)
        {
            return fallback;
        }
    }
}
