// Copyright (c) 2024 All rights reserved
using System.Globalization;
using FluentAssertions;
using Microsoft.Extensions.Configuration;
using Serilog;

namespace JenkinsAsService.Tests;

/// <summary>
/// The logging values Program.cs reads before the logger exists, outside its try block: an exception there ended
/// the process with nothing logged, so every unusable value comes back as its default, only to build the logger
/// (the start still fails on it: <see cref="ConfigValueTypesTests"/>, <see cref="ValidateSettingsTests"/>).
/// </summary>
public class BootLoggingSettingsTests
{
    private static IConfiguration Section(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.ToDictionary(v => $"{ConfigKeys.Section}:{v.Key}", v => (string?)v.Value))
            .Build()
            .GetSection(ConfigKeys.Section);

    [Fact]
    public void Configured_values_are_read()
    {
        var boot = BootLoggingSettings.Read(Section(
            (ConfigKeys.Logging.LevelPath, "debug"),
            (ConfigKeys.Logging.CompactPath, "True"),
            (ConfigKeys.Logging.RetainedPath, "7")));

        boot.Should().Be(new BootLoggingSettings(true, true, 7));
    }

    [Fact]
    public void Absent_values_take_their_defaults()
    {
        BootLoggingSettings.Read(Section())
            .Should().Be(new BootLoggingSettings(false, false, LoggingSettings.DefaultRetained));
    }

    [Fact]
    public void Values_that_do_not_parse_take_their_defaults_without_throwing()
    {
        var boot = BootLoggingSettings.Read(Section(
            (ConfigKeys.Logging.LevelPath, "yes"),
            (ConfigKeys.Logging.CompactPath, "ish"),
            (ConfigKeys.Logging.RetainedPath, "three")));

        boot.Should().Be(new BootLoggingSettings(false, false, LoggingSettings.DefaultRetained));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    public void A_retained_count_below_one_is_replaced_by_the_default(string retained)
    {
        BootLoggingSettings.Read(Section((ConfigKeys.Logging.RetainedPath, retained)))
            .RetainedLogs.Should().Be(LoggingSettings.DefaultRetained);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("three")]
    public void The_file_sink_can_be_built_from_whatever_the_read_returns(string retained)
    {
        // The original failure: Serilog throws "At least one file must be retained" while the logger is built.
        var boot = BootLoggingSettings.Read(Section((ConfigKeys.Logging.RetainedPath, retained)));
        var dir = Path.Join(Path.GetTempPath(), $"jas-boot-{Guid.NewGuid():N}");

        try
        {
            var act = () => new LoggerConfiguration()
                .WriteTo.File(Path.Join(dir, "log.txt"), retainedFileCountLimit: boot.RetainedLogs,
                    formatProvider: CultureInfo.InvariantCulture)
                .CreateLogger()
                .Dispose();

            act.Should().NotThrow();
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
    }
}
