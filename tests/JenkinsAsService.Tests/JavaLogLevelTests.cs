// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The level prefixes of java.util.logging's SimpleFormatter, in English and in every locale the JVM translates them
/// for. The localized lines are real OpenJDK 21 output (<c>Logger.info/warning/severe</c> under
/// <c>-Duser.language/-Duser.country</c>), measured for #166: of 17 locales probed, only de, ja and zh_CN translate.
/// </summary>
public class JavaLogLevelTests
{
    [Theory]
    [InlineData("INFO: Connected", "Info", "Connected")]
    [InlineData("WARNING: Careful", "Warning", "Careful")]
    [InlineData("SEVERE: Failed", "Severe", "Failed")]
    // de_DE
    [InlineData("INFORMATION: Connected", "Info", "Connected")]
    [InlineData("WARNUNG: Careful", "Warning", "Careful")]
    [InlineData("SCHWERWIEGEND: Failed", "Severe", "Failed")]
    // ja_JP
    [InlineData("情報: Connected", "Info", "Connected")]
    [InlineData("警告: Careful", "Warning", "Careful")]
    [InlineData("重大: Failed", "Severe", "Failed")]
    // zh_CN (WARNING is the same word as in Japanese)
    [InlineData("信息: Connected", "Info", "Connected")]
    [InlineData("严重: Failed", "Severe", "Failed")]
    // Below INFO (English only): the generated remoting debug configuration logs at FINE
    [InlineData("CONFIG: Loaded", "Debug", "Loaded")]
    [InlineData("FINE: Frame sent", "Debug", "Frame sent")]
    [InlineData("FINER: Detail", "Debug", "Detail")]
    [InlineData("FINEST: More detail", "Debug", "More detail")]
    public void A_level_prefix_in_any_translated_locale_is_recognised(string line, string severity, string message)
    {
        JavaLogLevel.TryParse(line, out var parsed, out var text).Should().BeTrue();

        parsed.ToString().Should().Be(severity);
        text.Should().Be(message);
    }

    [Theory]
    [InlineData("Connected to the controller")]
    [InlineData("info: lower case is not a SimpleFormatter level")]
    [InlineData("SEVERE:no space after the colon")]
    [InlineData("  SEVERE: indented")]
    [InlineData("\tat hudson.remoting.Engine.run(Engine.java:1)")]
    public void Anything_else_has_no_level(string line)
    {
        JavaLogLevel.TryParse(line, out _, out _).Should().BeFalse();
    }
}
