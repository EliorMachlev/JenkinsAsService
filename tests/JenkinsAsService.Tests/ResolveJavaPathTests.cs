// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ResolveJavaPathTests
{
    private const string JavaExeFilename = "java.exe";
    [Fact]
    public void Throws_when_no_java_found()
    {
        var act = () => JavaPathResolver.Resolve(null, null);

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*java.exe*");
    }

    [Fact]
    public void Throws_when_paths_dont_contain_java()
    {
        var act = () => JavaPathResolver.Resolve(@"C:\nonexistent", @"C:\also-nonexistent");

        act.Should().Throw<InvalidOperationException>()
            .WithMessage("*java.exe*");
    }

    [Fact]
    public void Resolves_from_configured_path()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "JAS_Test_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            File.WriteAllBytes(Path.Combine(tempDir, JavaExeFilename), []);

            JavaPathResolver.Resolve(tempDir, null)
                .Should().Be(Path.Combine(tempDir, JavaExeFilename));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Resolves_from_JAVA_HOME_bin()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "JAS_Test_" + Guid.NewGuid().ToString("N"));
        var binDir = Path.Combine(tempDir, "bin");
        Directory.CreateDirectory(binDir);

        try
        {
            File.WriteAllBytes(Path.Combine(binDir, JavaExeFilename), []);

            JavaPathResolver.Resolve(null, tempDir)
                .Should().Be(Path.Combine(binDir, JavaExeFilename));
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Configured_path_takes_priority_over_JAVA_HOME()
    {
        var configDir = Path.Combine(Path.GetTempPath(), "JAS_Config_" + Guid.NewGuid().ToString("N"));
        var homeDir = Path.Combine(Path.GetTempPath(), "JAS_Home_" + Guid.NewGuid().ToString("N"));
        var homeBin = Path.Combine(homeDir, "bin");
        Directory.CreateDirectory(configDir);
        Directory.CreateDirectory(homeBin);

        try
        {
            File.WriteAllBytes(Path.Combine(configDir, JavaExeFilename), []);
            File.WriteAllBytes(Path.Combine(homeBin, JavaExeFilename), []);

            JavaPathResolver.Resolve(configDir, homeDir)
                .Should().Be(Path.Combine(configDir, JavaExeFilename));
        }
        finally
        {
            Directory.Delete(configDir, recursive: true);
            Directory.Delete(homeDir, recursive: true);
        }
    }

    [Theory]
    [InlineData(null, false)]
    [InlineData("  ", false)]
    [InlineData(@"C:\jdk\bin", false)]
    [InlineData(@"C:\JDK\BIN", false)]
    [InlineData(@"C:\jdk", true)]
    [InlineData(@"C:\gone\bin", true)]
    public void A_configured_path_that_was_not_used_is_reported(string? configured, bool fellBack)
    {
        JavaPathResolver.FellBackFrom(configured, Path.Combine(@"C:\jdk\bin", JavaExeFilename)).Should().Be(fellBack);
    }
}
