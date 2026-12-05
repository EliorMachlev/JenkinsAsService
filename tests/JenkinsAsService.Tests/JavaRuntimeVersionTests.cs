// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class JavaRuntimeVersionTests
{
    [Theory]
    [InlineData("1.8.0_392", 8)]
    [InlineData("1.7.0", 7)]
    [InlineData("9", 9)]
    [InlineData("11.0.21", 11)]
    [InlineData("17.0.2", 17)]
    [InlineData("21", 21)]
    [InlineData("22-ea", 22)]
    [InlineData("25.0.1+8-LTS", 25)]
    [InlineData("", null)]
    [InlineData(null, null)]
    [InlineData("abc", null)]
    [InlineData("0", null)]
    [InlineData("1.", null)]
    public void ParseMajor_reads_both_version_schemes(string? version, int? major)
    {
        JavaRuntimeVersion.ParseMajor(version).Should().Be(major);
    }

    [Fact]
    public void ParseReleaseFile_reads_JAVA_VERSION_and_ignores_similar_keys()
    {
        // The real layout of a Temurin 17 release file, CRLF and all; JAVA_VERSION_DATE must not be mistaken for it.
        const string release = "IMPLEMENTOR=\"Eclipse Adoptium\"\r\nJAVA_RUNTIME_VERSION=\"17.0.9+9\"\r\n" +
                               "JAVA_VERSION_DATE=\"2023-10-17\"\r\nJAVA_VERSION=\"17.0.9\"\r\nOS_ARCH=\"x86_64\"\r\n";

        JavaRuntimeVersion.ParseReleaseFile(release).Should().Be(17);
        JavaRuntimeVersion.ParseReleaseFile("IMPLEMENTOR=\"x\"\n").Should().BeNull();
        JavaRuntimeVersion.ParseReleaseFile("JAVA_VERSION=\"1.8.0_392\"").Should().Be(8);
    }

    [Fact]
    public void Detect_looks_beside_bin_then_one_level_up_for_a_jdk8_jre()
    {
        var read = new List<string>();
        string? Reader(string path)
        {
            read.Add(path);
            return path == Path.Join(@"C:\jdk8", "release") ? "JAVA_VERSION=\"1.8.0_392\"" : null;
        }

        JavaRuntimeVersion.Detect(@"C:\jdk8\jre\bin\java.exe", Reader).Should().Be(8);
        read.Should().Equal(Path.Join(@"C:\jdk8\jre", "release"), Path.Join(@"C:\jdk8", "release"));
    }

    [Fact]
    public void Detect_is_null_when_nothing_can_be_read()
    {
        JavaRuntimeVersion.Detect(@"C:\nowhere\bin\java.exe", _ => null).Should().BeNull();
        JavaRuntimeVersion.Detect(@"C:\nowhere\bin\java.exe", _ => "garbage").Should().BeNull();
        JavaRuntimeVersion.Detect(@"C:\Java\jlink-rt\bin\java.exe", p => p == @"C:\Java\release" ? "JAVA_VERSION=\"1.8.0_1\"" : null)
            .Should().BeNull("only a jre folder looks one level up");
        JavaRuntimeVersion.Detect(null).Should().BeNull();
        JavaRuntimeVersion.Detect("").Should().BeNull();
        JavaRuntimeVersion.Detect("java.exe").Should().BeNull("a bare file name has no runtime folder");
    }

    [Fact]
    public void Detect_reads_a_real_release_file_and_tolerates_a_missing_one()
    {
        var home = Path.Combine(Path.GetTempPath(), "JAS_Jdk_" + Guid.NewGuid().ToString("N")[..8]);
        var bin = Path.Combine(home, "bin");
        Directory.CreateDirectory(bin);
        try
        {
            var java = Path.Combine(bin, "java.exe");
            JavaRuntimeVersion.Detect(java).Should().BeNull("no release file yet");

            File.WriteAllText(Path.Combine(home, "release"), "JAVA_VERSION=\"21.0.2\"\n");
            JavaRuntimeVersion.Detect(java).Should().Be(21);
        }
        finally
        {
            Directory.Delete(home, recursive: true);
        }
    }
}
