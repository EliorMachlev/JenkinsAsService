// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class JavaRuntimeInfoTests
{
    private static readonly string Home = Path.Join("Java", "jdk");
    private static readonly string Bin = Path.Join(Home, "bin");
    private static readonly string Exe = Path.Join(Bin, "java.exe");

    private static JavaRuntimeInfo Read(string? release, bool javac = true, JavaSource source = JavaSource.JavaHomeBin) =>
        JavaRuntimeInfo.Read(Exe, source,
            // A real release file always names JAVA_VERSION; one without it is not trusted (see ReadReleaseFile).
            p => p == Path.Join(Path.GetFullPath(Home), "release") && release is not null
                ? (release.Contains("JAVA_VERSION=", StringComparison.Ordinal) ? release : "JAVA_VERSION=\"21\"\n" + release)
                : null,
            p => javac && p == Path.Join(Path.GetFullPath(Bin), "javac.exe"));

    [Theory]
    [InlineData("IMPLEMENTOR=\"Amazon.com Inc.\"", "Amazon Corretto (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"Eclipse Adoptium\"", "Eclipse Temurin (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"AdoptOpenJDK\"", "AdoptOpenJDK (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"Microsoft\"", "Microsoft Build of OpenJDK")]
    [InlineData("IMPLEMENTOR=\"Azul Systems, Inc.\"", "Azul Zulu (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"BellSoft\"", "BellSoft Liberica (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"Red Hat, Inc.\"", "Red Hat build of OpenJDK")]
    [InlineData("IMPLEMENTOR=\"SAP SE\"", "SapMachine (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"IBM Corporation\"", "IBM Semeru (OpenJDK, OpenJ9)")]
    [InlineData("IMPLEMENTOR=\"Oracle Corporation\"", "Oracle OpenJDK")]
    [InlineData("IMPLEMENTOR=\"Oracle Corporation\"\nBUILD_TYPE=\"commercial\"", "Oracle JDK")]
    [InlineData("IMPLEMENTOR=\"Oracle Corporation\"\nGRAALVM_VERSION=\"23.0\"", "GraalVM")]
    [InlineData("IMPLEMENTOR=\"N/A\"\nIMPLEMENTOR_VERSION=\"Corretto-21.0.5.11.1\"", "Amazon Corretto (OpenJDK)")]
    [InlineData("IMPLEMENTOR=\"Acme Java\"", "Acme Java")]
    [InlineData("IMPLEMENTOR=\"ASAP Java\"", "ASAP Java")]
    [InlineData("IMPLEMENTOR=\"Microsoftish\"", "Microsoftish")]
    [InlineData("IMPLEMENTOR=\"N/A\"\nIMPLEMENTOR_VERSION=\"SapMachine\"", "SapMachine (OpenJDK)")]
    [InlineData("JAVA_VERSION=\"21\"", "Unknown distribution")]
    [InlineData("IMPLEMENTOR=\"\"", "Unknown distribution")]
    public void DistributionIsNamedFromTheReleaseFile(string release, string expected) =>
        Read(release).Distribution.Should().Be(expected);

    [Fact]
    public void DescribeGivesDistributionVersionKindPathAndSource()
    {
        var info = Read("JAVA_VERSION=\"21.0.5\"\nJAVA_RUNTIME_VERSION=\"21.0.5+11-LTS\"\nIMPLEMENTOR=\"Amazon.com Inc.\"");

        info.Major.Should().Be(21);
        info.Version.Should().Be("21.0.5+11-LTS");
        info.IsJdk.Should().BeTrue();
        info.Describe().Should().Be(
            $@"Amazon Corretto (OpenJDK) 21.0.5+11-LTS JDK at '{Path.GetFullPath(Exe)}', found through JAVA_HOME\bin");
    }

    [Fact]
    public void AMissingReleaseFileAndJavacReadAsUnknownJre()
    {
        var info = Read(null, javac: false, source: JavaSource.JavaPath);

        info.Major.Should().BeNull();
        info.Describe().Should().Be(
            $"Unknown distribution (version unknown) JRE at '{Path.GetFullPath(Exe)}', found through {ConfigKeys.Jvm.PathPath}");
    }

    [Fact]
    public void ARelativePathIsLoggedInFull() =>
        Read(null).ExePath.Should().Be(Path.GetFullPath(Exe)).And.Match(p => Path.IsPathRooted(p));

    [Fact]
    public void ARelativePathFindsItsReleaseFile()
    {
        // Jvm:Path = "bin": the resolver returns bin/java.exe, whose release file is in the working directory.
        var exe = Path.Join("bin", "java.exe");
        var release = Path.Join(Path.GetFullPath("bin"), "..", "release");
        var info = JavaRuntimeInfo.Read(exe, JavaSource.JavaPath,
            p => Path.GetFullPath(p) == Path.GetFullPath(release) ? "JAVA_VERSION=\"17.0.2\"\nIMPLEMENTOR=\"Eclipse Adoptium\"" : null,
            _ => false);

        info.Major.Should().Be(17);
        info.Distribution.Should().Be("Eclipse Temurin (OpenJDK)");
    }

    [Fact]
    public void VersionFallsBackToJAVAVERSION() =>
        Read("JAVA_VERSION=\"1.8.0_392\"").Version.Should().Be("1.8.0_392");

    [Fact]
    public void UnprintableOrOverlongValuesAreDropped()
    {
        var props = JavaRuntimeInfo.ParseProperties("A=\"ok\"\nB=\"" + new string('x', 201) + "\"\nC=\"a\u0007b\"\nA=\"second\"");
        props.Should().Equal(new Dictionary<string, string> { ["A"] = "ok" });
    }

    [Theory]
    [InlineData("cfg", "home", "cfg", "JavaPath")]
    [InlineData("cfg", "home", "home", "JavaHome")]
    [InlineData("", "home", "home/bin", "JavaHomeBin")]
    [InlineData("CFG", null, "cfg", "JavaPath")]
    public void SourceOfNamesTheFolderJavaExeCameFrom(string configured, string? home, string folder,
        string expected) =>
        JavaPathResolver.SourceOf(configured, home, Path.Join(folder, "java.exe")).ToString().Should().Be(expected);
}
