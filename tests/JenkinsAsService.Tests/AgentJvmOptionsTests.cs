// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class AgentJvmOptionsTests
{
    private const string DumpDir = @"C:\ProgramData\JenkinsAsService\heapdumps";

    private static JvmOptions Build(JvmSettings jvm, int? major = 21, string? heapDumpDir = DumpDir, params string[] user) =>
        AgentJvmOptions.Build(jvm, major, heapDumpDir, user);

    [Fact]
    public void Default_settings_emit_only_the_encoding()
    {
        // The release defaults (#190): UTF-8 output, nothing else.
        var jvm = Build(new JvmSettings());

        jvm.Arguments.Should().Equal("-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8");
        jvm.Conflicts.Should().BeEmpty();
        jvm.OutputEncoding.Should().Be("UTF-8");
    }

    [Fact]
    public void Encoding_off_emits_nothing()
    {
        var jvm = Build(new JvmSettings { Encoding = "Off" });

        jvm.Arguments.Should().BeEmpty();
        jvm.OutputEncoding.Should().BeNull();
    }

    [Fact]
    public void Memory_settings_emit_their_options_in_a_fixed_order()
    {
        var jvm = Build(new JvmSettings { MaxHeap = " 1g ", OnOutOfMemory = OutOfMemoryAction.Both, Encoding = "Off" });

        jvm.Arguments.Should().Equal(
            "-Xmx1g",
            "-XX:+ExitOnOutOfMemoryError",
            "-XX:+HeapDumpOnOutOfMemoryError",
            "-XX:HeapDumpPath=" + DumpDir);
    }

    [Fact]
    public void Heap_dump_without_a_trusted_folder_is_not_enabled()
    {
        // HeapDumpDirectory.Prepare returns null for a folder it cannot trust; the JVM's fallback would be its
        // working directory, which builds can read, and a dump holds the agent secret.
        Build(new JvmSettings { OnOutOfMemory = OutOfMemoryAction.HeapDump, Encoding = "Off" }, heapDumpDir: null)
            .Arguments.Should().BeEmpty();
    }

    [Theory]
    [InlineData(8, new[] { "file.encoding", "sun.jnu.encoding" })]
    [InlineData(10, new[] { "file.encoding", "sun.jnu.encoding" })]
    [InlineData(11, new[] { "file.encoding" })]
    [InlineData(17, new[] { "file.encoding" })]
    [InlineData(18, new[] { "file.encoding" })]
    [InlineData(19, new[] { "file.encoding", "stdout.encoding", "stderr.encoding" })]
    [InlineData(21, new[] { "file.encoding", "stdout.encoding", "stderr.encoding" })]
    [InlineData(25, new[] { "file.encoding", "stdout.encoding", "stderr.encoding" })]
    public void Encoding_emits_only_the_properties_the_detected_jdk_honours(int major, string[] properties)
    {
        var jvm = Build(new JvmSettings { Encoding = "UTF-8" }, major);

        jvm.Arguments.Should().Equal(properties.Select(p => $"-D{p}=UTF-8"));
        jvm.OutputEncoding.Should().Be("UTF-8");
    }

    [Fact]
    public void An_undetected_jdk_gets_every_encoding_property()
    {
        // An unknown -D is ignored by every JVM, so over-emitting is harmless; under-emitting garbles output.
        Build(new JvmSettings { Encoding = "UTF-8" }, major: null).Arguments.Should().Equal(
            "-Dfile.encoding=UTF-8", "-Dsun.jnu.encoding=UTF-8", "-Dstdout.encoding=UTF-8", "-Dstderr.encoding=UTF-8");
    }

    [Fact]
    public void A_key_already_in_JvmArguments_wins_and_is_reported_without_its_value()
    {
        var agent = new JvmSettings { MaxHeap = "1g", OnOutOfMemory = OutOfMemoryAction.Exit, Encoding = "UTF-8" };

        var jvm = Build(agent, 21, DumpDir, "-Xmx4g", "-XX:-ExitOnOutOfMemoryError", "-Dstdout.encoding=Cp1252");

        jvm.Arguments.Should().Equal("-Dfile.encoding=UTF-8", "-Dstderr.encoding=UTF-8");
        jvm.Conflicts.Should().Equal(
            new JvmOptionConflict(ConfigKeys.Jvm.MaxHeapPath, "-Xmx"),
            new JvmOptionConflict(ConfigKeys.Jvm.OnOutOfMemoryPath, "-XX:ExitOnOutOfMemoryError"),
            new JvmOptionConflict(ConfigKeys.Jvm.EncodingPath, "-Dstdout.encoding"));
        jvm.OutputEncoding.Should().BeNull("which charset the output uses now depends on the operator's option");
    }

    [Fact]
    public void MaxHeapSize_is_recognised_as_the_long_form_of_Xmx()
    {
        var jvm = Build(new JvmSettings { MaxHeap = "1g", Encoding = "Off" }, 21, DumpDir, "-XX:MaxHeapSize=2g");

        jvm.Arguments.Should().BeEmpty();
        jvm.Conflicts.Should().ContainSingle().Which.Flag.Should().Be("-Xmx");
    }

    [Fact]
    public void A_user_heap_dump_path_overrides_only_the_path()
    {
        var jvm = Build(new JvmSettings { OnOutOfMemory = OutOfMemoryAction.HeapDump, Encoding = "Off" }, 21, DumpDir, @"-XX:HeapDumpPath=D:\dumps");

        jvm.Arguments.Should().Equal("-XX:+HeapDumpOnOutOfMemoryError");
        jvm.Conflicts.Should().ContainSingle().Which.Flag.Should().Be("-XX:HeapDumpPath");
    }

    [Fact]
    public void Unrelated_user_options_do_not_conflict()
    {
        var jvm = Build(new JvmSettings { MaxHeap = "1g", Encoding = "UTF-8" }, 21, DumpDir,
            "-Xms512m", "-Dhttps.proxyHost=proxy", "-XX:+UseG1GC", "-verbose:gc");

        jvm.Conflicts.Should().BeEmpty();
        jvm.Arguments.Should().Contain("-Xmx1g");
    }

    [Theory]
    [InlineData("-Xmx512m", "-Xmx")]
    [InlineData("-XX:MaxHeapSize=1g", "-Xmx")]
    [InlineData("-XX:+ExitOnOutOfMemoryError", "-XX:ExitOnOutOfMemoryError")]
    [InlineData("-XX:-ExitOnOutOfMemoryError", "-XX:ExitOnOutOfMemoryError")]
    [InlineData("-XX:HeapDumpPath=C:\\x", "-XX:HeapDumpPath")]
    [InlineData("-Dfile.encoding=UTF-8", "-Dfile.encoding")]
    [InlineData("-Dflag", "-Dflag")]
    [InlineData("-Xms512m", null)]
    [InlineData("-XX:", null)]
    [InlineData("-D", null)]
    [InlineData("-D=x", null)]
    [InlineData("-jar", null)]
    [InlineData("", null)]
    public void OptionKey_names_the_setting_an_option_controls(string option, string? key)
    {
        AgentJvmOptions.OptionKey(option).Should().Be(key);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData(null, true)]
    [InlineData("512m", true)]
    [InlineData("1g", true)]
    [InlineData("1G", true)]
    [InlineData("2048k", true)]
    [InlineData("2m", true)]
    [InlineData("1t", true)]
    [InlineData(" 1g ", true)]
    [InlineData("1m", false)]
    [InlineData("1024", false)]
    [InlineData("1.5g", false)]
    [InlineData("-1g", false)]
    [InlineData("0g", false)]
    [InlineData("1gb", false)]
    [InlineData("g", false)]
    [InlineData("1 g", false)]
    [InlineData("99999999999999999999g", false)]
    [InlineData("9999999999t", false)]
    public void MaxHeap_is_a_whole_number_with_a_unit_of_at_least_2m(string? value, bool valid)
    {
        AgentJvmOptions.IsValidMaxHeap(value).Should().Be(valid);
    }

    [Theory]
    [InlineData("", true)]
    [InlineData(null, true)]
    [InlineData("UTF-8", true)]
    [InlineData("windows-1252", true)]
    [InlineData("x-windows-950", true)]
    [InlineData("ISO_8859-1:1987", true)]
    [InlineData("Cp1252", true)]
    [InlineData("-Dx=y", false)]
    [InlineData("UTF 8", false)]
    [InlineData("\"UTF-8\"", false)]
    [InlineData("UTF-8 -Xmx1t", false)]
    // The launch files are UTF-8 and read in this charset: one that changes plain ASCII misreads them.
    [InlineData("UTF-16", false)]
    [InlineData("UTF-32", false)]
    [InlineData("IBM037", false)]
    [InlineData("x-no-such-charset", true)]   // unknown to .NET: the JVM's call, as before
    public void Encoding_is_a_java_charset_name(string? value, bool valid)
    {
        AgentJvmOptions.IsValidEncoding(value).Should().Be(valid);
    }

    [Fact]
    public void Encoding_names_longer_than_64_characters_are_refused()
    {
        AgentJvmOptions.IsValidEncoding(new string('a', 64)).Should().BeTrue();
        AgentJvmOptions.IsValidEncoding(new string('a', 65)).Should().BeFalse();
    }

    [Fact]
    public void Output_encoding_resolves_utf8_without_a_bom_and_code_pages_without_registration()
    {
        var utf8 = AgentJvmOptions.ResolveOutputEncoding("utf-8");
        utf8.Should().NotBeNull();
        utf8!.WebName.Should().Be("utf-8");
        utf8.GetPreamble().Should().BeEmpty();

        AgentJvmOptions.ResolveOutputEncoding("windows-1252")!.CodePage.Should().Be(1252);
        AgentJvmOptions.ResolveOutputEncoding("Cp1252")!.CodePage.Should().Be(1252, "Java spells it Cp1252");
        AgentJvmOptions.ResolveOutputEncoding("UTF_16")!.CodePage.Should().Be(1200);
        AgentJvmOptions.ResolveOutputEncoding("x-java-only-charset").Should().BeNull("an unknown name leaves the reader's default");
        AgentJvmOptions.ResolveOutputEncoding("").Should().BeNull();
    }
}
