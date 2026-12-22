// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>How <see cref="WindowsSshHost"/> reads the output of its PowerShell firewall scripts (#113).</summary>
public sealed class WindowsSshHostScriptTests
{
    [Fact]
    public void Stderr_after_the_end_marker_is_ignored()
    {
        // RunTool's output: stdout, then stderr, where Windows PowerShell may put progress records as CLIXML.
        var output = $"1\r\n{WindowsSshHost.EndMarker}\r\n\n#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\" RefId=\"0\"></Obj></Objs>";

        WindowsSshHost.ScriptLines(output).Should().Equal("1");
    }

    [Fact]
    public void Rule_lines_before_the_marker_are_kept_in_order()
    {
        WindowsSshHost.ScriptLines($"RULE a\nRULE b c\n{WindowsSshHost.EndMarker}\n").Should().Equal("RULE a", "RULE b c");
    }

    [Theory]
    [InlineData("")]
    [InlineData("1")]
    [InlineData("RULE a\nNew-Object : Retrieving the COM class factory failed")]
    public void Output_without_the_end_marker_is_a_failed_lookup(string output)
    {
        WindowsSshHost.ScriptLines(output).Should().BeNull();
    }
}
