// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class ParseArgumentsTests
{
    [Theory]
    [InlineData(@"""-Djava.io.tmpdir=D:\build tmp\\"" -Xmx4g", @"-Djava.io.tmpdir=D:\build tmp\", "-Xmx4g")]
    [InlineData(@"-workDir ""D:\agent work\\"" -noCertificateCheck", "-workDir", @"D:\agent work\", "-noCertificateCheck")]
    [InlineData(@"C:\dir\ -a", @"C:\dir\", "-a")]
    [InlineData(@"""a\\\""b""", @"a\""b")]
    public void BackslashesBeforeAQuoteFollowTheWindowsRules(string input, params string[] expected)
    {
        AgentArgumentParser.Parse(input).Should().Equal(expected);
    }

    [Theory]
    [InlineData(@"""-Djava.io.tmpdir=D:\build tmp\"" -Xmx4g", true)]
    [InlineData(@"-a ""b", true)]
    [InlineData(@"""-Dx=D:\t\\"" -Xmx4g", false)]
    [InlineData(@"-Dmsg=\""hi\""", false)]
    [InlineData(null, false)]
    public void AQuoteLeftOpenIsReported(string? input, bool unclosed)
    {
        AgentArgumentParser.HasUnclosedQuote(input).Should().Be(unclosed);
    }

    [Fact]
    public void ReturnsEmptyForNull()
    {
        AgentArgumentParser.Parse((string?)null).Should().BeEmpty();
    }

    [Fact]
    public void ReturnsEmptyForWhitespace()
    {
        AgentArgumentParser.Parse("   ").Should().BeEmpty();
    }

    [Fact]
    public void SplitsSimpleArguments()
    {
        AgentArgumentParser.Parse("-noCertificateCheck -webSocket")
            .Should().Equal("-noCertificateCheck", "-webSocket");
    }

    [Fact]
    public void HandlesQuotedArgumentsWithSpaces()
    {
        AgentArgumentParser.Parse("-Xmx512m \"-Dpath=C:\\Program Files\\Java\"")
            .Should().Equal("-Xmx512m", "-Dpath=C:\\Program Files\\Java");
    }

    [Fact]
    public void HandlesExtraWhitespace()
    {
        AgentArgumentParser.Parse("  -a   -b   -c  ")
            .Should().Equal("-a", "-b", "-c");
    }

    [Fact]
    public void HandlesSingleArgument()
    {
        AgentArgumentParser.Parse("-noCertificateCheck")
            .Should().ContainSingle()
            .Which.Should().Be("-noCertificateCheck");
    }

    [Fact]
    public void HandlesEscapedQuotesInsideQuotedArgument()
    {
        AgentArgumentParser.Parse(@"""-Dmsg=hello \""world\""""")
            .Should().ContainSingle()
            .Which.Should().Be(@"-Dmsg=hello ""world""");
    }

    [Fact]
    public void HandlesAQuotedSpanThatStartsInsideAToken()
    {
        AgentArgumentParser.Parse("-Djavax.net.ssl.trustStore=\"C:\\Program Files\\Jenkins\\truststore.jks\" -Xmx256m")
            .Should().Equal(@"-Djavax.net.ssl.trustStore=C:\Program Files\Jenkins\truststore.jks", "-Xmx256m");
    }

    [Fact]
    public void KeepsAnEmptyQuotedArgument()
    {
        AgentArgumentParser.Parse("-a \"\" -b").Should().Equal("-a", "", "-b");
    }
}
