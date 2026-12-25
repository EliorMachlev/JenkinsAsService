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
    public void Backslashes_before_a_quote_follow_the_windows_rules(string input, params string[] expected)
    {
        AgentArgumentParser.Parse(input).Should().Equal(expected);
    }

    [Theory]
    [InlineData(@"""-Djava.io.tmpdir=D:\build tmp\"" -Xmx4g", true)]
    [InlineData(@"-a ""b", true)]
    [InlineData(@"""-Dx=D:\t\\"" -Xmx4g", false)]
    [InlineData(@"-Dmsg=\""hi\""", false)]
    [InlineData(null, false)]
    public void A_quote_left_open_is_reported(string? input, bool unclosed)
    {
        AgentArgumentParser.HasUnclosedQuote(input).Should().Be(unclosed);
    }

    [Fact]
    public void Returns_empty_for_null()
    {
        AgentArgumentParser.Parse((string?)null).Should().BeEmpty();
    }

    [Fact]
    public void Returns_empty_for_whitespace()
    {
        AgentArgumentParser.Parse("   ").Should().BeEmpty();
    }

    [Fact]
    public void Splits_simple_arguments()
    {
        AgentArgumentParser.Parse("-noCertificateCheck -webSocket")
            .Should().Equal("-noCertificateCheck", "-webSocket");
    }

    [Fact]
    public void Handles_quoted_arguments_with_spaces()
    {
        AgentArgumentParser.Parse("-Xmx512m \"-Dpath=C:\\Program Files\\Java\"")
            .Should().Equal("-Xmx512m", "-Dpath=C:\\Program Files\\Java");
    }

    [Fact]
    public void Handles_extra_whitespace()
    {
        AgentArgumentParser.Parse("  -a   -b   -c  ")
            .Should().Equal("-a", "-b", "-c");
    }

    [Fact]
    public void Handles_single_argument()
    {
        AgentArgumentParser.Parse("-noCertificateCheck")
            .Should().ContainSingle()
            .Which.Should().Be("-noCertificateCheck");
    }

    [Fact]
    public void Handles_escaped_quotes_inside_quoted_argument()
    {
        AgentArgumentParser.Parse(@"""-Dmsg=hello \""world\""""")
            .Should().ContainSingle()
            .Which.Should().Be(@"-Dmsg=hello ""world""");
    }

    [Fact]
    public void Handles_a_quoted_span_that_starts_inside_a_token()
    {
        AgentArgumentParser.Parse("-Djavax.net.ssl.trustStore=\"C:\\Program Files\\Jenkins\\truststore.jks\" -Xmx256m")
            .Should().Equal(@"-Djavax.net.ssl.trustStore=C:\Program Files\Jenkins\truststore.jks", "-Xmx256m");
    }

    [Fact]
    public void Keeps_an_empty_quoted_argument()
    {
        AgentArgumentParser.Parse("-a \"\" -b").Should().Equal("-a", "", "-b");
    }
}
