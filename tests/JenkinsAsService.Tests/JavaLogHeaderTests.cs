// Copyright (c) 2024 All rights reserved
using FluentAssertions;

namespace JenkinsAsService.Tests;

public class JavaLogHeaderTests
{
    [Theory]
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.jnlp.Main createEngine")]
    [InlineData("Dec 09, 2026 1:02:03 PM org.jenkinsci.remoting.engine.WorkDirManager initializeWorkDir")]
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.Engine")] // no source method: the logger name
    [InlineData("Dec 09, 2026 10:00:00 AM hudson.remoting.Engine$1 lambda$run$0")]
    [InlineData("09.12.2026 22:15:01 hudson.remoting.Launcher main")] // a 24-hour locale
    [InlineData("dic 09, 2026 10:00:00 A. M. hudson.remoting.Launcher main")] // a two-token AM/PM marker
    // #166 C5: the first line of real java.util.logging output of an OpenJDK 21 run under each locale
    // (-Duser.language/-Duser.country, logger hudson.remoting.jnlp.LogDemo), not hand-written samples.
    [InlineData("Dez. 10, 2026 4:22:59 PM hudson.remoting.jnlp.LogDemo main")] // de_DE
    [InlineData("12月 10, 2026 4:23:02 午後 hudson.remoting.jnlp.LogDemo main")] // ja_JP
    [InlineData("12月 10, 2026 4:23:03 下午 hudson.remoting.jnlp.LogDemo main")] // zh_CN
    [InlineData("ديسمبر ١٠, ٢٠٢٦ ٤:٢٣:٠٥ م hudson.remoting.jnlp.LogDemo main")] // ar_SA: Arabic-Indic digits
    [InlineData("דצמ׳ 10, 2026 4:23:04 אחה״צ hudson.remoting.jnlp.LogDemo main")] // he_IL
    [InlineData("ธ.ค. 10, 2026 4:23:05 หลังเที่ยง hudson.remoting.jnlp.LogDemo main")] // th_TH
    [InlineData("दिस॰ 10, 2026 4:23:06 PM hudson.remoting.jnlp.LogDemo main")] // hi_IN
    [InlineData("Ara 10, 2026 4:23:04 ÖS hudson.remoting.jnlp.LogDemo main")] // tr_TR
    [InlineData("déc. 10, 2026 4:22:59 PM hudson.remoting.jnlp.LogDemo main")] // fr_FR
    [InlineData("dic 10, 2026 4:23:00 P. M. hudson.remoting.jnlp.LogDemo main")] // es_ES
    public void A_simple_formatter_header_is_recognised(string line)
    {
        JavaLogHeader.Matches(line).Should().BeTrue();
    }

    [Theory]
    [InlineData("INFO: Connected")]
    [InlineData("\tat hudson.remoting.Engine.run(Engine.java:123)")] // a stack-trace frame
    [InlineData("java.io.IOException: Connection refused")]
    [InlineData("Caused by: java.net.ConnectException: Connection refused")]
    [InlineData("Agent discovery successful")]
    [InlineData("Connected to jenkins.example.com")] // a dotted name but no time
    [InlineData("10:00:00")]
    public void Other_output_is_not_a_header(string line)
    {
        JavaLogHeader.Matches(line).Should().BeFalse();
    }
}
