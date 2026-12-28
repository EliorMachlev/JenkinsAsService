// Copyright (c) 2024 All rights reserved

using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>The parts of the SYSTEM check that need no SYSTEM; <c>Test-SshMode.ps1</c> runs the real task.</summary>
public class SshdSystemCheckTests
{
    private const string PipeName = SshdSystemCheck.PipePrefix + "0123456789abcdef0123456789abcdef";
    private static readonly DateTime Now = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    [Fact]
    public void AReplyCarriesTheConfigUnchanged()
    {
        SshdSystemCheck.ReadReply(SshdSystemCheck.FormatReply("port 22\nusedns no", null), out var error)
            .Should().Be("port 22\nusedns no");
        error.Should().BeNull();
    }

    [Fact]
    public void AReplyCarriesTheError()
    {
        SshdSystemCheck.ReadReply(SshdSystemCheck.FormatReply(null, "exit code 255. bad"), out var error).Should().BeNull();
        error.Should().Be("exit code 255. bad");
    }

    [Theory]
    [InlineData("")]
    [InlineData("OK")]
    [InlineData("OK\nport 22\nusedns no")]
    [InlineData("OK\nJAS-END")]
    [InlineData("MAYBE\nport 22\nJAS-END")]
    public void AnIncompleteReplyIsAnError(string reply)
    {
        SshdSystemCheck.ReadReply(reply, out var error).Should().BeNull();
        error.Should().Contain("incomplete");
    }

    [Theory]
    [InlineData(PipeName, true)]
    [InlineData("", false)]
    [InlineData("other", false)]
    [InlineData(PipeName + "0", false)]
    [InlineData("JenkinsAsService-sshd-0123456789ABCDEF0123456789abcdef", false)]
    [InlineData("JenkinsAsService-sshd-..\\3456789abcdef0123456789abcdef", false)]
    public void OnlyTheChecksOwnPipeNamesAreAccepted(string name, bool expected) =>
        SshdSystemCheck.IsPipeName(name).Should().Be(expected);

    [Theory]
    [InlineData("jenkins", true)]
    [InlineData("corp\\jenkins", true)]
    [InlineData("", false)]
    [InlineData("-user", false)]
    [InlineData("corp\\", false)]
    [InlineData("a\"b", false)]
    [InlineData("a,host=x", false)]
    [InlineData("a b", false)]
    [InlineData("a\nb", false)]
    public void ANameThatWouldNotStayOneValueIsRefused(string user, bool expected) =>
        SshdSystemCheck.IsUser(user).Should().Be(expected);

    [Fact]
    public void TheTaskRunsThisProgramAsSYSTEMWithFewPrivileges()
    {
        var task = Task(@"C:\Program Files\R&D\JenkinsAsService.exe");

        Value(task, "UserId").Should().Be("S-1-5-18");
        task.Descendants(Ns + "Privilege").Select(p => p.Value).Should()
            .BeEquivalentTo("SeTcbPrivilege", "SeImpersonatePrivilege", "SeChangeNotifyPrivilege");
        task.Descendants(Ns + "RunLevel").Should().BeEmpty("Task Scheduler refuses it beside RequiredPrivileges");
        Value(task, "Command").Should().Be("\"C:\\Program Files\\R&D\\JenkinsAsService.exe\"");
        Value(task, "Arguments").Should().Be($"sshd-config-report --pipe {PipeName} --user \"corp\\jenkins\"");
    }

    [Fact]
    public void TheTaskEndsAndDeletesItselfWhenSetupSshCannot()
    {
        var task = Task(@"C:\x\JenkinsAsService.exe");

        Value(task, "StartBoundary").Should().Be("2026-01-02T02:04:05Z", "a start in the past never fires");
        Value(task, "StartWhenAvailable").Should().Be("false", "or the missed start would be made up for");
        Value(task, "EndBoundary").Should().Be("2026-01-02T03:09:05Z");
        Value(task, "DeleteExpiredTaskAfter").Should().Be("PT0S");
        Value(task, "ExecutionTimeLimit").Should().Be("PT2M");
    }

    [Fact]
    public void TheVerbTakesWhatTheTaskPasses()
    {
        SshdConfigReportCommand.ParseArguments(["sshd-config-report", "--pipe", PipeName, "--user", "corp\\jenkins"])
            .Should().Be((PipeName, "corp\\jenkins", null));
    }

    [Theory]
    [InlineData("sshd-config-report")]
    [InlineData("sshd-config-report", "--pipe", "other", "--user", "jenkins")]
    [InlineData("sshd-config-report", "--pipe", PipeName)]
    [InlineData("sshd-config-report", "--pipe", PipeName, "--user", "a,host=x")]
    [InlineData("sshd-config-report", "--pipe", PipeName, "--user", "jenkins", "--config", "x")]
    public void TheVerbRefusesAnythingElse(params string[] args) =>
        SshdConfigReportCommand.ParseArguments(args).Error.Should().StartWith("Error: ");

    private static XElement Task(string executable) =>
        XElement.Parse(SshdSystemCheck.TaskXml(executable, PipeName, "corp\\jenkins", Now));

    private static string Value(XElement task, string name) => task.Descendants(Ns + name).Single().Value;
}
