// Copyright (c) 2024 All rights reserved
using System.Globalization;
using System.Xml.Linq;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// Pins the URL format pre-check on the wizard's config page (the Next button of JenkinsConfigDlg in
/// ConfigDialog.wxs) against <see cref="ControllerUrl"/> and <see cref="UpdateSecretVerifier"/>, which stay the
/// rule. The pre-check is Windows Installer condition syntax and cannot restate that rule, so it is a one-sided
/// approximation: whatever it rejects, the install-time verifier must reject too. The rows are read out of the
/// .wxs and evaluated with <see cref="MsiCondition"/>, never copied here, so a change to the authoring or to
/// ControllerUrl that breaks the relationship fails on the table below.
/// <para>
/// No MSI is built or shown: a <c>/quiet</c> CI job never draws a dialog either. What this does not prove is
/// that msiexec processes the ControlEvent rows the way the table says, only that the table says the right
/// thing - the same limit as <see cref="InstallerMitigationAuthoringTests"/>.
/// </para>
/// </summary>
public class InstallerUrlPrecheckAuthoringTests
{
    private static readonly XNamespace Wix = "http://wixtoolset.org/schemas/v4/wxs";
    private const string ProblemProperty = "JAS_URL_PROBLEM";

    /// <summary>The commonest mistakes, which the wizard must catch before the operator leaves the page.</summary>
    public static TheoryData<string> CaughtMissingPort => new()
    {
        "https://jenkins.example.com",
        "https://jenkins.example.com/",
        "https://jenkins.example.com/jenkins/",
        "http://jenkins.example.com",
        "https://jenkins.example.com:",
        "https://jenkins.example.com:/jenkins",
        "https://jenkins.example.com:abc",
    };

    public static TheoryData<string> CaughtMissingScheme => new()
    {
        "jenkins.example.com:8080",
        "jenkins.example.com",
        "localhost:8080",
        // No "//" after the scheme. Uri.TryCreate may parse these, so what rejects them is ControllerUrl's textual
        // port scan, which sees no "host:port" authority in them. If a runtime ever accepted one, this row fails
        // (A_url_without_a_scheme_is_stopped_on_the_page) and the pre-check must be loosened, not the row dropped.
        "http:jenkins.example.com:8080",
        "http:/jenkins.example.com:8080",
    };

    /// <summary>Rejected by the install-time check but beyond what the conditions can see. Not caught here.</summary>
    public static TheoryData<string> LeftToTheInstall => new()
    {
        "https://user:pass@jenkins.example.com:8443", // credentials: an '@' is legitimate in a path or query
        "https://[::1]",                              // the IPv6 literal's own colons look like a port
        "https://jenkins.example.com/a:1",            // a colon followed by a digit, but in the path
        "https://jenkins.example.com:65536",
        "https:///jenkins.example.com:8443",
        @"C:\jenkins:1",
        "file:///c:/x:1",
    };

    /// <summary>Accepted by the install-time format check; the wizard must let every one through.</summary>
    public static TheoryData<string> Accepted => new()
    {
        "https://jenkins.example.com:8443",
        "http://jenkins.example.com:8080",
        "https://jenkins.example.com:443/",
        "https://jenkins.example.com:8443/jenkins/",
        "HTTPS://JENKINS.EXAMPLE.COM:8443",
        "https://10.0.0.5:8080",
        "https://[::1]:8080",
        "https://jenkins.example.com:8443/job/a@b",
        "https://jenkins.example.com:8443?contact=a@b",
        "ftp://jenkins.example.com:21",
        @"http:\\jenkins.example.com:8080",
    };

    /// <summary>Odd inputs with no expectation of their own: only the one-sided relationship is asserted.</summary>
    public static TheoryData<string> Odd => new()
    {
        @"http:\\jenkins.example.com",
        @"\\server\share:80",
        "foo://jenkins.example.com:abc",
        "mailto:a@jenkins.example.com:25",
        "news:jenkins.example.com:119",
        "telnet:jenkins.example.com:23",
        "ldap:jenkins.example.com:389",
        "net.tcp://jenkins.example.com:808",
        "https://jenkins.example.com:8443 ",
        " https://jenkins.example.com:8443",
        "https://jenkins.example.com :8443",
    };

    // ─── The relationship: the wizard never rejects what the install would accept ───

    [Theory]
    [MemberData(nameof(CaughtMissingPort))]
    [MemberData(nameof(CaughtMissingScheme))]
    [MemberData(nameof(LeftToTheInstall))]
    [MemberData(nameof(Accepted))]
    [MemberData(nameof(Odd))]
    public void Whatever_the_wizard_rejects_the_install_time_check_rejects_too(string url)
    {
        var (_, problem) = PressNext(url);

        if (problem is not null)
        {
            InstallRejects(url).Should().BeTrue(
                $"the wizard rejected '{url}' ({problem}), so the install-time check must as well, or the wizard blocks a URL the install accepts");
        }
    }

    [Theory]
    [MemberData(nameof(Accepted))]
    public void A_url_the_install_accepts_goes_on_to_the_next_page(string url)
    {
        InstallRejects(url).Should().BeFalse("the row belongs in another table");

        PressNext(url).Should().Be(Outcome("SecurityOptionsDlg", null));
    }

    [Theory]
    [MemberData(nameof(CaughtMissingPort))]
    public void A_url_without_a_port_is_stopped_on_the_page(string url)
    {
        InstallRejects(url).Should().BeTrue();

        PressNext(url).Should().Be(Outcome("UrlFormatDlg", ControllerUrl.Describe(ControllerUrl.Problem.NoExplicitPort)));
    }

    [Theory]
    [MemberData(nameof(CaughtMissingScheme))]
    public void A_url_without_a_scheme_is_stopped_on_the_page(string url)
    {
        InstallRejects(url).Should().BeTrue();

        var (dialog, problem) = PressNext(url);
        dialog.Should().Be("UrlFormatDlg");
        problem.Should().Contain("scheme");
    }

    [Theory]
    [MemberData(nameof(LeftToTheInstall))]
    public void What_the_conditions_cannot_see_is_left_to_the_install_time_check(string url)
    {
        // Documents the boundary. If the pre-check is strengthened to catch one of these, move the row.
        InstallRejects(url).Should().BeTrue();

        PressNext(url).Should().Be(Outcome("SecurityOptionsDlg", null));
    }

    // ─── Navigation and the dialog ───

    [Theory]
    [InlineData("", "s")]
    [InlineData("https://jenkins.example.com:8443", "")]
    [InlineData("jenkins.example.com", "")]
    public void A_missing_url_or_secret_still_gets_the_required_field_dialog_and_only_that(string url, string secret)
    {
        PressNext(url, secret).Dialog.Should().Be("RequiredFieldDlg");
    }

    [Fact]
    public void State_left_by_an_earlier_click_changes_nothing()
    {
        // Both scratch properties are cleared first on every click: a stale problem must not block a corrected
        // URL, and a stale colon-digit flag must not wave through a URL that has lost its port.
        PressNext("https://jenkins.example.com:8443", "s", new() { [ProblemProperty] = "must include an explicit port" })
            .Should().Be(Outcome("SecurityOptionsDlg", null));
        PressNext("https://jenkins.example.com", "s", new() { ["JAS_URL_PORT_DIGIT"] = "1" })
            .Dialog.Should().Be("UrlFormatDlg");
    }

    [Fact]
    public void Every_wizard_condition_fits_the_ControlEvent_column()
    {
        // ControlEvent.Condition holds 255 characters; a longer one is an ICE03 warning, which is how the
        // colon-digit test came to be split over two rows.
        foreach (var publish in Load("ConfigDialog.wxs").Descendants(Wix + "Publish"))
        {
            (((string?)publish.Attribute("Condition"))?.Length ?? 0).Should().BeLessThanOrEqualTo(255,
                (string?)publish.Attribute("Value"));
        }
    }

    [Fact]
    public void The_dialog_offers_OK_only_and_shows_the_reason_and_the_ControllerUrl_example()
    {
        // A format failure is never skippable, in the wizard as in update-secret.
        var dialog = Dialog("UrlFormatDlg");

        dialog.Elements(Wix + "Control").Where(c => (string?)c.Attribute("Type") == "PushButton")
            .Select(c => (string?)c.Attribute("Id")).Should().Equal("OK");

        var text = (string)dialog.Elements(Wix + "Control").Single(c => (string?)c.Attribute("Type") == "Text").Attribute("Text")!;
        text.Should().Contain($"[{ProblemProperty}]").And.Contain(ControllerUrl.Example);
    }

    // ─── Simulation ───

    private static (string? Dialog, string? Problem) Outcome(string? dialog, string? problem) => (dialog, problem);

    private static bool InstallRejects(string url) =>
        TestVerifiers.AlwaysReachable().VerifyUrl(url, skipReachability: true) is not null;

    /// <summary>
    /// Presses Next on JenkinsConfigDlg: every Publish row in Order, a Property row setting (or with "{}"
    /// clearing) its property, a dialog row recorded. Exactly one dialog event may fire per click.
    /// </summary>
    private static (string? Dialog, string? Problem) PressNext(
        string url, string secret = "s", Dictionary<string, string>? initial = null)
    {
        var props = new Dictionary<string, string>(initial ?? [], StringComparer.Ordinal)
        {
            ["JENKINS_URL"] = url,
            ["JENKINS_SECRET"] = secret,
        };

        var rows = Dialog("JenkinsConfigDlg").Elements(Wix + "Control").Single(c => (string?)c.Attribute("Id") == "Next")
            .Elements(Wix + "Publish")
            .OrderBy(p => int.Parse((string)p.Attribute("Order")!, CultureInfo.InvariantCulture))
            .ToList();

        var dialogs = new List<string>();
        foreach (var row in rows)
        {
            if (!MsiCondition.Evaluate((string?)row.Attribute("Condition") ?? "1", props))
            {
                continue;
            }

            if (row.Attribute("Property") is { } property)
            {
                var value = (string)row.Attribute("Value")!;
                if (value == "{}")
                {
                    props.Remove(property.Value);
                }
                else
                {
                    props[property.Value] = value;
                }

                continue;
            }

            var ev = (string?)row.Attribute("Event");
            ev.Should().BeOneOf(["SpawnDialog", "NewDialog"], "the simulation models nothing else");
            dialogs.Add((string)row.Attribute("Value")!);
        }

        dialogs.Should().ContainSingle($"one click must lead to exactly one dialog (URL '{url}')");
        return (dialogs[0], props.GetValueOrDefault(ProblemProperty));
    }

    private static XElement Dialog(string id) =>
        Load("ConfigDialog.wxs").Descendants(Wix + "Dialog").Single(d => (string?)d.Attribute("Id") == id);

    private static XDocument Load(string file)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Join(dir.FullName, "src", "JenkinsAsService.Installer", file);
            if (File.Exists(candidate))
            {
                return XDocument.Load(candidate);
            }

            dir = dir.Parent;
        }

        throw new FileNotFoundException($"Could not find src/JenkinsAsService.Installer/{file} above the test binary.");
    }
}
