// Copyright (c) 2024 All rights reserved
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using FluentAssertions;
using NSubstitute;

namespace JenkinsAsService.Tests;

/// <summary>
/// update-secret verifies the URL and Java path it is about to write: the URL against the startup rule and by a
/// TCP connect, an explicit Java path by looking for java.exe. Failure exits 1 and writes nothing, by default
/// and in silent runs too; --skip-verification-steps (--svs) is the escape. Reachability is tested against
/// real loopback sockets only - a listener for "reachable", a just-released port for "unreachable" - so these
/// tests neither resolve a name nor leave the machine.
/// </summary>
[Collection(ConsoleCapture.Name)]
public sealed class UpdateSecretVerificationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly TcpListener _listener;
    private readonly string _reachableUrl;
    private readonly string _unreachableUrl;

    public UpdateSecretVerificationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "JAS_Verify_Test_" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);

        // Accepts connections from its backlog without ever calling Accept: a TCP connect is all the check does.
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        _reachableUrl = $"https://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}";
        _unreachableUrl = $"https://127.0.0.1:{TestVerifiers.ClosedLoopbackPort()}";
    }

    public void Dispose()
    {
        _listener.Stop();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    private string ConfigPath => Path.Combine(_tempDir, "appsettings.json");

    // ─── The shared URL rule ───────────────────────────────────────────────────

    [Theory]
    [InlineData("https://jenkins.example.com:8443", "None")]
    [InlineData("https://jenkins.example.com:443", "None")]   // explicit default port: fine
    [InlineData("http://[::1]:8080/jenkins", "None")]
    [InlineData("https://jenkins.example.com", "NoExplicitPort")]
    [InlineData("https://jenkins.example.com:/x", "NoExplicitPort")]
    [InlineData("http://[::1]/jenkins", "NoExplicitPort")]   // the colons are the literal's
    // Credentials do not belong in the URL, whatever else is right or wrong with it.
    [InlineData("https://user:pass@jenkins.example.com:8443", "HasUserInfo")]
    [InlineData("https://user:pass@jenkins.example.com", "HasUserInfo")]
    [InlineData("https://user@jenkins.example.com:8443/x", "HasUserInfo")]
    [InlineData("https://user:p%40ss@jenkins.example.com:8443", "HasUserInfo")]
    [InlineData("https://user@[::1]:8443", "HasUserInfo")]
    [InlineData("https://jenkins.example.com:8443/p/a@b", "None")]   // an @ after the authority is not userinfo
    // The agent's -url is the value plus "/": a query or fragment would sit before it.
    [InlineData("https://jenkins.example.com:8443/jenkins?x=1", "HasQueryOrFragment")]
    [InlineData("https://jenkins.example.com:8443/#a", "HasQueryOrFragment")]
    [InlineData("not-a-url", "NotAbsolute")]
    [InlineData("", "NotAbsolute")]
    public void TheUrlRuleIsAbsoluteWithAnExplicitPort(string url, string expected)
    {
        // By name: the enum is internal, and a public test method cannot take it as a parameter.
        ControllerUrl.Check(url).ToString().Should().Be(expected);
    }

    [Theory]
    [InlineData("not-a-url")]
    [InlineData("https://jenkins.example.com")]
    public void TheServiceAndUpdateSecretRejectTheSameUrls(string url)
    {
        // One rule, two callers: the startup validator and the verifier must agree on every input.
        var startup = () => ServiceSettingsValidator.Validate(new ServiceSettings
        {
            Url = url,
            Secret = "s"
        });

        startup.Should().Throw<InvalidOperationException>()
            .WithMessage($"*{ControllerUrl.Describe(ControllerUrl.Check(url))}*");
        TestVerifiers.AlwaysReachable().VerifyUrl(url)!.Message
            .Should().Contain(ControllerUrl.Describe(ControllerUrl.Check(url)));
    }

    [Theory]
    [InlineData("https://user:pa55@jenkins:8443/x", "https://jenkins:8443/x")]
    [InlineData("https://user@jenkins:8443", "https://jenkins:8443")]
    [InlineData("https://a:b@c@jenkins:8443", "https://jenkins:8443")]
    [InlineData("https://jenkins:8443", "https://jenkins:8443")]
    [InlineData("user:pass@jenkins", "jenkins")]                                         // unparseable, still stripped
    // An '@' outside the authority may be credentials typed where no parser finds them: cut, and the cut marked.
    [InlineData("https://alice/pass@controller:8443", "https://***@controller:8443")]
    [InlineData("not-a-url/user:pass@jenkins", "***@jenkins")]
    [InlineData("user:pass@weird://jenkins:8443", "***@weird://jenkins:8443")]
    [InlineData("https://jenkins:8443/path@thing", "https://***@thing")]              // over-redacted, by design
    // ...but only in the path: an '@' in a query or fragment is not where credentials get typed.
    [InlineData("not-a-url?user:pass@jenkins", "***@jenkins")]                        // unparseable: '?' hides nothing
    [InlineData("https://jenkins:8443/p?contact=a@b.example", "https://jenkins:8443/p?contact=a@b.example")]
    [InlineData("https://jenkins:8443/#frag@ment", "https://jenkins:8443/#frag@ment")]
    [InlineData("https://user:pw@jenkins:8443/p?c=a@b", "https://jenkins:8443/p?c=a@b")]
    public void UserinfoIsStrippedFromAUrlBeforeItIsShown(string url, string shown)
    {
        ControllerUrl.WithoutUserInfo(url).Should().Be(shown);
    }

    [Theory]
    [InlineData("localhost:8080")]
    [InlineData(@"C:\jenkins")]
    public void TheVerifierAlsoRequiresAHostWhichTheStartupRuleDoesNot(string url)
    {
        // Both parse as absolute URIs whose "authority" holds a colon, so the shared rule passes them; the
        // verifier refuses them because there is nothing to connect to. Pinned so the difference documented on
        // ControllerUrl stays true.
        ControllerUrl.Check(url).ToString().Should().Be("None");
        var checker = Substitute.For<IConnectivityChecker>();

        var failure = new UpdateSecretVerifier(checker, 100).VerifyUrl(url);

        failure!.Message.Should().Contain("names no host");
        checker.ReceivedCalls().Should().BeEmpty();
    }

    // ─── The verifier ──────────────────────────────────────────────────────────

    [Fact]
    public void AReachableUrlPasses()
    {
        TestVerifiers.RealTcp().VerifyUrl(_reachableUrl).Should().BeNull();
    }

    [Fact]
    public void AnUnreachableUrlFailsNamingTheOptionTheReasonAndTheUrl()
    {
        var failure = TestVerifiers.RealTcp().VerifyUrl(_unreachableUrl);

        failure.Should().NotBeNull();
        failure!.Value.Should().Be(VerifiedValue.Url);
        failure.Message.Should().Contain("--url").And.Contain("not reachable").And.Contain(_unreachableUrl)
            .And.Contain("SYSTEM").And.Contain(ConfigKeys.Proxy.UrlPath).And.Contain("--svs");
    }

    [Fact]
    public void AMalformedUrlFailsBeforeAnyConnect()
    {
        var checker = Substitute.For<IConnectivityChecker>();
        var failure = new UpdateSecretVerifier(checker, 100).VerifyUrl("https://jenkins.example.com");

        failure!.Message.Should().Contain("--url").And.Contain("explicit port").And.Contain("https://jenkins.example.com");
        checker.ReceivedCalls().Should().BeEmpty("a URL the service would refuse is not worth a connect");
    }

    [Fact]
    public void CredentialsInTheUrlAreNeverShown()
    {
        const string sentinel = "SENTINEL-c7e1";
        var url = $"https://ci-user:{sentinel}@127.0.0.1:{TestVerifiers.ClosedLoopbackPort()}";

        var message = TestVerifiers.RealTcp().VerifyUrl(url)!.Message;

        message.Should().NotContain(sentinel).And.NotContain("ci-user");
        message.Should().Contain("https://127.0.0.1:", "the URL itself is shown, minus its userinfo");
    }

    [Theory]
    [InlineData("https://alice/{0}@controller:8443")]   // slash typed for a colon: "parses", host "alice"
    [InlineData("not-a-url/alice:{0}@controller")]      // does not parse at all
    [InlineData("alice:{0}@controller")]
    public void CredentialsInAMalformedUrlAreNeverShownEither(string shape)
    {
        const string sentinel = "SENTINEL-41d9";
        var recorded = new List<string>();

        var (code, stdout, stderr) = Run(
            ["--silent", "--secret", "s", "--url", string.Format(System.Globalization.CultureInfo.InvariantCulture, shape, sentinel),
             "--mode", "Unprotected"],
            TestVerifiers.AlwaysReachable(recorded));

        code.Should().Be(1, "none of these is an absolute URL with an explicit port");
        stdout.Should().NotContain(sentinel);
        stderr.Should().NotContain(sentinel).And.Contain("--url");
        recorded.Should().NotBeEmpty().And.NotContain(m => m.Contains(sentinel));
    }

    [Fact]
    public void AJavaPathHoldingJavaExePasses()
    {
        File.WriteAllBytes(Path.Combine(_tempDir, "java.exe"), []);

        UpdateSecretVerifier.VerifyJavaPath(_tempDir).Should().BeNull();
    }

    [Fact]
    public void AJavaPathWithoutJavaExeFailsNamingThePath()
    {
        var missing = Path.Combine(_tempDir, "no-jdk-here");

        var failure = UpdateSecretVerifier.VerifyJavaPath(missing);

        failure!.Value.Should().Be(VerifiedValue.JavaPath);
        failure.Message.Should().Contain("--java-path").And.Contain("java.exe was not found").And.Contain(missing);
    }

    [Fact]
    public void AJdkRootIsPointedAtItsBinFolder()
    {
        // JAVA_HOME holds the JDK root; Jvm:Path is the folder containing java.exe.
        var bin = Path.Combine(_tempDir, "bin");
        Directory.CreateDirectory(bin);
        File.WriteAllBytes(Path.Combine(bin, "java.exe"), []);

        UpdateSecretVerifier.VerifyJavaPath(_tempDir)!.Message.Should().Contain($"It is in '{bin}'");
    }

    [Fact]
    public void AnExplicitJavaPathGetsNoJAVAHOMEFallback()
    {
        var home = Path.Combine(_tempDir, "home");
        Directory.CreateDirectory(Path.Combine(home, "bin"));
        File.WriteAllBytes(Path.Combine(home, "bin", "java.exe"), []);
        var previous = Environment.GetEnvironmentVariable("JAVA_HOME");
        Environment.SetEnvironmentVariable("JAVA_HOME", home);
        try
        {
            UpdateSecretVerifier.VerifyJavaPath(Path.Combine(_tempDir, "elsewhere")).Should().NotBeNull(
                "the path being written must hold java.exe itself, whatever JAVA_HOME happens to be");
        }
        finally
        {
            Environment.SetEnvironmentVariable("JAVA_HOME", previous);
        }
    }

    [Fact]
    public void BlankValuesAreNotVerified()
    {
        var checker = Substitute.For<IConnectivityChecker>();

        new UpdateSecretVerifier(checker, 100).Verify(null, "  ").Should().BeEmpty();
        checker.ReceivedCalls().Should().BeEmpty();
    }

    // ─── The command: fail by default, silent runs included ───────────────────

    private (int Code, string Stdout, string Stderr) Run(string[] args, UpdateSecretVerifier verifier, TextReader? input = null)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var originalOut = Console.Out;
        var originalError = Console.Error;
        Console.SetOut(stdout);
        Console.SetError(stderr);
        try
        {
            var code = UpdateSecretCommand.Run([UpdateSecretCommand.Name, .. args], _tempDir, verifier, input);
            return (code, stdout.ToString(), stderr.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
            Console.SetError(originalError);
        }
    }

    [Fact]
    public void ASilentWriteToAnUnreachableUrlFailsAndWritesNothing()
    {
        var recorded = new List<string>();

        var (code, _, stderr) = Run(
            ["--silent", "--secret", "s", "--url", _unreachableUrl, "--mode", "Unprotected"],
            TestVerifiers.RealTcp(recorded));

        code.Should().Be(1);
        File.Exists(ConfigPath).Should().BeFalse();
        stderr.Should().Contain("--url").And.Contain(_unreachableUrl).And.Contain("nothing was written");
        recorded.Should().ContainSingle("the reason is also recorded where an MSI install can find it")
            .Which.Should().Contain(_unreachableUrl);
    }

    [Fact]
    public void ASilentWriteToAReachableUrlSucceeds()
    {
        var (code, stdout, _) = Run(
            ["--silent", "--secret", "s", "--url", _reachableUrl, "--mode", "Unprotected"], TestVerifiers.RealTcp());

        code.Should().Be(0);
        stdout.Should().Contain("Verified --url");
        Config().GetProperty("Url").GetString().Should().Be(_reachableUrl);
    }

    // ─── Reachability follows Proxy:Url (#112) ─────────────────────────

    [Fact]
    public void BehindAnExplicitProxyTheProxyIsWhatMustAnswer()
    {
        // The controller name is never resolved: through a proxy, the probe connects to the proxy only.
        var proxyPort = ((IPEndPoint)_listener.LocalEndpoint).Port;

        var (code, stdout, _) = Run(
            ["--silent", "--secret", "s", "--url", "https://jenkins.invalid:8443", "--mode", "Unprotected",
             "--proxy", $"127.0.0.1:{proxyPort}"], TestVerifiers.RealTcp());

        code.Should().Be(0);
        stdout.Should().Contain("Verified --url");
    }

    [Fact]
    public void AnUnreachableProxyFailsNamingTheProxy()
    {
        var closed = TestVerifiers.ClosedLoopbackPort();

        // A loopback controller bypasses any proxy, so the controller here is a name (never resolved).
        var (code, _, stderr) = Run(
            ["--silent", "--secret", "s", "--url", "https://jenkins.invalid:8443", "--mode", "Unprotected",
             "--proxy", $"127.0.0.1:{closed}"], TestVerifiers.RealTcp());

        code.Should().Be(1);
        stderr.Should().Contain($"the proxy 127.0.0.1:{closed}").And.Contain("https://jenkins.invalid:8443");
        File.Exists(ConfigPath).Should().BeFalse();
    }

    [Fact]
    public void TheStoredProxyIsUsedWhenNoneIsBeingWritten()
    {
        var checker = Substitute.For<IConnectivityChecker>();
        File.WriteAllText(ConfigPath,
            "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\",\"Proxy\":\"proxy.corp:3128\"},"
            + "\"Secret\":{\"Value\":\"x\",\"Mode\":\"Unprotected\"}}}");

        Run(["--silent", "--secret", "s", "--url", "https://jenkins.corp:8443", "--mode", "Unprotected"],
            new UpdateSecretVerifier(checker, 100));

        checker.Received().Check("proxy.corp", 3128, 100, Arg.Any<CancellationToken>());
        checker.DidNotReceive().Check("jenkins.corp", Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public void ABypassedControllerIsProbedDirectly()
    {
        var checker = Substitute.For<IConnectivityChecker>();

        Run(["--silent", "--secret", "s", "--url", "https://jenkins.corp:8443", "--mode", "Unprotected",
             "--proxy", "proxy.corp:3128", "--proxy-bypass", "*.corp"], new UpdateSecretVerifier(checker, 100));

        checker.Received().Check("jenkins.corp", 8443, 100, Arg.Any<CancellationToken>());
        checker.DidNotReceive().Check("proxy.corp", Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    // ─── A fresh install with a proxy: WriteConfig defers, WriteNetwork1 checks (#112) ───

    [Fact]
    public void DeferringSkipsOnlyTheReachabilityCheck()
    {
        var checker = Substitute.For<IConnectivityChecker>();

        var (code, stdout, _) = Run(
            ["--silent", "--secret", "s", "--url", "https://jenkins.corp:8443", "--mode", "Unprotected",
             UpdateSecretOptions.DeferReachabilityOption], new UpdateSecretVerifier(checker, 100));

        code.Should().Be(0);
        checker.ReceivedCalls().Should().BeEmpty();
        stdout.Should().Contain("deferred");
    }

    [Fact]
    public void DeferringStillChecksTheUrlFormatAndTheJavaPath()
    {
        var checker = Substitute.For<IConnectivityChecker>();

        Run(["--silent", "--secret", "s", "--url", "https://jenkins.corp", "--mode", "Unprotected",
             UpdateSecretOptions.DeferReachabilityOption], new UpdateSecretVerifier(checker, 100))
            .Code.Should().Be(1, "a URL with no port is never deferred");
        Run(["--silent", "--secret", "s", "--url", "https://jenkins.corp:8443", "--mode", "Unprotected",
             "--java-path", Path.Combine(_tempDir, "nope"), UpdateSecretOptions.DeferReachabilityOption],
            new UpdateSecretVerifier(checker, 100)).Code.Should().Be(1, "only the TCP check is deferred");
        File.Exists(ConfigPath).Should().BeFalse();
    }

    [Fact]
    public void TheDeferralFlagHasNoShortAlias()
    {
        UpdateSecretOptions.Aliases.All.Should().NotContainKey(UpdateSecretOptions.DeferReachabilityOption);
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, UpdateSecretOptions.DeferReachabilityOption])!
            .DeferReachability.Should().BeTrue();
    }

    [Fact]
    public void AMergeWritingAProxyChecksTheStoredUrlThroughIt()
    {
        var checker = Substitute.For<IConnectivityChecker>();
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://jenkins.corp:8443\"}}}");

        var (code, stdout, _) = Run(["--silent", "--merge", "--proxy", "proxy.corp:3128"],
            new UpdateSecretVerifier(checker, 100));

        code.Should().Be(0);
        stdout.Should().Contain("Verified Url through the proxy route");
        checker.Received().Check("proxy.corp", 3128, 100, Arg.Any<CancellationToken>());
        checker.DidNotReceive().Check("jenkins.corp", Arg.Any<int>(), Arg.Any<int>(), Arg.Any<CancellationToken>());
    }

    [Fact]
    public void AMergeWritingAnUnreachableProxyFailsAndWritesNothing()
    {
        var closed = TestVerifiers.ClosedLoopbackPort();
        var recorded = new List<string>();
        const string before = "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://jenkins.invalid:8443\"}}}";
        File.WriteAllText(ConfigPath, before);

        var (code, _, stderr) = Run(["--silent", "--merge", "--proxy", $"127.0.0.1:{closed}"],
            TestVerifiers.RealTcp(recorded));

        code.Should().Be(1);
        stderr.Should().Contain($"the proxy 127.0.0.1:{closed}").And.Contain("nothing was written");
        recorded.Should().ContainSingle();
        File.ReadAllText(ConfigPath).Should().Be(before);
    }

    [Fact]
    public void TheSkipFlagAlsoSkipsTheRouteCheck()
    {
        var checker = Substitute.For<IConnectivityChecker>();
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://jenkins.corp:8443\"}}}");

        Run(["--silent", "--merge", "--svs", "--proxy", "proxy.corp:3128"], new UpdateSecretVerifier(checker, 100))
            .Code.Should().Be(0);

        checker.ReceivedCalls().Should().BeEmpty();
    }

    [Fact]
    public void AMergeWritingNoRouteOrWithNoStoredUrlChecksNothing()
    {
        var checker = Substitute.For<IConnectivityChecker>();
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://jenkins.corp:8443\"}}}");
        Run(["--silent", "--merge", "--proxy", "", "--proxy-bypass", "", "--debug", "true"],
            new UpdateSecretVerifier(checker, 100)).Code.Should().Be(0, "empty proxy options leave the route as it is");

        File.WriteAllText(ConfigPath, "{\"Jenkins\":{}}");
        Run(["--silent", "--merge", "--proxy", "proxy.corp:3128"], new UpdateSecretVerifier(checker, 100))
            .Code.Should().Be(0, "no URL is stored yet, so there is nothing to reach");

        checker.ReceivedCalls().Should().BeEmpty();
    }

    [Fact]
    public void ABadJavaPathFailsASilentWrite()
    {
        var (code, _, stderr) = Run(
            ["--silent", "--secret", "s", "--url", _reachableUrl, "--mode", "Unprotected",
             "--java-path", Path.Combine(_tempDir, "nope")],
            TestVerifiers.RealTcp());

        code.Should().Be(1);
        stderr.Should().Contain("--java-path");
        File.Exists(ConfigPath).Should().BeFalse();
    }

    [Theory]
    [InlineData("--skip-verification-steps")]
    [InlineData("--svs")]
    public void TheSkipFlagWritesUncheckedAndSaysSo(string flag)
    {
        var missingJava = Path.Combine(_tempDir, "nope");

        var (code, stdout, _) = Run(
            ["--silent", "--secret", "s", "--url", _unreachableUrl, "--mode", "Unprotected",
             "--java-path", missingJava, flag],
            TestVerifiers.RealTcp());

        code.Should().Be(0);
        stdout.Should().Contain("Verification skipped (--skip-verification-steps)")
            .And.Contain("--url and --java-path");
        Config().At(ConfigKeys.Jvm.PathPath).GetString().Should().Be(missingJava);
    }

    [Fact]
    public void AFailedVerificationDoesNotConsumeTheSecretFile()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, _, _) = Run(
            ["--silent", "--secret-file", secretFile, "--url", _unreachableUrl, "--mode", "Unprotected"],
            TestVerifiers.RealTcp());

        code.Should().Be(1);
        File.Exists(secretFile).Should().BeTrue("a run that writes nothing must not delete its only copy of the secret");
    }

    [Fact]
    public void TheSecretIsNeverPartOfAVerificationMessage()
    {
        const string sentinel = "SENTINEL-5b02";
        var recorded = new List<string>();

        var (code, stdout, stderr) = Run(
            ["--silent", "--secret", sentinel, "--url", _unreachableUrl, "--mode", "Unprotected"],
            TestVerifiers.RealTcp(recorded));

        code.Should().Be(1);
        stdout.Should().NotContain(sentinel);
        stderr.Should().NotContain(sentinel);
        recorded.Should().NotContain(m => m.Contains(sentinel));
    }

    [Fact]
    public void MergeVerifiesASuppliedUrlAndWritesItWhenGood()
    {
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Secret\":{\"Value\":\"kept\"}}}");

        Run(["--silent", "--merge", "--url", _unreachableUrl], TestVerifiers.RealTcp()).Code.Should().Be(1);
        Run(["--silent", "--merge", "--url", _reachableUrl, "--agent-name", "node-7"], TestVerifiers.RealTcp())
            .Code.Should().Be(0);

        Config().GetProperty("Url").GetString().Should().Be(_reachableUrl);
        Config().GetProperty("AgentName").GetString().Should().Be("node-7");
        Config().GetProperty("Secret").GetString().Should().Be("kept");
    }

    [Fact]
    public void MergeWithoutAUrlOrJavaPathVerifiesNothing()
    {
        // The installer's WriteAdvanced custom actions: nothing they write is verifiable, so nothing connects.
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{}}");
        var checker = Substitute.For<IConnectivityChecker>();

        Run(["--silent", "--merge", "--url", "", "--java-path", "", "--agent-name", "", "--debug", "true"],
            new UpdateSecretVerifier(checker, 100)).Code.Should().Be(0);

        checker.ReceivedCalls().Should().BeEmpty();
    }

    [Fact]
    public void AnUpgradeThatKeepsTheExistingConfigVerifiesNothing()
    {
        // Nothing new is written, so an unreachable URL in the arguments is irrelevant.
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Secret\":{\"Value\":\"live\"}}}");

        Run(["--silent", "--upgrade", "--secret", "", "--url", _unreachableUrl, "--mode", "Dpapi"],
            TestVerifiers.RealTcp()).Code.Should().Be(0);
    }

    [Fact]
    public void AnUpgradeThatRepairWritesVerifiesWhatItWrites()
    {
        File.WriteAllText(ConfigPath, "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}}}");

        Run(["--silent", "--upgrade", "--secret", "s", "--url", _unreachableUrl, "--mode", "Unprotected"],
            TestVerifiers.RealTcp()).Code.Should().Be(1);
    }

    [Fact]
    public void AFailedUpgradeRepairLeavesTheConfigByteForByteUntouched()
    {
        // The config lacks most schema keys, so normalizing it would rewrite the file. "Nothing was written"
        // must hold for the normalization too: verification runs before it.
        const string original = "{\"Jenkins\":{\"Connection\":{\"Url\":\"https://old:8443\"}}}";
        File.WriteAllText(ConfigPath, original);

        Run(["--silent", "--upgrade", "--secret", "s", "--url", _unreachableUrl, "--mode", "Unprotected"],
            TestVerifiers.RealTcp()).Code.Should().Be(1);

        File.ReadAllText(ConfigPath).Should().Be(original);
    }

    // ─── A mistyped value already in the file ───────────────────────────────

    private const string MistypedConfig =
        """{ "Version": 2, "Secret": "plain:live", "Logging": { "Retained": "three" } }""";

    [Theory]
    [InlineData("--merge", "--debug", "true")]
    [InlineData("--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected", "--svs")]
    public void AWriteOverAMistypedValueIsRefusedByNameAndWritesNothing(params string[] args)
    {
        File.WriteAllText(ConfigPath, MistypedConfig);
        var recorded = new List<string>();

        var (code, _, stderr) = Run(["--silent", .. args], TestVerifiers.AlwaysReachable(recorded));

        code.Should().Be(1);
        File.ReadAllText(ConfigPath).Should().Be(MistypedConfig);
        stderr.Should().Contain("'Logging:Retained' must be a whole number").And.Contain("Nothing was written")
            .And.NotContain("three");
        recorded.Should().ContainSingle().Which.Should().Contain("Logging:Retained");
    }

    [Fact]
    public void AnUpgradeRepairWriteOverAMistypedValueLeavesTheFileUnreconciled()
    {
        // No secret, so the upgrade repair-writes; the refusal must come before the reconcile touches the file.
        const string sparse = """{ "Version": 2, "Logging": { "Retained": "three" } }""";
        File.WriteAllText(ConfigPath, sparse);
        var recorded = new List<string>();

        var (code, _, stderr) = Run(
            ["--silent", "--upgrade", "--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected", "--svs"],
            TestVerifiers.AlwaysReachable(recorded));

        code.Should().Be(1);
        File.ReadAllText(ConfigPath).Should().Be(sparse);
        stderr.Should().Contain("'Logging:Retained' must be a whole number");
        recorded.Should().ContainSingle().Which.Should().Contain("Logging:Retained");
    }

    [Fact]
    public void AFailedImpersonatedWriteIsRecordedLikeAnyOtherRefusedWrite()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // LogonUser
        }

        var recorded = new List<string>();
        var previous = Environment.GetEnvironmentVariable("JAS_IMPERSONATE_PASSWORD");
        Environment.SetEnvironmentVariable("JAS_IMPERSONATE_PASSWORD", "not-the-password");
        try
        {
            var (code, _, stderr) = Run(["--silent", "--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected",
                "--svs", "--impersonate", "--username", "JasNoSuchUser" + Guid.NewGuid().ToString("N")[..8]],
                TestVerifiers.AlwaysReachable(recorded));

            code.Should().Be(1);
            stderr.Should().Contain("LogonUser failed");
            recorded.Should().ContainSingle().Which.Should().Contain("LogonUser failed",
                "an EXE custom action loses stderr; the event log is where the reason survives");
        }
        finally
        {
            Environment.SetEnvironmentVariable("JAS_IMPERSONATE_PASSWORD", previous);
        }
    }

    [Fact]
    public void AMergeThatSuppliesTheMistypedValueReplacesIt()
    {
        File.WriteAllText(ConfigPath, MistypedConfig);

        Run(["--silent", "--merge", "--retained-logs", "5"], TestVerifiers.AlwaysReachable()).Code.Should().Be(0);

        Config().At(ConfigKeys.Logging.RetainedPath).GetInt32().Should().Be(5);
    }

    // A stored mistyped value the run itself replaces is judged as replaced, or the run that repairs it is refused.
    [Theory]
    [InlineData("AgentName", "--merge", "--agent-name", "good-name")]
    [InlineData("AgentName", "--merge", "--cm", "Inbound", "--agent-name", "good-name")]
    [InlineData("Url", "--merge", "--url", "https://j:8443")]
    [InlineData("Jvm:Path", "--merge", "--java-path", "C:\\Java\\bin", "--svs")]
    [InlineData("AgentName", "--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected",
        "--agent-name", "good-name")]
    [InlineData("Jvm:Path", "--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected",
        "--java-path", "C:\\Java\\bin", "--svs")]
    [InlineData("ControllerCertThumbprint", "--secret", "s", "--url", "https://j:8443", "--mode",
        "Unprotected", "--thumbprint", "")]
    public void AWriteThatSuppliesAMistypedWriteParameterReplacesIt(string path, params string[] args)
    {
        File.WriteAllText(ConfigPath, MistypedWriteParameter(path));

        var (code, _, stderr) = Run(["--silent", .. args], TestVerifiers.AlwaysReachable());

        code.Should().Be(0, stderr);
        // An empty value is left out of the sparse file (it reads as the default); any other is written as text.
        var config = Config();
        (!config.Has(path) || config.At(path).ValueKind == JsonValueKind.String).Should().BeTrue();
        File.ReadAllText(ConfigPath).Should().NotContain("[\"bad\"]", "the mistyped value is replaced");
    }

    [Theory]
    [InlineData("--merge", "--debug", "true")]
    [InlineData("--secret", "s", "--url", "https://j:8443", "--mode", "Unprotected")]
    public void AWriteThatKeepsAMistypedWriteParameterIsRefused(params string[] args)
    {
        var config = MistypedWriteParameter("AgentName");
        File.WriteAllText(ConfigPath, config);

        var (code, _, stderr) = Run(["--silent", .. args], TestVerifiers.AlwaysReachable());

        code.Should().Be(1);
        stderr.Should().Contain("'AgentName'");
        File.ReadAllText(ConfigPath).Should().Be(config, "nothing is written");
    }

    // The prompt replaces a mistyped stored agent name either way: an answer with itself, a blank one with the
    // computer-name default the prompt offers (a mistyped value reads as no value, so that is the default shown).
    [Theory]
    [InlineData("good-name", "good-name")]
    [InlineData("", "")]
    public void AnInteractiveWriteJudgesThePromptedAgentNameOverAMistypedOne(string answer, string written)
    {
        File.WriteAllText(ConfigPath, MistypedWriteParameter("AgentName"));
        var originalIn = Console.In;
        using var stdin = new StringReader($"https://j:8443\n{answer}\n\n");
        Console.SetIn(stdin);
        try
        {
            var (code, stdout, stderr) =
                Run(["--secret", "s", "--mode", "Unprotected"], TestVerifiers.AlwaysReachable(), stdin);

            code.Should().Be(0, stderr);
            stdout.Should().Contain("Agent name (default: hostname)");
            TestSettings.Bind(File.ReadAllText(ConfigPath)).AgentName.Should().Be(written);
        }
        finally
        {
            Console.SetIn(originalIn);
        }
    }

    private static string MistypedWriteParameter(string path)
    {
        var root = new System.Text.Json.Nodes.JsonObject
        {
            ["Version"] = 2,
            ["Url"] = "https://j:8443",
            ["Secret"] = "plain:live",
        };
        ConfigSchema.Set(root, path, new System.Text.Json.Nodes.JsonArray("bad"));
        return root.ToJsonString();
    }

    [Fact]
    public void SetDataDirVerifiesNothing()
    {
        var checker = Substitute.For<IConnectivityChecker>();

        // A folder of its own: the config folder stands in for the install folder, which the data folder may not be.
        var dataDir = Path.Join(_tempDir, "data");
        Run(["--silent", "--set-data-dir", dataDir, "--url", _unreachableUrl], new UpdateSecretVerifier(checker, 100))
            .Code.Should().Be(0);
        checker.ReceivedCalls().Should().BeEmpty();
    }

    [Fact]
    public void SetDataDirRefusesTheFolderHoldingTheConfig()
    {
        // The overlap is judged against the folder the command writes the config in, not the test host's own.
        Run(["--silent", "--set-data-dir", _tempDir], TestVerifiers.AlwaysReachable()).Code.Should().Be(1);
    }

    // ─── The installer's quoted, possibly-empty skip argument ─────────────────

    [Fact]
    public void AnEmptyArgumentAtAnOptionPositionIsIgnored()
    {
        // WriteConfig ends in "[JasSkipVerificationArg]", which is "" unless JENKINS_SKIP_VERIFICATION=true.
        var parsed = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--url", "https://j:1", ""]);

        parsed.Should().NotBeNull();
        parsed!.SkipVerification.Should().BeFalse();
        parsed.Url.Should().Be("https://j:1");
    }

    [Fact]
    public void TheInstallerFormOfTheSkipArgumentTurnsVerificationOff()
    {
        UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--silent", "--url", "https://j:1", "--svs"])!
            .SkipVerification.Should().BeTrue();
    }

    [Fact]
    public void AnEmptyValueIsStillConsumedByItsOption()
    {
        // The ignore applies at option positions only: "--url" "" is an unset URL, not a URL of "--silent".
        var parsed = UpdateSecretOptions.ParseArgs([UpdateSecretCommand.Name, "--url", "", "--silent"]);

        parsed!.Url.Should().BeEmpty();
        parsed.Silent.Should().BeTrue();
    }

    // ─── Interactive: Retry / Skip / Cancel ───────────────────────────────────

    [Theory]
    [InlineData("r", "Retry")]
    [InlineData("Retry", "Retry")]
    [InlineData(" s ", "Skip")]
    [InlineData("C", "Cancel")]
    public void TheChoicePromptReadsEachAnswer(string answer, string expected)
    {
        InteractiveConfigPrompts.PromptVerificationChoice(new StringReader(answer + "\n"), new StringWriter())
            .ToString().Should().Be(expected);
    }

    [Fact]
    public void TheChoicePromptAsksAgainUntilItUnderstands()
    {
        var output = new StringWriter();

        InteractiveConfigPrompts.PromptVerificationChoice(new StringReader("maybe\n\ns\n"), output)
            .Should().Be(InteractiveConfigPrompts.VerificationChoice.Skip);
        output.ToString().Should().Contain("Please answer R, S or C.");
    }

    [Fact]
    public void EndOfInputIsCancel()
    {
        InteractiveConfigPrompts.PromptVerificationChoice(new StringReader(""), new StringWriter())
            .Should().Be(InteractiveConfigPrompts.VerificationChoice.Cancel);
    }

    [Fact]
    public void RetryReAsksTheFailingUrlAndProceedsWithTheNewOne()
    {
        var error = new StringWriter();

        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.RealTcp(), _unreachableUrl, null,
            new StringReader($"r\n{_reachableUrl}\n"), new StringWriter(), error);

        result.Should().Be(new InteractiveConfigPrompts.VerifiedValues(true, _reachableUrl, null));
        error.ToString().Should().Contain(_unreachableUrl, "the first attempt's failure was shown");
    }

    [Fact]
    public void RetryWithEnterKeepsTheValueAndReRunsTheCheck()
    {
        // The controller was down; the operator brings it up and presses Enter.
        var checker = Substitute.For<IConnectivityChecker>();
        checker.Check(default!, default, default, TestContext.Current.CancellationToken).ReturnsForAnyArgs(
            Task.FromException(new InvalidOperationException("down")), Task.CompletedTask);

        var result = InteractiveConfigPrompts.VerifyWithRetry(new UpdateSecretVerifier(checker, 100),
            "https://ctl:8443", null, new StringReader("r\n\n"), new StringWriter(), new StringWriter());

        result.Should().Be(new InteractiveConfigPrompts.VerifiedValues(true, "https://ctl:8443", null));
        checker.ReceivedCalls().Should().HaveCount(2);
    }

    [Fact]
    public void RetryReAsksTheFailingJavaPathAndDashClearsIt()
    {
        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.AlwaysReachable(), "https://ctl:8443",
            Path.Combine(_tempDir, "nope"), new StringReader("r\n-\n"), new StringWriter(), new StringWriter());

        result.Should().Be(new InteractiveConfigPrompts.VerifiedValues(true, "https://ctl:8443", ""),
            "a cleared Java path is resolved from JAVA_HOME at runtime, so there is nothing left to check");
    }

    [Fact]
    public void ClearingAFailingJavaPathReallyClearsTheStoredOne()
    {
        // The interactive flow offers the stored path as the default; clearing it after a failure must write
        // no Jvm:Path, not fall back to the stored (failing) one.
        var stale = Path.Combine(_tempDir, "old-jdk");
        File.WriteAllText(ConfigPath,
            "{\"Version\":2,\"Jvm\":{\"Path\":" + JsonSerializer.Serialize(stale) + "}}");
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        // No --java-path, so the prompt for it reads the console: give it Enter (keep the stored value) via the
        // console, then "r" and "-" via the injected reader once the stored path fails verification.
        var originalIn = Console.In;
        Console.SetIn(new StringReader("\n"));
        try
        {
            var (code, _, _) = Run(
                ["--url", _reachableUrl, "--mode", "Unprotected", "--agent-name", "n", "--secret-file", secretFile],
                TestVerifiers.RealTcp(), new StringReader("r\n-\n"));

            code.Should().Be(0);
        }
        finally
        {
            Console.SetIn(originalIn);
        }

        Config().Has(ConfigKeys.Jvm.PathPath).Should().BeFalse("an empty path is the release default, so it is not written");
    }

    [Fact]
    public void SkipWritesTheFailingValueUncheckedButStillChecksTheOther()
    {
        var output = new StringWriter();
        var missingJava = Path.Combine(_tempDir, "nope");

        // URL fails -> skip; then the Java path fails -> cancel. Skipping one check is not skipping all.
        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.RealTcp(), _unreachableUrl, missingJava,
            new StringReader("s\nc\n"), output, new StringWriter());

        output.ToString().Should().Contain("Verification of --url skipped");
        result.Proceed.Should().BeFalse("the Java path check still ran, failed, and was cancelled");
    }

    [Fact]
    public void SkipProceedsWithTheUncheckedValue()
    {
        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.RealTcp(), _unreachableUrl, null,
            new StringReader("s\n"), new StringWriter(), new StringWriter());

        result.Should().Be(new InteractiveConfigPrompts.VerifiedValues(true, _unreachableUrl, null));
    }

    [Fact]
    public void CancelProceedsWithNothing()
    {
        var error = new StringWriter();

        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.RealTcp(), _unreachableUrl, null,
            new StringReader("c\n"), new StringWriter(), error);

        result.Proceed.Should().BeFalse();
        error.ToString().Should().Contain("nothing was written");
    }

    // The interactive command end to end. Every value is given on the command line, so the only console input
    // the run reads is the Retry / Skip / Cancel answer - from the injected reader. The Java path is a real
    // java.exe-holding folder because an empty one would fall through to the console prompt for it.
    private string[] InteractiveArgs(string url, string secretFile)
    {
        var javaDir = Path.Combine(_tempDir, "jdk-bin");
        Directory.CreateDirectory(javaDir);
        File.WriteAllBytes(Path.Combine(javaDir, "java.exe"), []);
        return ["--url", url, "--mode", "Unprotected", "--agent-name", "n", "--java-path", javaDir,
                "--secret-file", secretFile];
    }

    [Fact]
    public void InteractiveCancelExitsNonZeroWithoutWritingOrConsumingTheSecret()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, _, _) = Run(InteractiveArgs(_unreachableUrl, secretFile), TestVerifiers.RealTcp(), new StringReader("c\n"));

        code.Should().Be(1);
        File.Exists(ConfigPath).Should().BeFalse();
        File.Exists(secretFile).Should().BeTrue("the secret is asked for only after verification");
    }

    [Fact]
    public void InteractiveRetryWritesTheCorrectedUrl()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, _, _) = Run(InteractiveArgs(_unreachableUrl, secretFile), TestVerifiers.RealTcp(),
            new StringReader($"r\n{_reachableUrl}\n"));

        code.Should().Be(0);
        Config().GetProperty("Url").GetString().Should().Be(_reachableUrl);
    }

    [Fact]
    public void InteractiveSkipWritesTheUncheckedUrl()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, _, _) = Run(InteractiveArgs(_unreachableUrl, secretFile), TestVerifiers.RealTcp(), new StringReader("s\n"));

        code.Should().Be(0);
        Config().GetProperty("Url").GetString().Should().Be(_unreachableUrl);
    }

    [Fact]
    public void InteractiveWithTheSkipFlagAsksNothing()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, stdout, _) = Run([.. InteractiveArgs(_unreachableUrl, secretFile), "--svs"], TestVerifiers.RealTcp(),
            new StringReader(""));

        code.Should().Be(0, "end of input would have been Cancel, so no prompt was shown");
        stdout.Should().Contain("Verification skipped");
    }

    // ─── Skipping drops the network checks, never the URL format ──────────────

    [Theory]
    [InlineData("https://SENTINEL-u:SENTINEL-p@jenkins:8443", "must not contain credentials")]
    [InlineData("https://jenkins", "explicit port")]
    [InlineData("not-a-url", "not a valid absolute URL")]
    [InlineData("localhost:8080", "names no host")]
    public void TheSkipFlagDoesNotExcuseAUrlTheServiceWouldRefuse(string url, string reason)
    {
        var (code, _, stderr) = Run(
            ["--silent", "--secret", "s", "--url", url, "--mode", "Unprotected", "--svs"],
            TestVerifiers.RealTcp());

        code.Should().Be(1);
        stderr.Should().Contain(reason).And.NotContain("SENTINEL");
        File.Exists(ConfigPath).Should().BeFalse("nothing is written - least of all credentials in clear text");
    }

    [Fact]
    public void TheVerifierKeepsTheFormatRuleWhenReachabilityIsSkipped()
    {
        var verifier = new UpdateSecretVerifier(Substitute.For<IConnectivityChecker>(), 100);

        var format = verifier.VerifyUrl("https://jenkins", skipReachability: true);
        format!.Skippable.Should().BeFalse();

        verifier.VerifyUrl(_unreachableUrl, skipReachability: true).Should().BeNull();
        verifier.Verify(_unreachableUrl, Path.Combine(_tempDir, "nope"), skipReachability: true, skipJavaCheck: true)
            .Should().BeEmpty();
        TestVerifiers.RealTcp().VerifyUrl(_unreachableUrl)!.Skippable.Should().BeTrue("a network failure may be skipped");
    }

    [Fact]
    public void AFormatFailureOffersRetryOrCancelButNotSkip()
    {
        var output = new StringWriter();

        var result = InteractiveConfigPrompts.VerifyWithRetry(TestVerifiers.AlwaysReachable(),
            "https://user:pass@jenkins:8443", null, new StringReader("s\nc\n"), output, new StringWriter());

        result.Proceed.Should().BeFalse("S was refused, then C cancelled");
        output.ToString().Should().Contain("[R]etry or [C]ancel").And.Contain("Please answer R or C.")
            .And.NotContain("[S]kip");
    }

    [Fact]
    public void InteractiveWithTheSkipFlagStillRefusesABadUrlFormat()
    {
        var secretFile = Path.Combine(_tempDir, "secret.tmp");
        File.WriteAllText(secretFile, "file-secret");

        var (code, _, stderr) = Run([.. InteractiveArgs("https://SENTINEL-u:SENTINEL-p@jenkins:8443", secretFile), "--svs"],
            TestVerifiers.RealTcp(), new StringReader("c\n"));

        code.Should().Be(1);
        stderr.Should().Contain("must not contain credentials").And.NotContain("SENTINEL");
        File.Exists(ConfigPath).Should().BeFalse();
        File.Exists(secretFile).Should().BeTrue();
    }

    private JsonElement Config() =>
        JsonDocument.Parse(File.ReadAllText(ConfigPath)).RootElement;
}
