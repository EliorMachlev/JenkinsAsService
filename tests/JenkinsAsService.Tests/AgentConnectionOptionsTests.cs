// Copyright (c) 2024 All rights reserved
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FluentAssertions;

namespace JenkinsAsService.Tests;

/// <summary>
/// The pure rules behind #114, #115, #119, #120, #121, #125, #127 and #136: value formats, the combinations
/// remoting refuses, the argument files, the certificate file, remoting-log rotation, the job limits and the
/// remoting system properties.
/// </summary>
public sealed class AgentConnectionOptionsTests : IDisposable
{
    private readonly TempDirectory _tempDir = new("JAS_Conn_");

    public void Dispose() => _tempDir.Dispose();

    internal static string RsaIdentity()
    {
        using var rsa = RSA.Create(2048);
        return Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
    }

    // ─── Endpoint ────────────────────────────────────────────────────────────

    [Fact]
    public void The_endpoint_is_direct_then_jnlp_then_url()
    {
        AgentConnectionOptions.EndpointOf(new ServiceSettings()).Should().Be(AgentEndpoint.Url);
        AgentConnectionOptions.EndpointOf(new ServiceSettings { Inbound = { JnlpUrl = "https://j:8443/x.jnlp" } })
            .Should().Be(AgentEndpoint.JnlpUrl);
        AgentConnectionOptions.EndpointOf(new ServiceSettings { Inbound = { Direct = "j:50000", JnlpUrl = "https://j:8443/x.jnlp" } })
            .Should().Be(AgentEndpoint.Direct);
    }

    [Theory]
    [InlineData(ConnectionMethod.Auto)]
    [InlineData(ConnectionMethod.WebSocket)]
    [InlineData(ConnectionMethod.Https)]
    public void Only_the_url_endpoint_keeps_the_configured_method(ConnectionMethod method)
    {
        AgentConnectionOptions.TransportMethod(new ServiceSettings { Inbound = { Method = method } }).Should().Be(method);
        AgentConnectionOptions.TransportMethod(new ServiceSettings { Inbound = { Method = method, Direct = "j:1" } })
            .Should().Be(ConnectionMethod.Https);
        AgentConnectionOptions.TransportMethod(new ServiceSettings { Inbound = { Method = method, JnlpUrl = "https://j:1/" } })
            .Should().Be(ConnectionMethod.Https);
    }

    // ─── Value formats ───────────────────────────────────────────────────────

    [Theory]
    [InlineData("", true)]
    [InlineData("jenkins:50000", true)]
    [InlineData(" jenkins:50000 ", true)]
    [InlineData("[::1]:50000", true)]
    [InlineData("jenkins", false)]
    [InlineData("jenkins:", false)]
    [InlineData(":50000", false)]
    [InlineData("jenkins:0", false)]
    [InlineData("jenkins:65536", false)]
    public void Direct_needs_a_host_and_a_port(string value, bool valid) =>
        AgentConnectionOptions.IsValidDirect(value).Should().Be(valid);

    [Theory]
    [InlineData("-Dfile.encoding=UTF-8", "UTF-8")]
    [InlineData("-Dfile.encoding=UTF-8 -Xmx1g \"-Dfile.encoding=Cp1252\"", "Cp1252")]
    [InlineData("-Dfile.encoding", "")]
    [InlineData("-Dfile.encoding=", "")]
    [InlineData("-Dfile.encodingX=UTF-8", null)]
    [InlineData("", null)]
    public void The_last_occurrence_of_a_system_property_is_the_one_the_JVM_keeps(string arguments, string? expected) =>
        AgentJvmOptions.LastPropertyValue(AgentArgumentParser.Parse(arguments), AgentJvmOptions.FileEncodingProperty)
            .Should().Be(expected);

    [Fact]
    public void An_rsa_public_key_is_a_valid_instance_identity()
    {
        AgentConnectionOptions.IsValidInstanceIdentity(RsaIdentity()).Should().BeTrue();
        AgentConnectionOptions.IsValidInstanceIdentity("").Should().BeTrue();
    }

    [Fact]
    public void Anything_else_is_not_an_instance_identity()
    {
        var key = RsaIdentity();
        using var ec = ECDsa.Create();

        AgentConnectionOptions.IsValidInstanceIdentity("not base64!").Should().BeFalse();
        AgentConnectionOptions.IsValidInstanceIdentity(key[..40] + "\n" + key[40..]).Should().BeFalse("strict base64");
        AgentConnectionOptions.IsValidInstanceIdentity(Convert.ToBase64String(ec.ExportSubjectPublicKeyInfo()))
            .Should().BeFalse("remoting needs an RSA key");
        AgentConnectionOptions.IsValidInstanceIdentity(
            Convert.ToBase64String([.. Convert.FromBase64String(key), 0])).Should().BeFalse("trailing bytes");
    }

    [Theory]
    [InlineData("", true)]
    [InlineData("https://jenkins:8443/computer/a/jenkins-agent.jnlp", true)]
    [InlineData("http://jenkins:8080/computer/a/jenkins-agent.jnlp", true)]
    [InlineData("https://u:p@jenkins:8443/x.jnlp", false)]
    [InlineData("ftp://jenkins/x.jnlp", false)]
    [InlineData("/computer/a/jenkins-agent.jnlp", false)]
    public void A_jnlp_url_is_an_absolute_http_url_without_credentials(string value, bool valid) =>
        AgentConnectionOptions.IsValidJnlpUrl(value).Should().Be(valid);

    [Theory]
    [InlineData("", true)]
    [InlineData("agent-user", true)]
    [InlineData("domain\\user", true)]
    [InlineData("a:b", false)]
    [InlineData("a\nb", false)]
    public void An_http_user_has_no_colon_or_control_characters(string value, bool valid) =>
        AgentConnectionOptions.IsValidHttpUsername(value).Should().Be(valid);

    [Theory]
    [InlineData("pa:ss word", true)]
    [InlineData("", false)]
    [InlineData("pa\nss", false)]
    [InlineData("pa\tss", false)]
    public void An_http_password_is_one_non_empty_line(string value, bool valid)
    {
        var problem = AgentConnectionOptions.CheckHttpPassword(value);
        (problem is null).Should().Be(valid);
        if (problem is not null && value.Length > 0)
        {
            problem.Should().Contain(ConfigKeys.HttpAuth.PasswordPath).And.NotContain(value);
        }
    }

    // ─── WebSocket headers ───────────────────────────────────────────────────

    [Fact]
    public void Headers_parse_one_per_line_ignoring_blank_lines()
    {
        var headers = AgentConnectionOptions.ParseWebSocketHeaders(
            "X-Auth = token=with=equals\r\n\r\n  CF-Access-Client-Id=abc  \n", out var problem);

        problem.Should().BeNull();
        headers.Should().Equal(new KeyValuePair<string, string>("X-Auth", "token=with=equals"),
            new KeyValuePair<string, string>("CF-Access-Client-Id", "abc"));
    }

    [Theory]
    [InlineData("no-separator", 1)]
    [InlineData("ok=1\nbad name=2", 2)]
    [InlineData("=value", 1)]
    [InlineData("X-A=v\u0001", 1)]
    public void A_line_that_is_not_a_header_is_reported_by_number_without_its_value(string text, int line)
    {
        AgentConnectionOptions.ParseWebSocketHeaders(text, out var problem).Should().BeNull();
        problem.Should().Contain(ConfigKeys.Inbound.WebSocketHeadersPath).And.Contain($"line {line} ")
            .And.NotContain("value").And.NotContain("separator");
    }

    [Fact]
    public void No_header_at_all_is_a_problem() =>
        AgentConnectionOptions.ParseWebSocketHeaders("\n \n", out _).Should().BeNull();

    // ─── Combinations ────────────────────────────────────────────────────────

    public static TheoryData<string, string> Conflicts() => new()
    {
        { "direct-without-identity", ConfigKeys.Inbound.InstanceIdentityPath },
        { "identity-without-direct", ConfigKeys.Inbound.DirectPath },
        { "direct-and-jnlp", ConfigKeys.Inbound.JnlpUrlPath },
        { "direct-websocket", "WebSocket" },
        { "jnlp-tunnel", ConfigKeys.Inbound.TunnelPath },
        { "headers-https", ConfigKeys.Inbound.WebSocketHeadersPath },
        { "headers-direct", ConfigKeys.Inbound.WebSocketHeadersPath },
        { "user-without-password", ConfigKeys.HttpAuth.PasswordPath },
        { "credentials-websocket", ConfigKeys.HttpAuth.UsernamePath },
        { "credentials-jnlp", ConfigKeys.Inbound.JnlpUrlPath },
        { "ca-jnlp", ConfigKeys.CaCertificate },
    };

    [Theory]
    [MemberData(nameof(Conflicts))]
    public void Combinations_remoting_refuses_are_named(string scenario, string named) =>
        AgentConnectionOptions.Conflict(Scenario(scenario)).Should().NotBeNull().And.Contain(named);

    [Theory]
    [InlineData("headers-auto")]
    [InlineData("headers-websocket")]
    [InlineData("credentials-auto")]
    [InlineData("credentials-direct")]
    [InlineData("ca-direct")]
    [InlineData("direct-tunnel-free")]
    public void Combinations_remoting_accepts_pass(string scenario) =>
        AgentConnectionOptions.Conflict(Scenario(scenario)).Should().BeNull();

    private static ServiceSettings Scenario(string name)
    {
        var identity = RsaIdentity();
        return name switch
        {
            "direct-without-identity" => new() { Inbound = { Direct = "j:50000" } },
            "identity-without-direct" => new() { Inbound = { InstanceIdentity = identity } },
            "direct-and-jnlp" => new() { Inbound = { Direct = "j:50000", InstanceIdentity = identity, JnlpUrl = "https://j:8443/a.jnlp" } },
            "direct-websocket" => new() { Inbound = { Direct = "j:50000", InstanceIdentity = identity, Method = ConnectionMethod.WebSocket } },
            "jnlp-tunnel" => new() { Inbound = { JnlpUrl = "https://j:8443/a.jnlp", Tunnel = "t:1" } },
            "headers-https" => new() { Inbound = { WebSocketHeaders = "x", Method = ConnectionMethod.Https } },
            "headers-direct" => new() { Inbound = { WebSocketHeaders = "x", Direct = "j:50000", InstanceIdentity = identity } },
            "user-without-password" => new() { HttpAuth = { Username = "u" } },
            "credentials-websocket" => new() { HttpAuth = { Username = "u", Password = "p" }, Inbound = { Method = ConnectionMethod.WebSocket } },
            "credentials-jnlp" => new() { HttpAuth = { Username = "u", Password = "p" }, Inbound = { JnlpUrl = "https://j:8443/a.jnlp" } },
            "ca-jnlp" => new() { CaCertificate = "ca.pem", Inbound = { JnlpUrl = "https://j:8443/a.jnlp" } },
            "headers-auto" => new() { Inbound = { WebSocketHeaders = "x" } },
            "headers-websocket" => new() { Inbound = { WebSocketHeaders = "x", Method = ConnectionMethod.WebSocket } },
            "credentials-auto" => new() { HttpAuth = { Username = "u", Password = "p" } },
            "credentials-direct" => new() { HttpAuth = { Username = "u", Password = "p" }, Inbound = { Direct = "j:50000", InstanceIdentity = identity } },
            "ca-direct" => new() { CaCertificate = "ca.pem", Inbound = { Direct = "j:50000", InstanceIdentity = identity } },
            "direct-tunnel-free" => new() { Inbound = { Direct = "j:50000", InstanceIdentity = identity } },
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };
    }

    // ─── Argument files ──────────────────────────────────────────────────────

    [Fact]
    public void Argument_files_hold_one_token_per_line()
    {
        AgentConnectionOptions.WebSocketHeadersArgumentFile([new("X-A", "1 2"), new("X-B", "b=c")])
            .Should().Be("-webSocketHeader\nX-A=1 2\n-webSocketHeader\nX-B=b=c\n");
        AgentConnectionOptions.CredentialsArgumentFile("user", "pa:ss").Should().Be("-credentials\nuser:pa:ss\n");
        AgentConnectionOptions.CertificateArgumentFile(@"C:\data\ca.pem").Should().Be("@C:\\data\\ca.pem\n");
    }

    // ─── CA certificate file ─────────────────────────────────────────────────

    [Fact]
    public void A_pem_certificate_loads_and_reports_extra_certificates()
    {
        using var first = TestCertificates.SelfSigned("First CA");
        using var second = TestCertificates.SelfSigned("Second CA");
        var single = Path.Join(_tempDir, "one.pem");
        var bundle = Path.Join(_tempDir, "two.pem");
        File.WriteAllText(single, first.ExportCertificatePem());
        File.WriteAllText(bundle, first.ExportCertificatePem() + "\n" + second.ExportCertificatePem());

        using (var loaded = CaCertificateFile.Load(single, out var extra))
        {
            loaded.Thumbprint.Should().Be(first.Thumbprint);
            extra.Should().BeFalse();
        }

        using (var loaded = CaCertificateFile.Load(bundle, out var extra))
        {
            loaded.Thumbprint.Should().Be(first.Thumbprint, "remoting uses the first");
            extra.Should().BeTrue();
        }
    }

    [Fact]
    public void A_der_certificate_loads()
    {
        using var certificate = TestCertificates.SelfSigned("DER CA");
        var path = Path.Join(_tempDir, "ca.cer");
        File.WriteAllBytes(path, certificate.RawData);

        using var loaded = CaCertificateFile.Load(path, out var extra);
        loaded.Thumbprint.Should().Be(certificate.Thumbprint);
        extra.Should().BeFalse();
    }

    [Fact]
    public void A_missing_oversized_or_foreign_file_is_refused_naming_the_setting()
    {
        using var rsa = RSA.Create(2048);
        var missing = Path.Join(_tempDir, "missing.pem");
        var oversized = Path.Join(_tempDir, "big.pem");
        var key = Path.Join(_tempDir, "key.pem");
        var junk = Path.Join(_tempDir, "junk.cer");
        File.WriteAllBytes(oversized, new byte[CaCertificateFile.MaxBytes]);
        File.WriteAllText(key, rsa.ExportSubjectPublicKeyInfoPem());
        File.WriteAllBytes(junk, Encoding.ASCII.GetBytes("not a certificate"));

        foreach (var path in new[] { missing, oversized, key, junk })
        {
            var act = () => CaCertificateFile.Load(path, out _);
            act.Should().Throw<InvalidOperationException>().Which.Message
                .Should().Contain(ConfigKeys.CaCertificate);
        }
    }

    [Fact]
    public void A_certificate_another_user_owns_is_refused_before_it_is_read()
    {
        // The certificate decides what the agent and the jar download trust: its owner could swap it at will.
        using var certificate = TestCertificates.SelfSigned("Planted CA");
        var path = Path.Join(_tempDir, "planted.pem");
        File.WriteAllText(path, certificate.ExportCertificatePem());
        if (!ForeignOwner.TryGiveToUsers(path))
        {
            return; // handing ownership to another principal needs elevation
        }

        var act = () => CaCertificateFile.Load(path, out _);

        act.Should().Throw<InvalidOperationException>().Which.Message.Should()
            .Contain(ConfigKeys.CaCertificate).And.Contain("not owned by").And.Contain(path);
    }

    // ─── Remoting log rotation ───────────────────────────────────────────────

    [Fact]
    public void Rotation_keeps_the_previous_runs_up_to_the_retained_count()
    {
        var log = Path.Join(_tempDir, "remoting.log");
        for (var run = 1; run <= 4; run++)
        {
            RemotingLog.Rotate(log, retained: 3);
            File.WriteAllText(log, $"run {run}");
        }

        File.ReadAllText(log).Should().Be("run 4");
        File.ReadAllText(Path.Join(_tempDir, "remoting.1.log")).Should().Be("run 3");
        File.ReadAllText(Path.Join(_tempDir, "remoting.2.log")).Should().Be("run 2");
        File.Exists(Path.Join(_tempDir, "remoting.3.log")).Should().BeFalse();
    }

    [Fact]
    public void Retaining_one_keeps_no_previous_run()
    {
        var log = Path.Join(_tempDir, "agent");
        File.WriteAllText(log, "old");

        RemotingLog.Rotate(log, retained: 1);

        File.Exists(log).Should().BeFalse();
        Directory.EnumerateFileSystemEntries(_tempDir).Should().BeEmpty();
        RemotingLog.Numbered(log, 2).Should().Be(Path.Join(_tempDir, "agent.2"));
    }

    [Fact]
    public void Rotation_without_a_log_does_nothing() =>
        ((Action)(() => RemotingLog.Rotate(Path.Join(_tempDir, "none.log"), 3))).Should().NotThrow();

    [Fact]
    public void Rotation_drops_backups_beyond_a_lowered_retained_count()
    {
        var log = Path.Join(_tempDir, "remoting.log");
        foreach (var name in new[] { "remoting.log", "remoting.1.log", "remoting.2.log", "remoting.3.log" })
        {
            File.WriteAllText(Path.Join(_tempDir, name), name);
        }

        RemotingLog.Rotate(log, retained: 2);

        File.ReadAllText(Path.Join(_tempDir, "remoting.1.log")).Should().Be("remoting.log");
        File.Exists(Path.Join(_tempDir, "remoting.2.log")).Should().BeFalse();
        File.Exists(Path.Join(_tempDir, "remoting.3.log")).Should().BeFalse();
    }

    [Fact]
    public void Retaining_one_drops_every_earlier_backup()
    {
        var log = Path.Join(_tempDir, "remoting.log");
        foreach (var name in new[] { "remoting.log", "remoting.1.log", "remoting.2.log" })
        {
            File.WriteAllText(Path.Join(_tempDir, name), name);
        }

        RemotingLog.Rotate(log, retained: 1);

        Directory.EnumerateFileSystemEntries(_tempDir).Should().BeEmpty();
    }

    [Fact]
    public void A_remoting_log_path_that_is_also_an_input_is_named()
    {
        var config = Path.Join(_tempDir, "logging.properties");
        (string, string?)[] inputs = [("the secret", Path.Join(_tempDir, ".agent-secret")), ("Remoting:LoggingConfig", config), ("none", null)];

        RemotingLog.InputClash(Path.Join(_tempDir, "sub", "..", "LOGGING.properties"), inputs).Should().Be("Remoting:LoggingConfig");
        RemotingLog.InputClash(Path.Join(_tempDir, "remoting.log"), inputs).Should().BeNull();
        RemotingLog.InputClash(_tempDir + "\\logging.properties", inputs).Should().Be("Remoting:LoggingConfig",
            "either separator names the same file");
    }

    [Fact]
    public void The_remoting_log_folder_is_created_when_missing()
    {
        var log = Path.Join(_tempDir, "logs", "agent", "remoting.log");

        RemotingLog.PrepareFolder(log, _tempDir).Should().BeNull();

        Directory.Exists(Path.Join(_tempDir, "logs", "agent")).Should().BeTrue();
    }

    [Fact]
    public void A_remoting_log_directly_in_the_data_folder_needs_no_folder()
    {
        RemotingLog.PrepareFolder(Path.Join(_tempDir, "remoting.log"), _tempDir).Should().BeNull();
    }

    [Theory]
    [InlineData("logs")]
    [InlineData("logs/agent")]
    public void A_link_on_the_way_to_the_remoting_log_is_refused_and_not_written_through(string linked)
    {
        // Remoting opens the log as the service account and rotation moves and deletes beside it: a junction on the
        // way would send both somewhere else.
        var outside = Directory.CreateDirectory(Path.Join(_tempDir, "outside")).FullName;
        var data = Directory.CreateDirectory(Path.Join(_tempDir, "data")).FullName;
        var link = Path.Join(data, linked);
        Directory.CreateDirectory(Path.GetDirectoryName(link)!);
        try
        {
            Directory.CreateSymbolicLink(link, outside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        var problem = RemotingLog.PrepareFolder(Path.Join(data, "logs", "agent", "remoting.log"), data);

        problem.Should().Contain(ConfigKeys.Remoting.LogFilePath).And.Contain("link");
        Directory.EnumerateFileSystemEntries(outside).Should().BeEmpty();
    }

    [Fact]
    public void A_linked_log_folder_outside_the_data_folder_is_refused()
    {
        var outside = Directory.CreateDirectory(Path.Join(_tempDir, "outside")).FullName;
        var link = Path.Join(_tempDir, "logs");
        try
        {
            Directory.CreateSymbolicLink(link, outside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return; // Windows needs Developer Mode or the privilege to create a symbolic link
        }

        RemotingLog.PrepareFolder(Path.Join(link, "remoting.log"), Path.Join(_tempDir, "data"))
            .Should().Contain("link");
    }

    [Fact]
    public void An_existing_remoting_log_folder_another_user_owns_is_refused()
    {
        // Its owner could rearrange the folder under the log remoting opens, and rotation moves and deletes, as
        // the service account.
        var folder = Directory.CreateDirectory(Path.Join(_tempDir, "shared-logs")).FullName;
        if (!ForeignOwner.TryGiveToUsers(folder))
        {
            return; // handing ownership to another principal needs elevation
        }

        RemotingLog.PrepareFolder(Path.Join(folder, "remoting.log"), Path.Join(_tempDir, "data")).Should()
            .Contain(ConfigKeys.Remoting.LogFilePath).And.Contain("not owned by").And.Contain(folder);
    }

    [Fact]
    public void A_remoting_log_folder_the_service_creates_is_restricted_to_it()
    {
        if (!OperatingSystem.IsWindows())
        {
            return; // the DACL is a Windows operation
        }

        var created = Path.Join(_tempDir, "logs");
        RemotingLog.PrepareFolder(Path.Join(created, "agent", "remoting.log"), _tempDir).Should().BeNull();

        new DirectoryInfo(created).GetAccessControl().AreAccessRulesProtected.Should()
            .BeTrue("the topmost folder the service creates no longer inherits who may add entries to it");
    }

    [Theory]
    [InlineData("remoting.1.log", true)]
    [InlineData("REMOTING.12.LOG", true)]
    [InlineData("remoting.0.log", false)]
    [InlineData("remoting.x.log", false)]
    [InlineData("remoting..log", false)]
    [InlineData("remoting.1.txt", false)]
    [InlineData("sub/remoting.1.log", false)]
    public void An_input_named_like_a_rotated_backup_of_the_log_clashes(string input, bool clashes)
    {
        (string, string?)[] inputs = [("CaCertificate", Path.Join(_tempDir, input))];

        RemotingLog.InputClash(Path.Join(_tempDir, "remoting.log"), inputs)
            .Should().Be(clashes ? "CaCertificate" : null);
    }

    [Fact]
    public void An_input_named_like_a_rotated_backup_of_an_extensionless_log_clashes() =>
        RemotingLog.InputClash(Path.Join(_tempDir, "agent"), [("x", Path.Join(_tempDir, "agent.3"))]).Should().Be("x");

    [Theory]
    [InlineData("agent.log", true)]
    [InlineData("AGENT.CLEF", true)]
    [InlineData("agent_001.log", true)]
    [InlineData("agent_0042.clef", true)]
    [InlineData("agent_01.log", false)]
    [InlineData("agent_abc.log", false)]
    [InlineData("agent.1.log", false)]
    [InlineData("agentx.log", false)]
    [InlineData("remoting.log", false)]
    [InlineData("logs/agent.log", false)]
    public void The_services_own_log_files_and_their_rolled_copies_are_recognised(string name, bool isServiceLog) =>
        RemotingLog.IsServiceLog(Path.Join(_tempDir, name), _tempDir).Should().Be(isServiceLog);

    [Fact]
    public void A_log_inside_a_managed_folder_at_any_depth_clashes_with_it()
    {
        (string, string?)[] folders = [("the agent.jar cache folder", Path.Join(_tempDir, "agent")), ("unset", null)];

        RemotingLog.FolderClash(Path.Join(_tempDir, "AGENT", "remoting.log"), folders).Should().Be("the agent.jar cache folder");
        RemotingLog.FolderClash(Path.Join(_tempDir, "agent", "logs", "remoting.log"), folders).Should().Be("the agent.jar cache folder");
        RemotingLog.FolderClash(Path.Join(_tempDir, "agent.log"), folders).Should().BeNull("a sibling named like the folder is outside it");
        RemotingLog.FolderClash(Path.Join(_tempDir, "agents", "remoting.log"), folders).Should().BeNull();
    }

    // ─── Argument-file charset ───────────────────────────────────────────────

    [Theory]
    [InlineData(18, null, true)]
    [InlineData(21, "", true)]
    [InlineData(17, null, false)]
    [InlineData(null, null, false)]
    [InlineData(17, "UTF-8", true)]
    [InlineData(11, " utf8 ", true)]
    [InlineData(21, "windows-1252", false)]
    public void Argument_files_are_read_as_UTF8_only_when_the_JVM_defaults_to_it(int? javaMajor, string? encoding, bool expected) =>
        AgentConnectionOptions.ArgumentFilesReadAsUtf8(javaMajor, encoding).Should().Be(expected);

    [Fact]
    public void Non_ASCII_secrets_are_refused_where_the_JVM_would_misread_them()
    {
        (string, string?)[] values = [("HttpAuth:Username", "agent"), ("HttpAuth:Password", "p\u00e4ss")];

        AgentConnectionOptions.ArgumentFileCharsetProblem(17, [], null, values).Should().Contain("HttpAuth:Password");
        AgentConnectionOptions.ArgumentFileCharsetProblem(17, [], "UTF-8", values).Should().BeNull();
        AgentConnectionOptions.ArgumentFileCharsetProblem(21, [], null, values).Should().BeNull();
        AgentConnectionOptions.ArgumentFileCharsetProblem(17, [], null, [("HttpAuth:Password", "ascii"), ("x", null)]).Should().BeNull();
    }

    [Fact]
    public void A_file_encoding_in_the_JVM_arguments_overrides_Agent_Encoding_for_the_charset_check()
    {
        (string, string?)[] values = [("HttpAuth:Password", "p\u00e4ss")];

        AgentConnectionOptions.ArgumentFileCharsetProblem(17, ["-Xmx1g", "-Dfile.encoding=UTF-8"], "windows-1252", values).Should().BeNull();
        AgentConnectionOptions.ArgumentFileCharsetProblem(21, ["-Dfile.encoding=COMPAT"], "UTF-8", values)
            .Should().Contain("Jvm:Arguments").And.Contain("COMPAT");
        AgentConnectionOptions.ArgumentFileCharsetProblem(17, ["-Dfile.encoding=UTF-8", "-Dfile.encoding=Cp1252"], null, values)
            .Should().Contain("Cp1252");
        AgentConnectionOptions.ArgumentFileCharsetProblem(17, ["-Dfile.encodingX=UTF-8"], null, values).Should().Contain("Jvm:Encoding");
    }

    [Theory]
    [InlineData(new string[0], "UTF-8", "UTF-8", "Jvm:Encoding")]
    [InlineData(new[] { "-Dfile.encoding=Cp1252" }, "UTF-8", "Cp1252", "Jvm:Arguments")]
    [InlineData(new[] { "-Dfile.encoding" }, "UTF-8", "", "Jvm:Arguments")]
    public void The_effective_encoding_prefers_the_JVM_arguments(string[] jvm, string? encoding, string expected, string setting) =>
        AgentConnectionOptions.EffectiveEncoding(jvm, encoding).Should().Be((expected, setting));

    // ─── Job limits ──────────────────────────────────────────────────────────

    [Theory]
    [InlineData(0, true)]
    [InlineData(63, false)]
    [InlineData(64, true)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb, true)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb + 1, false)]
    [InlineData(-1, false)]
    public void Memory_limit_range(int value, bool valid) =>
        AgentJobLimits.IsValidMemoryLimit(value, AgentJobLimits.MaxMemoryLimitMbFor(pointerSize: 8)).Should().Be(valid);

    [Theory]
    [InlineData(64, true)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb32Bit, true)]
    [InlineData(4096, false)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb, false)]
    public void A_32_bit_service_refuses_a_memory_limit_of_4_GiB_or_more(int value, bool valid) =>
        AgentJobLimits.IsValidMemoryLimit(value, AgentJobLimits.MaxMemoryLimitMbFor(pointerSize: 4)).Should().Be(valid);

    [Fact]
    public void This_process_validates_against_its_own_pointer_size()
    {
        AgentJobLimits.EffectiveMaxMemoryLimitMb.Should().Be(AgentJobLimits.MaxMemoryLimitMbFor(IntPtr.Size));
        AgentJobLimits.IsValidMemoryLimit(AgentJobLimits.EffectiveMaxMemoryLimitMb).Should().BeTrue();
        AgentJobLimits.IsValidMemoryLimit(AgentJobLimits.EffectiveMaxMemoryLimitMb + 1).Should().BeFalse();
    }

    [Fact]
    public void The_32_bit_range_names_why_it_stops_short_of_4_GiB()
    {
        AgentJobLimits.MemoryLimitRange(AgentJobLimits.MaxMemoryLimitMb32Bit).Should().Contain("4095").And.Contain("32-bit");
        AgentJobLimits.MemoryLimitRange(AgentJobLimits.MaxMemoryLimitMb).Should().NotContain("32-bit");
    }

    [Theory]
    [InlineData(4095, 4095UL * 1024 * 1024)]
    [InlineData(4096, uint.MaxValue)]
    [InlineData(AgentJobLimits.MaxMemoryLimitMb, uint.MaxValue)]
    public void A_32_bit_job_memory_cap_saturates_instead_of_wrapping_to_zero(int mb, ulong expected) =>
        ((ulong)AgentJobObject.JobMemoryLimitBytes(mb, uint.MaxValue)).Should().Be(expected);

    [Fact]
    public void A_64_bit_job_memory_cap_is_the_exact_byte_count()
    {
        if (IntPtr.Size != 8)
        {
            return; // the cast to a pointer-sized value is what is being tested
        }

        ((ulong)AgentJobObject.JobMemoryLimitBytes(AgentJobLimits.MaxMemoryLimitMb, ulong.MaxValue))
            .Should().Be((ulong)AgentJobLimits.MaxMemoryLimitMb * 1024 * 1024);
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, true)]
    [InlineData(100, true)]
    [InlineData(101, false)]
    [InlineData(-1, false)]
    public void Cpu_rate_range(int value, bool valid) => AgentJobLimits.IsValidCpuRate(value).Should().Be(valid);

    [Fact]
    public void Limits_come_from_the_agent_settings_and_default_to_none()
    {
        AgentJobLimits.From(new ServiceSettings()).Should().Be(AgentJobLimits.None);
        AgentJobLimits.None.Any.Should().BeFalse();

        var limits = AgentJobLimits.From(new ServiceSettings
            { Limits = { Priority = AgentPriority.Idle, MemoryMb = 1024, CpuPercent = 50 } });
        limits.Should().Be(new AgentJobLimits(AgentPriority.Idle, 1024, 50));
        limits.Any.Should().BeTrue();
        new AgentJobLimits(AgentPriority.BelowNormal, 0, 0).Any.Should().BeTrue();
    }

    [Fact]
    public void A_refused_priority_does_not_cost_the_memory_cap()
    {
        var calls = new List<AgentJobLimits>();
        var applied = AgentJobObject.ApplyExtendedLimits(new AgentJobLimits(AgentPriority.Idle, 1024, 0), set =>
        {
            calls.Add(set);
            return set.Priority == AgentPriority.Idle ? "Access is denied." : null;
        }, out var error, out var limitError);

        applied.Should().BeTrue();
        error.Should().BeNull();
        limitError.Should().Be($"{ConfigKeys.Limits.PriorityPath} not applied: Access is denied.");
        calls.Should().Equal(
            AgentJobLimits.None,
            new AgentJobLimits(AgentPriority.Idle, 0, 0),
            AgentJobLimits.None, // the accepted set again after the refusal
            new AgentJobLimits(AgentPriority.Normal, 1024, 0));
    }

    [Fact]
    public void A_refused_memory_cap_keeps_the_priority_and_each_refusal_is_named()
    {
        var calls = new List<AgentJobLimits>();
        AgentJobObject.ApplyExtendedLimits(new AgentJobLimits(AgentPriority.BelowNormal, 2048, 0), set =>
        {
            calls.Add(set);
            return set.MemoryLimitMb > 0 ? "The parameter is incorrect." : null;
        }, out _, out var limitError).Should().BeTrue();

        limitError.Should().Be($"{ConfigKeys.Limits.MemoryMbPath} not applied: The parameter is incorrect.");
        calls[^1].Should().Be(new AgentJobLimits(AgentPriority.BelowNormal, 0, 0), "the accepted priority is what the job keeps");

        AgentJobObject.ApplyExtendedLimits(new AgentJobLimits(AgentPriority.Idle, 2048, 0),
                set => set == AgentJobLimits.None ? null : "no", out _, out var both).Should().BeTrue();
        both.Should().Contain(ConfigKeys.Limits.PriorityPath).And.Contain(ConfigKeys.Limits.MemoryMbPath);
    }

    [Fact]
    public void Both_limits_accepted_end_in_one_set_and_a_refused_breakaway_flag_is_fatal()
    {
        var calls = new List<AgentJobLimits>();
        AgentJobObject.ApplyExtendedLimits(new AgentJobLimits(AgentPriority.Idle, 512, 30), set =>
        {
            calls.Add(set);
            return null;
        }, out _, out var limitError).Should().BeTrue();
        limitError.Should().BeNull();
        calls[^1].Should().Be(new AgentJobLimits(AgentPriority.Idle, 512, 0), "the CPU rate is set through its own class");

        AgentJobObject.ApplyExtendedLimits(AgentJobLimits.None, _ => "Access is denied.", out var error, out _)
            .Should().BeFalse();
        error.Should().Be("Access is denied.");
    }

    [Fact]
    public void A_peak_near_the_cap_counts_as_reaching_it()
    {
        var limits = new AgentJobLimits(AgentPriority.Normal, 100, 0);
        limits.ReachedMemoryLimit(100L * 1024 * 1024).Should().BeTrue();
        limits.ReachedMemoryLimit(96L * 1024 * 1024).Should().BeTrue();
        limits.ReachedMemoryLimit(90L * 1024 * 1024).Should().BeFalse();
        AgentJobLimits.None.ReachedMemoryLimit(long.MaxValue).Should().BeFalse();
    }

    // ─── Remoting system properties ──────────────────────────────────────────

    [Fact]
    public void Default_remoting_settings_emit_no_property() =>
        AgentRemotingProperties.Options(new RemotingSettings()).Should().BeEmpty();

    [Fact]
    public void Each_changed_setting_emits_its_property()
    {
        var options = AgentRemotingProperties.Options(new RemotingSettings
            { SocketTimeout = Duration.FromSeconds(60), FailOnSocketTimeout = true, DisableNioChannelHub = true }).ToList();

        options.Should().Equal(
            (ConfigKeys.Remoting.SocketTimeoutPath, "-Dhudson.remoting.Engine.socketTimeout=60000"),
            (ConfigKeys.Remoting.FailOnSocketTimeoutPath,
                "-Dhudson.remoting.SynchronousCommandTransport.failOnSocketTimeoutInReader=true"),
            (ConfigKeys.Remoting.DisableNioChannelHubPath, "-Dorg.jenkinsci.remoting.nio.NioChannelHub.disabled=true"));
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    public void A_socket_timeout_must_be_positive(long ms, bool valid) =>
        AgentRemotingProperties.IsValidSocketTimeout(Duration.FromMilliseconds(ms)).Should().Be(valid);
}
