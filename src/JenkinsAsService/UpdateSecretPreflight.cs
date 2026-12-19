// Copyright (c) 2024 All rights reserved

using static JenkinsAsService.UpdateSecretOptions;

namespace JenkinsAsService;

/// <summary>
/// What <c>update-secret</c> checks before it writes (#166 D11): the URL and Java path it is about to write
/// (<see cref="UpdateSecretVerifier"/>), the route to the controller when the proxy changes, and the cross-field
/// rules judged against the config as the write will leave it. A failure writes nothing and is printed and
/// recorded, since an installer custom action's console output never reaches the MSI log.
/// </summary>
internal static class UpdateSecretPreflight
{
    // ─── Verification ────────────────────────────────────────────────────────

    /// <summary>
    /// The non-interactive verification gate: true when the write may go ahead. Checks only what is being
    /// written - a blank URL or Java path is not - and with --skip-verification-steps says what went unchecked
    /// instead. Every failure is printed (option, reason and value; see <see cref="UpdateSecretVerifier"/>)
    /// and also recorded through the verifier, because an EXE custom action's stderr never reaches the MSI log.
    /// </summary>
    internal static bool VerifyBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier, string? url, string? javaPath)
    {
        var options = VerifiedOptionNames(url, javaPath);
        if (options.Length == 0)
        {
            return true;
        }

        // --skip-verification-steps drops the reachability and java.exe checks, which depend on this machine
        // and this moment. The URL's format does not, so it is still enforced: skipping it would write a URL
        // the service refuses at start, or credentials in clear text.
        // --defer-reachability drops the TCP check alone: the URL is checked through the proxy by the merge
        // that writes it (VerifyRouteBeforeWrite), and the Java path is checked here as usual.
        var skipReachability = args.SkipVerification || args.DeferReachability;
        var failures = verifier.Verify(url, javaPath, skipReachability, args.SkipVerification,
            skipReachability || string.IsNullOrWhiteSpace(url) ? null : ReachabilityRoute(basePath, args));
        foreach (var failure in failures)
        {
            Console.Error.WriteLine($"Error: {failure.Message}");
            verifier.Record(failure);
        }

        if (failures.Count > 0)
        {
            Console.Error.WriteLine("Error: verification failed; nothing was written.");
            return false;
        }

        Console.WriteLine(args.SkipVerification ? SkippedMessage(options)
            : args.DeferReachability && !string.IsNullOrWhiteSpace(url) ? DeferredMessage(options)
            : $"Verified {options}.");
        return true;
    }

    // A merge that writes the proxy or its bypass list changes the route to the controller.
    internal static bool ChangesRoute(ParseState args) => args.Fields.Proxy is not null || args.Fields.ProxyBypass is not null;

    /// <summary>
    /// A merge that changes the route to the controller (--proxy / --proxy-bypass) and writes no --url checks
    /// the STORED Connection:Url through the new route: the URL is not new, but whether it can be reached is.
    /// This is where a fresh install's reachability check happens when it has a proxy (#112): WriteConfig
    /// writes the URL before WriteNetwork1 writes the proxy, so it passes --defer-reachability and this merge
    /// does the check. A --url on the same merge was already checked through the new route by
    /// <see cref="VerifyBeforeWrite"/>. Nothing stored, a stored URL that does not parse (the service's
    /// startup validation reports that), or --skip-verification-steps: nothing to check here.
    /// </summary>
    internal static bool VerifyRouteBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier)
    {
        if (!ChangesRoute(args) || args.SkipVerification || !string.IsNullOrWhiteSpace(args.Url))
        {
            return true;
        }

        var stored = InstalledConfig.TryReadJenkinsSection(basePath, _ => { })?[ConfigKeys.Connection.UrlPath];
        if (string.IsNullOrWhiteSpace(stored) || ControllerUrl.Check(stored) != ControllerUrl.Problem.None)
        {
            return true;
        }

        if (verifier.VerifyUrl(stored, route: ReachabilityRoute(basePath, args)) is not { } failure)
        {
            Console.WriteLine($"Verified {ConfigKeys.Connection.UrlPath} through the proxy route being written.");
            return true;
        }

        Console.Error.WriteLine($"Error: {failure.Message}");
        verifier.Record(failure);
        Console.Error.WriteLine($"Error: {ConfigKeys.Connection.UrlPath} is not reachable through the proxy route being written; nothing was written.");
        return false;
    }

    private static string DeferredMessage(string options) =>
        $"Verified {options}; the reachability check is deferred to the merge that writes the proxy ({DeferReachabilityOption}).";

    /// <summary>
    /// The proxy the service's download will use once this write is in place - the proxy and bypass list being
    /// written, else the ones already stored - so the reachability check probes what the service will probe
    /// (#112). A proxy value that does not parse is not this check's to report (the proxy check and the
    /// service's startup validation do): the probe then goes direct.
    /// </summary>
    internal static System.Net.IWebProxy? ReachabilityRoute(string basePath, ParseState args)
    {
        var existing = InstalledConfig.TryReadJenkinsSection(basePath, _ => { });
        var proxy = args.Fields.Proxy ?? existing?[ConfigKeys.Connection.ProxyPath];
        var bypass = args.Fields.ProxyBypass ?? existing?[ConfigKeys.Connection.ProxyBypassPath];
        try
        {
            return ProxyResolver.ForReachability(proxy, bypass);
        }
        catch (Exception ex) when (ex is InvalidOperationException or UriFormatException or ArgumentException)
        {
            return null;
        }
    }

    internal static string SkippedMessage(string options) =>
        "Verification skipped (--skip-verification-steps): the reachability and java.exe checks were not run for "
        + $"{options}; the URL's format is still enforced.";

    // "--url and --java-path", or whichever of them is being written; empty when neither is.
    internal static string VerifiedOptionNames(string? url, string? javaPath) =>
        string.Join(" and ", new[]
        {
            string.IsNullOrWhiteSpace(url) ? null : "--url",
            string.IsNullOrWhiteSpace(javaPath) ? null : "--java-path"
        }.OfType<string>());

    /// <summary>
    /// Refuses a write that would leave a value of the wrong type in the config (<see cref="ConfigValueTypes"/>):
    /// one already in the file that this write does not replace. A write used to replace such a value with its
    /// default without a word; it now keeps what is in the file, and this refuses the write instead, naming every such
    /// setting (never its value), so the install fails where the operator sees it rather than the service at start.
    /// Runs on every write, as an existing value is judged whatever is being written. A config file that cannot be
    /// read at all (not JSON, not an object; <see cref="SecretWriter.ConfigReadProblem"/>) is refused here first,
    /// before a --secret-file is consumed: the write used to replace it whole, stored secret and settings included.
    /// </summary>
    /// <param name="agentName">For an interactive full write: the agent name the operator entered, which
    /// <paramref name="args"/> holds only when <c>--agent-name</c> was given. Null = <c>args.AgentName</c>.</param>
    /// <param name="javaPath">The same for the Java path.</param>
    internal static bool CheckTypesBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier,
        bool fullWrite, string? agentName = null, string? javaPath = null)
    {
        if (SecretWriter.ConfigReadProblem(basePath) is { } readProblem)
        {
            EventLogSourceInstaller.Ensure(EventLogSourceInstaller.DefaultSource, EventLogSourceInstaller.DefaultLogName);
            Console.Error.WriteLine($"Error: {readProblem} Nothing was written.");
            verifier.Record(readProblem);
            return false;
        }

        // A value this run replaces (--agent-name, --java-path, --thumbprint, a merge's --url) is judged as replaced:
        // refusing a stored mistyped one would block the very run that repairs it.
        var problems = fullWrite
            ? SecretWriter.PreviewTypeProblems(basePath, args.Fields, fullWrite: true,
                new SecretWriter.FullWriteValues(agentName ?? args.AgentName, javaPath ?? args.JavaPath, args.Thumbprint))
            : SecretWriter.PreviewTypeProblems(basePath, MergeWriteFields(args), fullWrite: false);
        if (problems.Count == 0)
        {
            return true;
        }

        EventLogSourceInstaller.Ensure(EventLogSourceInstaller.DefaultSource, EventLogSourceInstaller.DefaultLogName);
        var configPath = SecretWriter.ConfigPath(basePath);
        foreach (var problem in problems)
        {
            var message = $"{problem.Message} Fix it in {configPath}, or supply it in this run.";
            Console.Error.WriteLine($"Error: {message} Nothing was written.");
            verifier.Record(message);
        }

        return false;
    }

    /// <summary>
    /// The cross-field rules a write can break, judged against the config as it will be after the write
    /// (<see cref="SecretWriter.PreviewSettings"/>: a full write or a merge, which differ in the defaults a
    /// brand-new config gets), so a combination the service or remoting refuses fails here, before anything is
    /// written, rather than at service start. Each rule runs only when a setting it judges is being written, so an
    /// unrelated run never fails on an existing config. A refusal is printed and recorded (event log).
    /// <list type="bullet">
    /// <item><description>The proxy credentials (<see cref="ProxyCredentialRules.CheckSettings"/>). A switch to the
    /// system proxy or <c>direct</c> clears the stored ones, so only values supplied in this run survive it.</description></item>
    /// <item><description>The tunnel against the method (<see cref="AgentRemotingOptions.TunnelConflict"/>), naming
    /// both settings.</description></item>
    /// <item><description>The connection (<see cref="AgentConnectionOptions.Conflict"/>), then a CA certificate
    /// against the trust store (<see cref="ServiceSettingsValidator.CaCertificateTrustConflict"/>).</description></item>
    /// </list>
    /// </summary>
    /// <param name="url">For an interactive full write: the URL the operator entered, which <paramref name="args"/>
    /// does not hold. A full write switching to Inbound with no URL yet skips the start-up validation (the caller
    /// reports the missing URL, or prompts for it and calls again with it).</param>
    /// <param name="agentName">For an interactive full write: the agent name the operator entered (or kept), which
    /// <paramref name="args"/> holds only when <c>--agent-name</c> was given. Null = <c>args.AgentName</c>.</param>
    internal static bool CheckCombinationsBeforeWrite(string basePath, ParseState args, UpdateSecretVerifier verifier,
        bool fullWrite, string? url = null, string? agentName = null)
    {
        // Switching to Inbound (#113) brings back every inbound rule an Ssh config was not held to, so all of them are
        // judged against the stored values; a merge must also find a URL and a secret (a full write requires both anyway).
        var activatesInbound = args.Fields.ConnectionMode == ConnectionMode.Inbound;
        var judgesProxy = activatesInbound || args.Fields.Proxy is not null || args.Fields.ProxyUsername is not null
                          || args.Fields.ProxyPassword is not null;
        var judgesTunnel = activatesInbound || args.Fields.Tunnel is not null || args.Fields.Method is not null;
        var judgesConnection = judgesTunnel || args.Fields.CaCertificate is not null || args.Fields.Direct is not null
                               || args.Fields.InstanceIdentity is not null || args.Fields.JnlpUrl is not null
                               || args.Fields.WebSocketHeaders is not null || args.Fields.HttpUsername is not null
                               || args.Fields.HttpPassword is not null || args.Fields.UseWindowsTrustStore is not null;
        var judgesArguments = activatesInbound || args.Fields.CustomArguments is not null;
        if (!judgesProxy && !judgesConnection && !judgesArguments)
        {
            return true;
        }

        var fields = fullWrite ? args.Fields : MergeWriteFields(args);
        var settings = SecretWriter.PreviewSettings(basePath, fields, fullWrite);
        var connection = settings.Connection;
        var problem =
            (activatesInbound ? InboundStartProblem(settings, args, fullWrite, url ?? args.Url, agentName ?? args.AgentName) : null)
            ?? (judgesProxy
                ? ProxyCredentialRules.CheckSettings(connection.Proxy, connection.ProxyUsername,
                    !string.IsNullOrWhiteSpace(connection.ProxyPassword))
                : null)
            ?? (judgesTunnel ? AgentRemotingOptions.TunnelConflict(connection.Tunnel, connection.Method) : null)
            ?? (judgesConnection
                ? AgentConnectionOptions.Conflict(connection)
                  ?? ServiceSettingsValidator.CaCertificateTrustConflict(connection.CaCertificate,
                      settings.Agent.UseWindowsTrustStore)
                : null)
            // The service refuses an unclosed quote or a malformed -workDir at start: not written in the first place.
            // Only the value written is judged (update-secret never writes Agent:JvmArguments), except on a switch to
            // Inbound: Ssh start never judged the stored JvmArguments, so Inbound start would be the first to refuse them.
            ?? (judgesArguments
                ? ServiceSettingsValidator.ArgumentsProblem(
                    activatesInbound ? settings.Agent.JvmArguments : null, settings.Agent.CustomArguments)
                : null);
        if (problem is null)
        {
            return true;
        }

        EventLogSourceInstaller.Ensure(EventLogSourceInstaller.DefaultSource, EventLogSourceInstaller.DefaultLogName);
        Console.Error.WriteLine($"Error: {problem} Nothing was written.");
        verifier.Record(problem);
        return false;
    }

    // A merge writes --url, --agent-name and --java-path too (parsed outside Fields), so a preview must see them:
    // the same fields RunMerge hands to MergeConfig.
    private static ConfigMergeFields MergeWriteFields(ParseState args) => args.Fields with
    {
        Url = string.IsNullOrWhiteSpace(args.Url) ? args.Fields.Url : args.Url,
        AgentName = string.IsNullOrWhiteSpace(args.AgentName) ? args.Fields.AgentName : args.AgentName,
        JavaPath = args.JavaPath ?? args.Fields.JavaPath
    };

    // A switch to Inbound must leave a config the service starts with: Ssh start skipped every inbound rule, so any
    // stored value (Agent:MaxHeap, Encoding, the certificate thumbprint, ...) may be one Inbound start refuses. The
    // whole start-up validation runs on the preview. A full write supplies the URL, secret, --thumbprint and --agent-name itself
    // (parsed outside Fields), so they stand in for the preview's here; the interactive flow passes the prompted URL and
    // agent name, which args lacks.
    private static string? InboundStartProblem(ServiceSettings settings, ParseState args, bool fullWrite, string? url,
        string? agentName)
    {
        if (!fullWrite && InboundRequirementProblem(settings) is { } missing)
        {
            return missing;
        }

        settings.Connection.Mode = ConnectionMode.Inbound;
        if (fullWrite)
        {
            // Not known yet: --silent reports the missing --url itself; the interactive prompt calls again with it.
            if (string.IsNullOrWhiteSpace(url))
            {
                return null;
            }

            // What the write itself will store, which the preview (built without the write parameters) lacks.
            settings.Connection.Url = url;
            settings.Secret.Value = "supplied";
            if (args.Thumbprint is not null)
            {
                settings.Connection.ControllerCertThumbprint = args.Thumbprint;
            }

            if (agentName is not null)
            {
                settings.Connection.AgentName = agentName;
            }
        }

        try
        {
            ServiceSettingsValidator.Validate(settings);
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    // The two settings Inbound requires and Ssh does not: an Ssh install may have neither.
    private static string? InboundRequirementProblem(ServiceSettings settings) =>
        string.IsNullOrWhiteSpace(settings.Connection.Url) || string.IsNullOrWhiteSpace(settings.Secret.Value)
            ? $"'{ConfigKeys.Connection.ModePath}' = Inbound needs '{ConfigKeys.Connection.UrlPath}' and " +
              $"'{ConfigKeys.Secret.ValuePath}'. Switch with a full write that gives --url and a secret, not --merge."
            : null;
}
