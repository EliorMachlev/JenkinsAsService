// Copyright (c) 2024 All rights reserved

using System.Diagnostics;
using System.Net;
using Microsoft.Extensions.Logging.Abstractions;

namespace JenkinsAsService;

/// <summary>Which written value a verification step is about, so a caller can re-ask for exactly that one.</summary>
internal enum VerifiedValue
{
    Url,
    JavaPath
}

/// <summary>A failed check: the value it was about and the complete message for the operator.</summary>
/// <param name="Value">The value the check was about.</param>
/// <param name="Message">The complete message for the operator.</param>
/// <param name="Skippable">
/// False for a failure that needs no network and that skipping must not excuse: a URL the service itself would
/// refuse at start (not absolute, no explicit port, credentials in it, no host). Skipping those would only move
/// the failure to the service start, or write credentials in clear text.
/// </param>
internal sealed record VerificationFailure(VerifiedValue Value, string Message, bool Skippable = true);

/// <summary>
/// Checks the values <c>update-secret</c> is about to write, before it writes them, so a mistyped URL or Java
/// path fails the command (and, as a deferred custom action, the install) instead of the service at its next
/// start. Three checks, all on by default and all skipped together by <c>--skip-verification-steps</c>:
/// <list type="number">
/// <item>the URL obeys <see cref="ControllerUrl"/> - the very rule <see cref="ServiceSettingsValidator"/>
/// applies at startup;</item>
/// <item>the controller answers a TCP connect at the URL's host and port - or, when <c>Connection:Proxy</c>
/// routes the download through a proxy, that proxy does (<see cref="ProxyResolver.ReachabilityTarget"/>, the
/// service's own choice) - through the same <see cref="IConnectivityChecker"/> the service's bring-up uses;</item>
/// <item>an explicitly given Java path contains <c>java.exe</c>, through <see cref="JavaPathResolver"/> with
/// no <c>JAVA_HOME</c> fallback - a path that only "works" because JAVA_HOME happens to be set is not the path
/// the operator meant. An unset Java path is not checked: it is resolved from JAVA_HOME at runtime.</item>
/// </list>
/// <para>
/// Messages name the option, the reason and the value. A URL or a path is not a secret; the URL's userinfo
/// (<c>user:pass@</c>) is, and is stripped with <see cref="ControllerUrl.WithoutUserInfo"/>. Nothing here ever
/// sees the agent secret.
/// </para>
/// </summary>
internal sealed class UpdateSecretVerifier
{
    /// <summary>
    /// How long the reachability check waits for the TCP connect. Longer than the service's own 2 s probe on
    /// purpose: this runs once, at install time, where a slow first connect should not fail the install.
    /// </summary>
    internal const int DefaultReachabilityTimeoutMs = 5_000;

    /// <summary>The option that turns every check off, in the form the messages tell the operator to use.</summary>
    internal const string SkipOptionHint = "--svs (--skip-verification-steps)";

    private const string JavaExe = "java.exe";
    private const string JavaBinFolder = "bin";

    private readonly IConnectivityChecker _checker;
    private readonly int _timeoutMs;
    private readonly Action<string> _recordFailure;

    /// <param name="checker">The TCP check. Tests pass a loopback-only one; production the service's own.</param>
    /// <param name="timeoutMs">The reachability timeout.</param>
    /// <param name="recordFailure">
    /// Where a failure is recorded besides stderr. An EXE custom action's console output never reaches the MSI
    /// log, so for a silent install this is the only place the reason survives; production writes it to the
    /// Application event log. Null records nothing.
    /// </param>
    internal UpdateSecretVerifier(IConnectivityChecker checker, int timeoutMs, Action<string>? recordFailure = null)
    {
        _checker = checker;
        _timeoutMs = timeoutMs;
        _recordFailure = recordFailure ?? (_ => { });
    }

    /// <summary>The production verifier: the service's TCP checker, a 5 s timeout, failures to the event log.</summary>
    internal static UpdateSecretVerifier CreateDefault() =>
        new(new TcpConnectivityChecker(NullLogger<TcpConnectivityChecker>.Instance),
            DefaultReachabilityTimeoutMs, WriteToEventLog);

    /// <summary>Records a failure through the sink given at construction (in addition to the caller's stderr).</summary>
    internal void Record(VerificationFailure failure) => _recordFailure(failure.Message);

    /// <summary>Records a refusal that is not one of the three checks (e.g. a proxy-credential rule) the same way.</summary>
    internal void Record(string message) => _recordFailure(message);

    /// <summary>
    /// Runs every applicable check and returns the failures, in option order: the URL when
    /// <paramref name="url"/> is non-blank, the Java path when <paramref name="javaPath"/> is. Blank means
    /// "not being written", which is not this class's concern - the required-field checks own that.
    /// </summary>
    /// <param name="route">The proxy the download will use (<see cref="ProxyResolver.ForReachability"/>); null is direct.</param>
    internal IReadOnlyList<VerificationFailure> Verify(string? url, string? javaPath,
        bool skipReachability = false, bool skipJavaCheck = false, IWebProxy? route = null)
    {
        var failures = new List<VerificationFailure>(2);
        if (!string.IsNullOrWhiteSpace(url) && VerifyUrl(url, skipReachability, route) is { } urlFailure)
        {
            failures.Add(urlFailure);
        }

        if (!skipJavaCheck && !string.IsNullOrWhiteSpace(javaPath) && VerifyJavaPath(javaPath) is { } javaFailure)
        {
            failures.Add(javaFailure);
        }

        return failures;
    }

    /// <summary>
    /// Checks 1 and 2: the URL obeys the startup rule, then answers a TCP connect. Null when both pass.
    /// <paramref name="skipReachability"/> drops only the TCP connect: the format rule needs no network and is
    /// never skipped. With a <paramref name="route"/> that sends the controller through a proxy, the proxy is what
    /// must answer: a controller reached only through it may not accept a direct connection at all.
    /// </summary>
    internal VerificationFailure? VerifyUrl(string url, bool skipReachability = false, IWebProxy? route = null)
    {
        var shown = ControllerUrl.WithoutUserInfo(url);
        var problem = ControllerUrl.Check(url);
        if (problem != ControllerUrl.Problem.None)
        {
            return new VerificationFailure(VerifiedValue.Url,
                $"--url: '{shown}' {ControllerUrl.Describe(problem)}. Example: {ControllerUrl.Example}",
                Skippable: false);
        }

        var uri = new Uri(url);
        if (string.IsNullOrEmpty(uri.Host))
        {
            return new VerificationFailure(VerifiedValue.Url,
                $"--url: '{shown}' names no host to connect to. Example: {ControllerUrl.Example}",
                Skippable: false);
        }

        if (skipReachability)
        {
            return null;
        }

        var (host, port, viaProxy) = ProxyResolver.ReachabilityTarget(uri, route);
        try
        {
            // Synchronous on purpose: this is a one-shot CLI with no synchronization context to deadlock.
            _checker.Check(host, port, _timeoutMs, CancellationToken.None).GetAwaiter().GetResult();
            return null;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.Sockets.SocketException
                                       or ArgumentException or OperationCanceledException)
        {
            // TcpConnectivityChecker's own message names the host and port (never the userinfo) and the reason.
            var what = viaProxy
                ? $"the proxy {host}:{port} that {ConfigKeys.Connection.ProxyPath} reaches the controller at '{shown}' through"
                : $"the controller at '{shown}'";
            var how = viaProxy ? "" : $", made directly because {ConfigKeys.Connection.ProxyPath} routes this host through no proxy";
            return new VerificationFailure(VerifiedValue.Url,
                $"--url: {what} is not reachable ({ex.Message}). This is a TCP connect with a "
                + $"{_timeoutMs} ms timeout{how}; at install time it runs as SYSTEM, and the controller or proxy may "
                + $"simply be down for maintenance. If the URL is right, use {SkipOptionHint} to write it without "
                + "this check.");
        }
    }

    /// <summary>Check 3: <c>java.exe</c> is in the given folder. Null when it is.</summary>
    internal static VerificationFailure? VerifyJavaPath(string javaPath)
    {
        try
        {
            // javaHome: null - the explicitly given path is what is being written, so it alone must hold java.exe.
            JavaPathResolver.Resolve(javaPath, javaHome: null);
            return null;
        }
        catch (InvalidOperationException)
        {
            // Agent:JavaPath is the folder that CONTAINS java.exe. A JDK root (what JAVA_HOME holds) is the
            // common mistake, so say so when its bin folder would have been right.
            var bin = Path.Join(javaPath, JavaBinFolder);
            var hint = File.Exists(Path.Join(bin, JavaExe))
                ? $" It is in '{bin}': give that folder."
                : " Give the folder that contains java.exe (a JDK's bin folder).";
            return new VerificationFailure(VerifiedValue.JavaPath,
                $"--java-path: java.exe was not found in '{javaPath}'.{hint}");
        }
    }

    // Best effort: the source is created by EventLogSourceInstaller.Ensure, which the silent path calls first
    // while it still runs elevated. Not being able to log must never change the command's outcome.
    private static void WriteToEventLog(string message)
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            if (EventLog.SourceExists(EventLogSourceInstaller.DefaultSource))
            {
                EventLog.WriteEntry(EventLogSourceInstaller.DefaultSource,
                    $"update-secret verification failed; nothing was written. {message}", EventLogEntryType.Error);
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or InvalidOperationException
                                       or System.ComponentModel.Win32Exception or UnauthorizedAccessException
                                       or ArgumentException)
        {
            // Not elevated, or the log is unavailable: stderr already has it.
        }
    }
}
