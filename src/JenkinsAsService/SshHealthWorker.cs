// Copyright (c) 2024 All rights reserved

using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace JenkinsAsService;

/// <summary>
/// The service in <c>Connection:Mode = Ssh</c> (issue #113), in place of <see cref="JenkinsAgentWorker"/>. The
/// controller connects to OpenSSH Server and starts the agent in its own SSH session, so there is no
/// <c>agent.jar</c> to download, launch or supervise. What is left is to say, in the service log and the Application
/// event log, when this machine cannot be used as an SSH agent: <c>sshd</c> not installed or not running, or no
/// <c>java.exe</c> under <c>Agent:JavaPath</c> (else <c>JAVA_HOME</c>). Each is checked at start and every
/// <see cref="CheckInterval"/>, and logged when it changes, never once per pass.
/// <para>
/// Neither problem stops the service. A failed stop would only have SCM restart it into the same answer, and the
/// controller retries the SSH launch on its own; the service stays up as the place the problem is reported. A
/// configuration the validator refuses still stops it with the failure exit code, as in Inbound mode.
/// </para>
/// </summary>
internal sealed class SshHealthWorker : BackgroundService
{
    /// <summary>How often <c>sshd</c> and Java are checked.</summary>
    internal static readonly TimeSpan DefaultCheckInterval = TimeSpan.FromMinutes(1);

    private readonly ILogger<SshHealthWorker> _logger;
    private readonly ServiceSettings _settings;
    private readonly ISshServerProbe _probe;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ServiceExitStatus _exitStatus;
    private readonly Func<string?> _javaHome;

    private SshServerState? _lastSshd;
    private string? _lastJava;
    private bool _javaChecked;

    public SshHealthWorker(
        ILogger<SshHealthWorker> logger,
        IOptions<ServiceSettings> settings,
        ISshServerProbe probe,
        IHostApplicationLifetime lifetime,
        ServiceExitStatus exitStatus)
        : this(logger, settings, probe, lifetime, exitStatus, DefaultCheckInterval,
            () => Environment.GetEnvironmentVariable("JAVA_HOME"))
    {
    }

    internal SshHealthWorker(
        ILogger<SshHealthWorker> logger,
        IOptions<ServiceSettings> settings,
        ISshServerProbe probe,
        IHostApplicationLifetime lifetime,
        ServiceExitStatus exitStatus,
        TimeSpan checkInterval,
        Func<string?> javaHome)
    {
        _logger = logger;
        _settings = settings.Value;
        _probe = probe;
        _lifetime = lifetime;
        _exitStatus = exitStatus;
        CheckInterval = checkInterval;
        _javaHome = javaHome;
    }

    internal TimeSpan CheckInterval { get; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_exitStatus.Failed)
        {
            // Program's pre-flight refused the configuration and logged why (see JenkinsAgentWorker.ExecuteAsync).
            _lifetime.StopApplication();
            return;
        }

        _logger.LogInformation(
            "{Key} = Ssh: the controller starts the agent over SSH. This service starts no agent; it checks the " +
            "OpenSSH Server service ({Service}) and Java every {Seconds} s and logs when either changes.",
            ConfigKeys.Connection.ModePath, WindowsSshServerProbe.ServiceName, (int)CheckInterval.TotalSeconds);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                CheckOnce();
                await Task.Delay(CheckInterval, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown.
        }
    }

    /// <summary>One pass: probe both, log what changed since the last pass.</summary>
    internal void CheckOnce()
    {
        var sshd = ProbeSshd();
        if (sshd != _lastSshd)
        {
            LogSshd(sshd);
            _lastSshd = sshd;
        }

        var (problem, java) = CheckJava();
        var state = problem ?? java!.Describe();
        if (!_javaChecked || !string.Equals(state, _lastJava, StringComparison.Ordinal))
        {
            if (problem is null)
            {
                _logger.LogInformation("Java for SSH-launched agents: {Java}", state);
            }
            else
            {
                _logger.LogWarning("{Problem} The controller's SSH launch will fail unless its node configuration " +
                                   "names a JDK on this machine.", problem);
            }
        }

        _lastJava = state;
        _javaChecked = true;
    }

    // (null, info) when java.exe is found, else what is wrong. A configured path that only resolved through JAVA_HOME
    // is a problem too: it names the JDK the controller's node is set to use. With no path configured, JAVA_HOME is
    // the answer: it is a machine variable, and the controller's SSH session finds Java through it as well.
    private (string? Problem, JavaRuntimeInfo? Java) CheckJava()
    {
        try
        {
            var javaHome = _javaHome();
            var exe = JavaPathResolver.Resolve(_settings.Agent.JavaPath, javaHome);
            var info = JavaRuntimeInfo.Read(exe, JavaPathResolver.SourceOf(_settings.Agent.JavaPath, javaHome, exe));
            return JavaPathResolver.FellBackFrom(_settings.Agent.JavaPath, exe)
                ? ($"{ConfigKeys.Agent.JavaPathPath} has no java.exe (found {info.Describe()}).", info)
                : (null, info);
        }
        catch (InvalidOperationException ex)
        {
            return (ex.Message, null);
        }
        catch (Exception ex)
        {
            // An I/O or access error reading the Java home: reported, and checked again next pass. The worker keeps
            // running; an unhandled exception would stop the service with no recovery.
            return ($"Java could not be checked ({ex.GetType().Name}: {ex.Message}).", null);
        }
    }

    // A probe that throws reports Unknown rather than ending the worker.
    private SshServerState ProbeSshd()
    {
        try
        {
            return _probe.Probe();
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Probing {Service} failed.", WindowsSshServerProbe.ServiceName);
            return SshServerState.Unknown;
        }
    }

    private void LogSshd(SshServerState state)
    {
        switch (state)
        {
            case SshServerState.Running:
                _logger.LogInformation("OpenSSH Server ({Service}) is running.", WindowsSshServerProbe.ServiceName);
                break;
            case SshServerState.NotRunning:
                _logger.LogWarning(
                    "OpenSSH Server ({Service}) is not running: the controller cannot connect. Start it, and set its " +
                    "startup type to Automatic.", WindowsSshServerProbe.ServiceName);
                break;
            case SshServerState.NotInstalled:
                _logger.LogWarning(
                    "OpenSSH Server is not installed ({Service} service not found): the controller cannot connect. " +
                    "Add the Windows capability OpenSSH.Server.", WindowsSshServerProbe.ServiceName);
                break;
            default:
                _logger.LogWarning("The state of OpenSSH Server ({Service}) could not be read.",
                    WindowsSshServerProbe.ServiceName);
                break;
        }
    }
}
