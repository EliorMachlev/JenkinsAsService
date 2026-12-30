// Copyright (c) 2024 All rights reserved

using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using JenkinsAsService;
using Microsoft.Extensions.Options;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using Serilog;
using Serilog.Events;
using Serilog.Formatting.Compact;

const string ConfigFileName = ConfigKeys.FileName;
const string ConfigSectionName = ConfigKeys.Section;
const string DataDirectoryKey = ConfigKeys.Folders.DataPath;
const string EdepKey = ConfigKeys.ExternalDllExeProtection;
const string ControllerCertThumbprintKey = ConfigKeys.ControllerCertThumbprint;
const string ProxyKey = ConfigKeys.Proxy.UrlPath;
const string ServiceName = ServiceLifecycle.ServiceName;
const string JarDownloaderClientName = HttpJarDownloader.ClientName;
const string EventLogSource = EventLogSourceInstaller.DefaultSource;
const string EventLogName = EventLogSourceInstaller.DefaultLogName;
const string TextLogFileName = DataPaths.TextLogFileName;
const string CompactLogFileName = DataPaths.CompactLogFileName;
const string JarFileName = AgentJar.FileName;
const long FileSizeLimitBytes = 10 * 1024 * 1024;
// The file sinks buffer (the agent's output is logged from its stdout/stderr reader threads, and an unbuffered sink
// flushes to the OS per event) and write out at this interval; Log.CloseAndFlushAsync writes the rest on exit, so
// only a process killed outright loses up to this much. Warnings and errors also reach the event log unbuffered.
const int LogFlushIntervalSeconds = 1;
const string TelemetrySectionName = ConfigKeys.TelemetrySection;
const string LogOutputTemplate =
    "{ProcessId} | {Timestamp:yyyy-MM-dd HH:mm:ss} | {Level} | {Message:lj}{NewLine}{Exception}";

// CLI mode — if args[0] is a known command, handle it and exit; otherwise fall through to service mode.
// IMPORTANT: this dispatch must stay before Serilog init — Environment.Exit skips the
// finally { Log.CloseAndFlushAsync() } block below, which is correct (no logger to flush).
if (CliCommands.TryResolve(args, out var command))
{
    Environment.Exit(command(args));
}

// Service mode
var basePath = AppContext.BaseDirectory;

// Read config early to determine log level. The same sources, in the same order, as the host (BuildHost): its
// environment variables and command line, then the file, which wins. Otherwise a mistyped Jenkins__... variable
// would pass the type check below and throw in the binder instead, before the service lifetime could report it.
// A file that cannot be read at all (not JSON, a key repeated, a format version this release does not read, a version 1
// secret mode naming none) must not end the process here, before the logger exists and with nothing logged: the start
// goes on without it, its reason is logged as below, and the start fails like any refused setting.
Exception? configFileError = null;
IConfigurationRoot bootConfig;
try
{
    bootConfig = BootConfiguration(args, basePath, readFile: true);
}
catch (InvalidDataException ex)
{
    configFileError = ex;
    bootConfig = BootConfiguration(args, basePath, readFile: false);
}

var jenkinsSection = bootConfig.GetSection(ConfigSectionName);
// Never throws: this runs before the logger and outside the try below, where an exception would end the process
// with nothing logged. An unusable value gets its default here only to build the logger; the start still fails.
var bootLogging = BootLoggingSettings.Read(jenkinsSection);

// Logs go to the writable data directory (separate from the read-only install folder), not next to
// the binary. Resolved here so the file sink points at the same place the worker writes its artifacts. A relative
// value is refused by validation once the host is built; until then the default folder is used, so that refusal is
// logged where an operator looks, rather than creating a folder under the working directory (System32 for a service).
var configuredDataDir = jenkinsSection[DataDirectoryKey];
var dataDir = DataPaths.ResolveDataDirectory(
    DataPaths.DataDirectoryProblem(configuredDataDir) is null ? configuredDataDir : null);

Log.Logger = BuildLogger(bootLogging.DebugMode, bootLogging.CompactLog, bootLogging.RetainedLogs, dataDir);

// A setting whose value is not of its type (a number that is not a number, ...) fails the start: logged here as an
// error, and its default bound in its place only so the host can be built and the failure reported as below.
var typeProblems = ConfigValueTypes.Check(bootConfig);
if (configFileError is not null)
{
    // The provider wraps the reason (FormatException: the parser's or the upgrade's message) in InvalidDataException.
    Log.Error("Invalid configuration: {Reason} Fix: {Path}",
        configFileError.InnerException?.Message ?? configFileError.Message, Path.Combine(basePath, ConfigFileName));
}

foreach (var problem in typeProblems)
{
    Log.Error("Invalid configuration: {Reason} Fix: {Path}", problem.Message, Path.Combine(basePath, ConfigFileName));
}

// A key no setting has (a misspelt Proxy:Ur1, in the file or a Jenkins__ variable) would otherwise be ignored and its
// setting left at the default without a word, so it fails the start too. Not when the file could not be read: only its
// reason is reported then. The MSI upgrade and every full write prune such keys (ServiceSettingsNormalizer), so a key a
// later release drops does not stop the service. A version 1 key outside the file (Jenkins__Connection__Proxy) is only
// warned about: the upgrade rewrites the file alone, so refusing it would stop the service the upgrade just installed.
IReadOnlyList<string> unknownKeys = [];
if (configFileError is null)
{
    var fileSection = new ConfigurationBuilder()
        .AddJenkinsConfigFile(Path.Combine(basePath, ConfigFileName), optional: true)
        .Build()
        .GetSection(ConfigSectionName);
    (unknownKeys, var version1Keys) = ConfigSchema.SortUnknownKeys(jenkinsSection, fileSection);
    foreach (var key in unknownKeys)
    {
        Log.Error("Invalid configuration: {Key} names no setting (misspelt?). Fix: {Path}", key,
            Path.Combine(basePath, ConfigFileName));
    }

    foreach (var (key, target) in version1Keys)
    {
        Log.Warning("{Key}, set outside {Path} (an environment variable or the command line), is a version 1 key and "
            + "is ignored. Set {Target} instead.", key, Path.Combine(basePath, ConfigFileName), target);
    }
}

// Harden the service process: block remote and low-integrity DLL loads, prefer System32 for system DLLs, and legacy
// extension-point injection. Best-effort - never blocks startup. These policies are INHERITED by the
// Java child and everything the build spawns beneath it, which is why they are configurable at all;
// see ExternalDllExeProtection for the measurement and ExternalDllExeProtectionMask for what each switch costs.
var edepSetting = ExternalDllExeProtection.Setting(jenkinsSection);

var edepMask = ExternalDllExeProtection.Resolve(edepSetting.Value, msg => Log.Warning("{Warning}", msg));
ExternalDllExeProtection.Apply(edepMask, msg => Log.Warning("{Warning}", msg));

if (edepMask != ExternalDllExeProtectionMask.All)
{
    // A reduced security posture is an operator decision, but it must be visible in the log of the machine
    // it applies to - not only in a config file somebody has to think to go and read.
    Log.Warning(
        "External DLL/EXE protection reduced: {Key} = {Mask}. The Java agent and the build tree beneath it inherit this.",
        EdepKey, edepMask.ToString());
}

try
{
    var host = BuildHost(args, basePath, ConfigValueTypes.Overrides(typeProblems), readConfigFile: configFileError is null);

    // Resolved before RunAsync, which disposes the host and its services.
    var exitStatus = host.Services.GetRequiredService<ServiceExitStatus>();

    // Validated even after a type problem, so every refused setting is in the log at once. Not when the file could
    // not be read: every setting would be reported missing, burying the one reason logged above.
    if (configFileError is not null || !ValidateBoundSettings(host, basePath) || typeProblems.Count > 0
        || unknownKeys.Count > 0)
    {
        exitStatus.MarkFailed();

        // Under SCM a process that exits before it connects is a *start* failure: SCM logs 7000/7009 ("did not
        // respond in a timely fashion", which misnames the cause) and never runs the recovery actions. So the host
        // still runs: the lifetime connects, the worker sees the mark and only stops, and the stop is reported with
        // the failure exit code (7023, then 7031 and a restart). Measured on a real install (#166 B1).
        if (!(OperatingSystem.IsWindows() && Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService()))
        {
            Environment.ExitCode = ServiceExitStatus.FailureExitCode;
            return;
        }
    }

    // Only a configuration that passed: a refused value is reported by name, never echoed. Skipped as well when the
    // host runs just to report the failure.
    if (!exitStatus.Failed)
    {
        LogEffectiveSettings(host);
    }

    await host.RunAsync();
    Environment.ExitCode = exitStatus.ExitCode;
}
catch (Exception ex)
{
    Log.Fatal(ex, "Service terminated unexpectedly");
    Environment.ExitCode = ServiceExitStatus.FailureExitCode;
}
finally
{
    await Log.CloseAndFlushAsync();
}

static Serilog.Core.Logger BuildLogger(bool debugMode, bool compactLog, int retainedLogs, string logDirectory)
{
    // Level comes from a switch, not a fixed value, so LogLevelController can re-point it when
    // Logging:Level changes on disk — no service restart, no dropped agent, mid-investigation.
    LogLevelController.Switch.MinimumLevel = LogLevelController.LevelFor(debugMode);

    var logConfig = new LoggerConfiguration()
        .MinimumLevel.ControlledBy(LogLevelController.Switch)
        .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
        .MinimumLevel.Override("System.Net.Http", LogEventLevel.Warning)
        .MinimumLevel.Override("Polly", LogEventLevel.Warning)
        .Enrich.WithProcessId()
        .Enrich.WithMachineName()
        .Enrich.WithEnvironmentName();

    ConfigureFileSink(logConfig, compactLog, retainedLogs, logDirectory);

    // The low-privilege service account cannot create the event source (HKLM write). The installer
    // pre-creates it as SYSTEM; here we only attach the sink if the source is usable, and never let
    // the sink attempt creation (manageEventSource: false) so startup can't fail on a registry write.
    if (EventLogSourceInstaller.Ensure(EventLogSource, EventLogName))
    {
        logConfig.WriteTo.EventLog(
            source: EventLogSource,
            logName: EventLogName,
            restrictedToMinimumLevel: LogEventLevel.Warning,
            manageEventSource: false,
            formatProvider: CultureInfo.InvariantCulture);
    }

    return logConfig.CreateLogger();
}

static void ConfigureFileSink(LoggerConfiguration logConfig, bool compactLog, int retainedLogs, string logDirectory)
{
    if (compactLog)
    {
        logConfig.WriteTo.File(
            formatter: new CompactJsonFormatter(),
            path: Path.Combine(logDirectory, CompactLogFileName),
            rollingInterval: RollingInterval.Infinite,
            rollOnFileSizeLimit: true,
            fileSizeLimitBytes: FileSizeLimitBytes,
            retainedFileCountLimit: retainedLogs,
            buffered: true,
            flushToDiskInterval: TimeSpan.FromSeconds(LogFlushIntervalSeconds));
    }
    else
    {
        logConfig.WriteTo.File(
            path: Path.Combine(logDirectory, TextLogFileName),
            rollingInterval: RollingInterval.Infinite,
            rollOnFileSizeLimit: true,
            fileSizeLimitBytes: FileSizeLimitBytes,
            retainedFileCountLimit: retainedLogs,
            buffered: true,
            flushToDiskInterval: TimeSpan.FromSeconds(LogFlushIntervalSeconds),
            outputTemplate: LogOutputTemplate,
            formatProvider: CultureInfo.InvariantCulture);
    }
}

// The boot configuration: the host's environment variables and command line, then the file (unless it could not be
// read), which wins.
static IConfigurationRoot BootConfiguration(string[] args, string basePath, bool readFile)
{
    var builder = new ConfigurationBuilder()
        .AddEnvironmentVariables()
        .AddCommandLine(args);
    if (readFile)
    {
        builder.AddJenkinsConfigFile(Path.Combine(basePath, ConfigFileName), optional: true);
    }

    return builder.Build();
}

static IHost BuildHost(string[] args, string basePath, IEnumerable<KeyValuePair<string, string?>> typeOverrides,
    bool readConfigFile)
{
    var builder = Host.CreateApplicationBuilder(args);

    // Pin configuration to the INSTALL folder, not the current directory. The host's default content root is
    // the process working directory, which for a service started by SCM is %SystemRoot%\system32 — so without
    // this the bound settings come back empty and the service dies claiming Url is missing while
    // naming a config file that is fully populated. reloadOnChange also makes Logging:Level live-toggleable
    // (see LogLevelController); it is added last so it wins over the default source.
    // Not when the boot read failed: the start fails on that (logged), and reading it again would throw here.
    if (readConfigFile)
    {
        builder.Configuration.AddJenkinsConfigFile(
            Path.Combine(basePath, ConfigFileName), optional: true, reloadOnChange: true);
    }

    // Defaults in place of values ConfigValueTypes refused (the start fails on those), after the file so they win.
    // Without them the binder throws while the host is built, before the service lifetime connects.
    builder.Configuration.AddInMemoryCollection(typeOverrides);

    builder.Services.AddWindowsService(options => options.ServiceName = ServiceName);
    ConfigureServiceLifetime(builder, builder.Configuration.GetSection(ConfigSectionName));
    builder.Services.Configure<ServiceSettings>(builder.Configuration.GetSection(ConfigSectionName));

    if (ConfiguredMode(builder.Configuration.GetSection(ConfigSectionName)) == ConnectionMode.Ssh)
    {
        // The controller starts the agent over SSH (#113): no jar download, no secrets, no agent to supervise.
        RegisterSshModeServices(builder);
        return builder.Build();
    }

    // One resolver for the jar client and the worker, so each protected password is unprotected once.
    var secretResolver = new CachingSecretResolver();
    ConfigureJarDownloadClient(builder, builder.Configuration.GetSection(ConfigSectionName), secretResolver);
    RegisterCoreServices(builder, secretResolver);
    ConfigureTelemetry(builder);

    return builder.Build();
}

// Service:StopTimeout bounds the worker's graceful stop (signal, wait, kill). The host must wait longer
// than that: HostOptions.ShutdownTimeout bounds every hosted service's StopAsync, and the service lifetime reports
// STOPPED once it elapses - after which the process may exit mid-wait and orphan the agent tree instead of killing
// it. Read here, not from the bound options, because HostOptions is fixed when the host is built. A malformed or
// out-of-range value only gets a usable number here; ConfigValueTypes and validation fail the start on it.
static void ConfigureServiceLifetime(HostApplicationBuilder builder, IConfigurationSection jenkinsConfig)
{
    Duration? configured;
    try
    {
        configured = jenkinsConfig.GetValue<Duration?>(ConfigKeys.Service.StopTimeoutPath);
    }
    catch (InvalidOperationException)
    {
        configured = null;
    }

    var stopTimeout = ServiceLifecycle.StopTimeoutSeconds(configured ?? ServiceLifecycle.DefaultStopTimeout);
    builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = ServiceLifecycle.HostShutdownTimeout(stopTimeout));

    // Replaces the lifetime AddWindowsService registered (the last registration wins), adding pre-shutdown so a
    // reboot gets the same graceful stop as `sc stop`. Only under SCM, exactly where AddWindowsService acts.
    if (OperatingSystem.IsWindows() && Microsoft.Extensions.Hosting.WindowsServices.WindowsServiceHelpers.IsWindowsService())
    {
        builder.Services.AddSingleton<IHostLifetime, PreshutdownServiceLifetime>();
    }
}

// The agent.jar client is the only outbound HTTP in the service, and the only place transport policy
// (resilience, proxy, certificate pinning, extra CA trust, HTTP Basic credentials) is decided.
static void ConfigureJarDownloadClient(HostApplicationBuilder builder, IConfigurationSection jenkinsConfig,
    ISecretResolver secretResolver)
{
    var jarClient = builder.Services.AddHttpClient(JarDownloaderClientName);
    jarClient.AddStandardResilienceHandler();

    var settings = jenkinsConfig.Get<ServiceSettings>() ?? new ServiceSettings();
    var thumbprint = jenkinsConfig[ControllerCertThumbprintKey];
    var pinning = !string.IsNullOrWhiteSpace(thumbprint);
    var proxyMode = ProxyResolver.ClassifyMode(jenkinsConfig[ProxyKey]);
    // Each reported, not thrown: the worker refuses a bad one by name (see JarDownloadTrust.Optional).
    var loadedCa = pinning ? null : JarDownloadTrust.Optional(() => LoadJarCaCertificate(settings), WarnJarInput);
    var caCertificate = loadedCa?.Certificate;
    if (loadedCa is not null)
    {
        builder.Services.AddSingleton(loadedCa); // the worker reuses it rather than reading the file again
    }

    var credentials = JarDownloadTrust.Optional(() => ResolveHttpCredentials(settings, secretResolver), WarnJarInput);

    if (!pinning && proxyMode == ProxyMode.System && caCertificate is null && credentials is null)
    {
        return; // Default handler: system proxy, standard chain validation. Nothing to override.
    }

    if (pinning)
    {
        Log.Information("Controller certificate pinning enabled for {Jar} download", JarFileName);
    }

    // Resolved eagerly so a malformed address is reported at startup, rather than on the first download attempt
    // where it would look like an unreachable controller. Reported, not thrown: a throw here escapes BuildHost
    // before ValidateBoundSettings, so under SCM the process would exit before connecting (a start failure, and
    // no recovery). Validation refuses the setting by name instead.
    var proxy = JarDownloadTrust.Optional(() => ProxyResolver.Create(
        jenkinsConfig[ProxyKey], settings.Proxy.Bypass,
        JarDownloadTrust.Optional(() => ResolveProxyCredentials(settings, proxyMode, secretResolver), WarnJarInput)),
        WarnJarInput);
    LogProxySelection(proxyMode, (proxy as WebProxy)?.Address, proxy?.Credentials is not null);

    // Everything replaces parts of the primary handler, so it is applied in ONE callback — calling
    // ConfigurePrimaryHttpMessageHandler twice would leave the later handler discarding the earlier.
    jarClient.ConfigurePrimaryHttpMessageHandler(
        () => BuildJarHandler(proxyMode, proxy, pinning ? thumbprint : null, caCertificate, credentials));
}

static void WarnJarInput(string message) => Log.Warning("{Warning}", message);

// CaCertificate (#121) for the jar download too, so it trusts the controller exactly as the agent's
// -cert does. Pinning replaces chain trust altogether, so the caller skips this when a thumbprint is set. A value
// the validator will refuse is left to it (it runs right after the host is built and names the problem).
static LoadedCaCertificate? LoadJarCaCertificate(ServiceSettings settings)
{
    var value = settings.CaCertificate;
    if (string.IsNullOrWhiteSpace(value) || !AgentDirectories.IsValid(value)
        || DataPaths.DataDirectoryProblem(settings.Folders.Data) is not null)
    {
        return null;
    }

    // Compute, not Resolve: the same path the worker resolves, but reading a file in it needs no folder created.
    var path = AgentDirectories.Resolve(DataPaths.ComputeDataDirectory(settings.Folders.Data), value);
    if (path is null)
    {
        return null;
    }

    var certificate = CaCertificateFile.Load(path, out var extra);
    Log.Information("{Setting}: the {Jar} download also trusts {Subject}",
        ConfigKeys.CaCertificate, JarFileName, certificate.Subject);
    return new LoadedCaCertificate(path, certificate, extra);
}

// HttpAuth:Username/HttpPassword (#127) for the jar download, scoped to the controller's origin. The
// password is unprotected with the agent secret's mode and lives only in the credential; it is never logged.
static ICredentials? ResolveHttpCredentials(ServiceSettings settings, ISecretResolver secretResolver)
{
    if (string.IsNullOrWhiteSpace(settings.HttpAuth.Username)
        || !Uri.TryCreate(settings.Url, UriKind.Absolute, out var controller))
    {
        return null;
    }

    var password = ResolveOrExplain(settings, ProtectedSetting.HttpPassword, secretResolver);
    if (AgentConnectionOptions.CheckHttpPassword(password) is not null)
    {
        return null; // The worker refuses it at start with the reason; the download simply goes without.
    }

    Log.Information("{Setting} set: the {Jar} download authenticates to the controller with HTTP Basic",
        ConfigKeys.HttpAuth.UsernamePath, JarFileName);
    return JarDownloadTrust.ControllerCredentials(controller, settings.HttpAuth.Username, password);
}

// Proxy:Username/ProxyPassword for the jar download, so it authenticates to the proxy exactly as the
// agent does. Only for an explicit proxy - anything else is a configuration ValidateBoundSettings rejects right
// after the host is built, so it is not second-guessed here. The password is unprotected with the agent
// secret's mode and lives only in the NetworkCredential; it is never logged.
static NetworkCredential? ResolveProxyCredentials(ServiceSettings settings, ProxyMode proxyMode,
    ISecretResolver secretResolver)
{
    if (proxyMode != ProxyMode.Explicit || string.IsNullOrEmpty(settings.Proxy.Username)
        || string.IsNullOrWhiteSpace(settings.Proxy.Password))
    {
        return null;
    }

    return new NetworkCredential(settings.Proxy.Username,
        ResolveOrExplain(settings, ProtectedSetting.ProxyPassword, secretResolver));
}

// The plaintext of a protected setting the jar download needs. A failure names the setting and how to supply it
// again, not the cause: the inner message can quote a store or variable name.
static string ResolveOrExplain(ServiceSettings settings, ProtectedSetting setting, ISecretResolver secretResolver)
{
    try
    {
        return secretResolver.ResolveProtected(settings, setting);
    }
    catch (Exception ex) when (ex is InvalidOperationException or System.Security.Cryptography.CryptographicException
                                   or System.ComponentModel.Win32Exception)
    {
        throw new InvalidOperationException(
            $"{setting.Path} could not be resolved. "
            + $"Supply it again with update-secret {setting.SupplyOption}.");
    }
}

static SocketsHttpHandler BuildJarHandler(ProxyMode proxyMode, IWebProxy? proxy, string? pinnedThumbprint,
    X509Certificate2? caCertificate, ICredentials? credentials)
{
    var handler = new SocketsHttpHandler();

    switch (proxyMode)
    {
        case ProxyMode.Direct:
            handler.UseProxy = false;
            break;
        case ProxyMode.Explicit when proxy is not null:
            handler.Proxy = proxy;
            handler.UseProxy = true;
            break;
        default:
            break; // ProxyMode.System — leave the handler's inherited default in place.
    }

    if (pinnedThumbprint is not null)
    {
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            // Pin replaces chain trust: accept the connection only if the server certificate's SHA-256
            // thumbprint matches, rejecting any other certificate (incl. a chain-trusted MITM).
            RemoteCertificateValidationCallback = (_, cert, _, _) =>
                CertificateThumbprintValidator.Matches(cert as X509Certificate2, pinnedThumbprint)
        };
    }
    else if (caCertificate is not null)
    {
        handler.SslOptions = new SslClientAuthenticationOptions
        {
            // Added to the system trust, as remoting's -cert adds to the JVM's (JarDownloadTrust.Validate).
            RemoteCertificateValidationCallback = (_, cert, chain, errors) =>
                JarDownloadTrust.Validate(cert, chain, errors, caCertificate)
        };
    }

    if (credentials is not null)
    {
        handler.Credentials = credentials;
        handler.PreAuthenticate = true; // remoting sends them up front; a 401 round trip per download is noise.
    }

    return handler;
}

static void RegisterCoreServices(HostApplicationBuilder builder, ISecretResolver secretResolver)
{
    builder.Services.AddSingleton<IJarDownloader, HttpJarDownloader>();
    builder.Services.AddSingleton<IConnectivityChecker, TcpConnectivityChecker>();
    builder.Services.AddSingleton<ISecretResolver>(secretResolver);
    builder.Services.AddSingleton<IAgentProcessLauncher, AgentProcessLauncher>();
    builder.Services.AddSingleton<ServiceExitStatus>();
    builder.Services.AddSingleton<JavaReportFile>();
    builder.Services.AddHostedService<LogLevelController>();
    builder.Services.AddHostedService<JenkinsAgentWorker>();

    builder.Logging.ClearProviders();
    builder.Services.AddSerilog();
}

// Mode as bound. A value that is no member was replaced by its default (ConfigValueTypes overrides) and
// fails the start in validation, so Inbound here only decides which worker reports that failure.
static ConnectionMode ConfiguredMode(IConfigurationSection jenkinsConfig)
{
    try
    {
        return jenkinsConfig.GetValue<ConnectionMode?>(ConfigKeys.Mode) ?? ConnectionMode.Inbound;
    }
    catch (InvalidOperationException)
    {
        return ConnectionMode.Inbound;
    }
}

static void RegisterSshModeServices(HostApplicationBuilder builder)
{
    builder.Services.AddSingleton<ISshServerProbe, WindowsSshServerProbe>();
    builder.Services.AddSingleton<ServiceExitStatus>();
    builder.Services.AddSingleton<JavaReportFile>();
    builder.Services.AddHostedService<LogLevelController>();
    builder.Services.AddHostedService<SshHealthWorker>();

    builder.Logging.ClearProviders();
    builder.Services.AddSerilog();
}

static void ConfigureTelemetry(HostApplicationBuilder builder)
{
    var telemetry = builder.Configuration.GetSection(TelemetrySectionName).Get<TelemetrySettings>()
                    ?? new TelemetrySettings();

    if (!telemetry.Enabled)
    {
        return;
    }

    // Refused by ValidateBoundSettings, which fails the start naming the setting; not built here, where it would throw.
    if (TelemetrySettings.Problem(telemetry) is not null)
    {
        return;
    }

    if (string.IsNullOrWhiteSpace(telemetry.OtlpEndpoint))
    {
        Log.Warning("Telemetry is enabled but OtlpEndpoint is not configured — metrics will not be exported.");
        return;
    }

    builder.Services.AddOpenTelemetry()
        .ConfigureResource(r => r.AddService(telemetry.ServiceName))
        .WithMetrics(metrics =>
        {
            metrics.AddMeter(JenkinsAgentWorker.MeterName);
            metrics.AddRuntimeInstrumentation();
            metrics.AddOtlpExporter(o => o.Endpoint = new Uri(telemetry.OtlpEndpoint.Trim()));
        });
}

// Worth a line at startup: a proxy that is configured but cannot reach the controller is otherwise
// indistinguishable from the controller being down.
static void LogProxySelection(ProxyMode mode, Uri? address, bool authenticated)
{
    switch (mode)
    {
        case ProxyMode.Direct:
            Log.Information($"Proxy: bypassed for the {{Jar}} download ({ConfigKeys.Proxy.UrlPath} = direct)", JarFileName);
            break;
        case ProxyMode.Explicit when address is not null:
            // Whether credentials are in use, never what they are. The address cannot carry userinfo: it is rejected.
            Log.Information("Proxy: {Address} for the {Jar} download{Auth}", address, JarFileName,
                authenticated ? " (authenticated)" : "");
            break;
        default:
            break; // ProxyMode.System — the inherited proxy is not ours to describe.
    }
}

// What this start runs with: the values that were set, and at Debug the defaults too.
static void LogEffectiveSettings(IHost host)
{
    var section = host.Services.GetRequiredService<IConfiguration>().GetSection(ConfigSectionName);
    var settings = host.Services.GetRequiredService<IOptions<ServiceSettings>>().Value;
    EffectiveSettingsLog.Write(Log.Logger, settings, section);
}

static bool ValidateBoundSettings(IHost host, string basePath)
{
    var settings = host.Services.GetRequiredService<IOptions<ServiceSettings>>().Value;
    try
    {
        // Single source of truth for mandatory-field/URL rules (empty Url/Secret, explicit port, valid URL),
        // so a bad config fails the clean pre-flight here instead of faulting later inside the worker.
        ServiceSettingsValidator.Validate(settings);

        // The Telemetry section is a sibling of Jenkins, outside ServiceSettings.
        var telemetry = host.Services.GetRequiredService<IConfiguration>().GetSection(TelemetrySectionName)
            .Get<TelemetrySettings>() ?? new TelemetrySettings();
        if (TelemetrySettings.Problem(telemetry) is { } telemetryProblem)
        {
            throw new InvalidOperationException(telemetryProblem);
        }

        return true;
    }
    catch (InvalidOperationException ex)
    {
        var configPath = Path.Combine(basePath, ConfigFileName);
        Log.Error("Invalid configuration: {Reason} Fix: {Path}", ex.Message, configPath);
        return false;
    }
}
