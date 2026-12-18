// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Centralised configuration key names for the nested <c>Jenkins</c> section. These must match the
/// <see cref="ServiceSettings"/> property names exactly (binding is by name), so keeping them in one
/// place removes the typo risk of the same literal appearing across the writer, the CLI and startup.
/// <c>*Path</c> constants are the section-relative colon paths used with configuration indexers.
/// </summary>
internal static class ConfigKeys
{
    internal const string Section = "Jenkins";

    /// <summary>Top-level telemetry section (sibling of <see cref="Section"/>, binds to <c>TelemetrySettings</c>).</summary>
    internal const string TelemetrySection = "Telemetry";

    /// <summary>The settings file name, resolved relative to the application base directory. Single source
    /// of truth for the startup reader, the writer, and the CLI so the literal never drifts between them.</summary>
    internal const string FileName = "appsettings.json";

    internal static class Connection
    {
        internal const string Name = "Connection";
        internal const string Mode = "Mode";
        internal const string Url = "Url";
        internal const string Method = "Method";
        internal const string AgentName = "AgentName";
        internal const string ControllerCertThumbprint = "ControllerCertThumbprint";
        internal const string Proxy = "Proxy";
        internal const string ProxyBypass = "ProxyBypass";
        internal const string ProxyUsername = "ProxyUsername";
        internal const string ProxyPassword = "ProxyPassword";
        internal const string Tunnel = "Tunnel";
        internal const string CaCertificate = "CaCertificate";
        internal const string WebSocketHeaders = "WebSocketHeaders";
        internal const string Direct = "Direct";
        internal const string InstanceIdentity = "InstanceIdentity";
        internal const string JnlpUrl = "JnlpUrl";
        internal const string HttpUsername = "HttpUsername";
        internal const string HttpPassword = "HttpPassword";

        internal const string ModePath = Name + ":" + Mode;
        internal const string UrlPath = Name + ":" + Url;
        internal const string MethodPath = Name + ":" + Method;
        internal const string AgentNamePath = Name + ":" + AgentName;
        internal const string ControllerCertThumbprintPath = Name + ":" + ControllerCertThumbprint;
        internal const string ProxyPath = Name + ":" + Proxy;
        internal const string ProxyBypassPath = Name + ":" + ProxyBypass;
        internal const string ProxyUsernamePath = Name + ":" + ProxyUsername;
        internal const string ProxyPasswordPath = Name + ":" + ProxyPassword;
        internal const string TunnelPath = Name + ":" + Tunnel;
        internal const string CaCertificatePath = Name + ":" + CaCertificate;
        internal const string WebSocketHeadersPath = Name + ":" + WebSocketHeaders;
        internal const string DirectPath = Name + ":" + Direct;
        internal const string InstanceIdentityPath = Name + ":" + InstanceIdentity;
        internal const string JnlpUrlPath = Name + ":" + JnlpUrl;
        internal const string HttpUsernamePath = Name + ":" + HttpUsername;
        internal const string HttpPasswordPath = Name + ":" + HttpPassword;
    }

    internal static class Secret
    {
        internal const string Name = "Secret";
        internal const string Value = "Value";
        internal const string Mode = "Mode";
        internal const string DpapiScope = "DpapiScope";
        internal const string ViaFile = "ViaFile";

        internal const string ModePath = Name + ":" + Mode;
        internal const string ValuePath = Name + ":" + Value;
        internal const string DpapiScopePath = Name + ":" + DpapiScope;
        internal const string ViaFilePath = Name + ":" + ViaFile;
    }

    internal static class Agent
    {
        internal const string Name = "Agent";
        internal const string JavaPath = "JavaPath";
        internal const string CustomArguments = "CustomArguments";
        internal const string JvmArguments = "JvmArguments";
        internal const string DataDirectory = "DataDirectory";
        internal const string MaxHeap = "MaxHeap";
        internal const string ExitOnOutOfMemory = "ExitOnOutOfMemory";
        internal const string HeapDumpOnOutOfMemory = "HeapDumpOnOutOfMemory";
        internal const string Encoding = "Encoding";
        internal const string UseWindowsTrustStore = "UseWindowsTrustStore";
        internal const string UseConnectionProxy = "UseConnectionProxy";
        internal const string PassProxyCredentials = "PassProxyCredentials";
        internal const string InternalDir = "InternalDir";
        internal const string FailIfWorkDirIsMissing = "FailIfWorkDirIsMissing";
        internal const string NoReconnectAfter = "NoReconnectAfter";
        internal const string JarCacheDirectory = "JarCacheDirectory";
        internal const string TempDirectory = "TempDirectory";
        internal const string HomeDirectory = "HomeDirectory";
        internal const string RemotingLogFile = "RemotingLogFile";
        internal const string LoggingConfig = "LoggingConfig";
        internal const string PriorityClass = "PriorityClass";
        internal const string JobMemoryLimitMb = "JobMemoryLimitMb";
        internal const string CpuRatePercent = "CpuRatePercent";
        internal const string AutoUpdateJar = "AutoUpdateJar";
        internal const string JarCheckIntervalMinutes = "JarCheckIntervalMinutes";
        internal const string JarUpdateIdleMinutes = "JarUpdateIdleMinutes";

        internal const string JavaPathPath = Name + ":" + JavaPath;
        internal const string CustomArgumentsPath = Name + ":" + CustomArguments;
        internal const string DataDirectoryPath = Name + ":" + DataDirectory;
        internal const string JvmArgumentsPath = Name + ":" + JvmArguments;
        internal const string MaxHeapPath = Name + ":" + MaxHeap;
        internal const string ExitOnOutOfMemoryPath = Name + ":" + ExitOnOutOfMemory;
        internal const string HeapDumpOnOutOfMemoryPath = Name + ":" + HeapDumpOnOutOfMemory;
        internal const string EncodingPath = Name + ":" + Encoding;
        internal const string UseWindowsTrustStorePath = Name + ":" + UseWindowsTrustStore;
        internal const string UseConnectionProxyPath = Name + ":" + UseConnectionProxy;
        internal const string PassProxyCredentialsPath = Name + ":" + PassProxyCredentials;
        internal const string InternalDirPath = Name + ":" + InternalDir;
        internal const string FailIfWorkDirIsMissingPath = Name + ":" + FailIfWorkDirIsMissing;
        internal const string NoReconnectAfterPath = Name + ":" + NoReconnectAfter;
        internal const string JarCacheDirectoryPath = Name + ":" + JarCacheDirectory;
        internal const string TempDirectoryPath = Name + ":" + TempDirectory;
        internal const string HomeDirectoryPath = Name + ":" + HomeDirectory;
        internal const string RemotingLogFilePath = Name + ":" + RemotingLogFile;
        internal const string LoggingConfigPath = Name + ":" + LoggingConfig;
        internal const string PriorityClassPath = Name + ":" + PriorityClass;
        internal const string JobMemoryLimitMbPath = Name + ":" + JobMemoryLimitMb;
        internal const string CpuRatePercentPath = Name + ":" + CpuRatePercent;
        internal const string AutoUpdateJarPath = Name + ":" + AutoUpdateJar;
        internal const string JarCheckIntervalMinutesPath = Name + ":" + JarCheckIntervalMinutes;
        internal const string JarUpdateIdleMinutesPath = Name + ":" + JarUpdateIdleMinutes;
    }

    /// <summary>Remoting's own tuning knobs: JVM system properties of <c>agent.jar</c>, not command-line options.</summary>
    internal static class Remoting
    {
        internal const string Name = "Remoting";
        internal const string SocketTimeoutMs = "SocketTimeoutMs";
        internal const string FailOnSocketTimeout = "FailOnSocketTimeout";
        internal const string DisableNioChannelHub = "DisableNioChannelHub";

        internal const string SocketTimeoutMsPath = Name + ":" + SocketTimeoutMs;
        internal const string FailOnSocketTimeoutPath = Name + ":" + FailOnSocketTimeout;
        internal const string DisableNioChannelHubPath = Name + ":" + DisableNioChannelHub;
    }

    internal static class Hardening
    {
        internal const string Name = "Hardening";
        internal const string SanitizeEnvironment = "SanitizeEnvironment";
        internal const string AllowedEnvironmentVariables = "AllowedEnvironmentVariables";
        internal const string ExternalDllExeProtection = "ExternalDllExeProtection";

        /// <summary>The name earlier builds stored <see cref="ExternalDllExeProtection"/> under; moved on upgrade.</summary>
        internal const string LegacyProcessMitigations = "ProcessMitigations";

        internal const string SanitizeEnvironmentPath = Name + ":" + SanitizeEnvironment;
        internal const string AllowedEnvironmentVariablesPath = Name + ":" + AllowedEnvironmentVariables;
        internal const string ExternalDllExeProtectionPath = Name + ":" + ExternalDllExeProtection;
        internal const string LegacyProcessMitigationsPath = Name + ":" + LegacyProcessMitigations;
    }

    internal static class Logging
    {
        internal const string Name = "Logging";
        internal const string DebugMode = "DebugMode";
        internal const string CompactLog = "CompactLog";
        internal const string RetainedLogs = "RetainedLogs";

        internal const string DebugModePath = Name + ":" + DebugMode;
        internal const string CompactLogPath = Name + ":" + CompactLog;
        internal const string RetainedLogsPath = Name + ":" + RetainedLogs;
    }

    internal static class Recovery
    {
        internal const string Name = "Recovery";
        internal const string MaxRetries = "MaxRetries";

        internal const string MaxRetriesPath = Name + ":" + MaxRetries;
    }

    internal static class Service
    {
        internal const string Name = "Service";
        internal const string StopTimeoutSeconds = "StopTimeoutSeconds";
        internal const string DelayedAutoStart = "DelayedAutoStart";
        internal const string Dependencies = "Dependencies";

        internal const string StopTimeoutSecondsPath = Name + ":" + StopTimeoutSeconds;
        internal const string DelayedAutoStartPath = Name + ":" + DelayedAutoStart;
        internal const string DependenciesPath = Name + ":" + Dependencies;
    }
}
