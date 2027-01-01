// Copyright (c) 2024 All rights reserved

namespace JenkinsAsService;

/// <summary>
/// Centralised configuration key names, format version 2 (#190). These must match the <see cref="ServiceSettings"/>
/// property names exactly (binding is by name), so keeping them in one place removes the typo risk of the same literal
/// appearing across the writer, the CLI and startup. A top-level key's path is its name; <c>*Path</c> constants are
/// the colon paths of keys inside a group, relative to the file's root, which is also how messages name them.
/// <para>
/// The file's root is loaded under the <see cref="Section"/> prefix (<see cref="JenkinsConfigFile"/>), so the
/// configuration key of <c>Proxy:Url</c> is <c>Jenkins:Proxy:Url</c>, and its environment override
/// <c>Jenkins__Proxy__Url</c>.
/// </para>
/// </summary>
internal static class ConfigKeys
{
    /// <summary>The configuration prefix the file's root is loaded under.</summary>
    internal const string Section = "Jenkins";

    /// <summary>The settings file name, resolved relative to the application base directory. Single source
    /// of truth for the startup reader, the writer, and the CLI so the literal never drifts between them.</summary>
    internal const string FileName = "appsettings.json";

    /// <summary>The key of the editor's schema link; ignored by the service.</summary>
    internal const string Schema = "$schema";

    /// <summary>Where the published JSON Schema of the current format lives.</summary>
    internal const string SchemaUrl = "https://jenkinsasservice.machlev.org/schema/v2.json";

    /// <summary>The configuration section <see cref="TelemetrySettings"/> binds from.</summary>
    internal const string TelemetrySection = Section + ":" + Telemetry.Name;

    internal const string Version = "Version";
    internal const string Mode = "Mode";
    internal const string Url = "Url";
    internal const string AgentName = "AgentName";
    internal const string Secret = "Secret";
    internal const string ControllerCertThumbprint = "ControllerCertThumbprint";
    internal const string CaCertificate = "CaCertificate";
    internal const string ExternalDllExeProtection = "ExternalDllExeProtection";

    internal static class Proxy
    {
        internal const string Name = "Proxy";
        internal const string Url = "Url";
        internal const string Bypass = "Bypass";
        internal const string Username = "Username";
        internal const string Password = "Password";
        internal const string ForAgent = "ForAgent";
        internal const string PassCredentials = "PassCredentials";

        internal const string UrlPath = Name + ":" + Url;
        internal const string BypassPath = Name + ":" + Bypass;
        internal const string UsernamePath = Name + ":" + Username;
        internal const string PasswordPath = Name + ":" + Password;
        internal const string ForAgentPath = Name + ":" + ForAgent;
        internal const string PassCredentialsPath = Name + ":" + PassCredentials;
    }

    internal static class HttpAuth
    {
        internal const string Name = "HttpAuth";
        internal const string Username = "Username";
        internal const string Password = "Password";

        internal const string UsernamePath = Name + ":" + Username;
        internal const string PasswordPath = Name + ":" + Password;
    }

    internal static class Inbound
    {
        internal const string Name = "Inbound";
        internal const string Method = "Method";
        internal const string Tunnel = "Tunnel";
        internal const string Direct = "Direct";
        internal const string DirectProbe = "DirectProbe";
        internal const string InstanceIdentity = "InstanceIdentity";
        internal const string JnlpUrl = "JnlpUrl";
        internal const string WebSocketHeaders = "WebSocketHeaders";
        internal const string SecretViaFile = "SecretViaFile";

        internal const string MethodPath = Name + ":" + Method;
        internal const string TunnelPath = Name + ":" + Tunnel;
        internal const string DirectPath = Name + ":" + Direct;
        internal const string DirectProbePath = Name + ":" + DirectProbe;
        internal const string InstanceIdentityPath = Name + ":" + InstanceIdentity;
        internal const string JnlpUrlPath = Name + ":" + JnlpUrl;
        internal const string WebSocketHeadersPath = Name + ":" + WebSocketHeaders;
        internal const string SecretViaFilePath = Name + ":" + SecretViaFile;
    }

    internal static class Jvm
    {
        internal const string Name = "Jvm";
        internal const string Path = "Path";
        internal const string Arguments = "Arguments";
        internal const string MaxHeap = "MaxHeap";
        internal const string OnOutOfMemory = "OnOutOfMemory";
        internal const string Encoding = "Encoding";

        internal const string PathPath = Name + ":" + Path;
        internal const string ArgumentsPath = Name + ":" + Arguments;
        internal const string MaxHeapPath = Name + ":" + MaxHeap;
        internal const string OnOutOfMemoryPath = Name + ":" + OnOutOfMemory;
        internal const string EncodingPath = Name + ":" + Encoding;
    }

    internal static class TrustStore
    {
        internal const string Name = "TrustStore";
        internal const string Type = "Type";
        internal const string Path = "Path";
        internal const string Password = "Password";

        internal const string TypePath = Name + ":" + Type;
        internal const string PathPath = Name + ":" + Path;
        internal const string PasswordPath = Name + ":" + Password;
    }

    /// <summary>Remoting's command-line options and its tuning knobs (JVM system properties of <c>agent.jar</c>).</summary>
    internal static class Remoting
    {
        internal const string Name = "Remoting";
        internal const string Arguments = "Arguments";
        internal const string FailIfWorkDirIsMissing = "FailIfWorkDirIsMissing";
        internal const string NoReconnectAfter = "NoReconnectAfter";
        internal const string LogFile = "LogFile";
        internal const string LoggingConfig = "LoggingConfig";
        internal const string SocketTimeout = "SocketTimeout";
        internal const string FailOnSocketTimeout = "FailOnSocketTimeout";
        internal const string DisableNioChannelHub = "DisableNioChannelHub";

        internal const string ArgumentsPath = Name + ":" + Arguments;
        internal const string FailIfWorkDirIsMissingPath = Name + ":" + FailIfWorkDirIsMissing;
        internal const string NoReconnectAfterPath = Name + ":" + NoReconnectAfter;
        internal const string LogFilePath = Name + ":" + LogFile;
        internal const string LoggingConfigPath = Name + ":" + LoggingConfig;
        internal const string SocketTimeoutPath = Name + ":" + SocketTimeout;
        internal const string FailOnSocketTimeoutPath = Name + ":" + FailOnSocketTimeout;
        internal const string DisableNioChannelHubPath = Name + ":" + DisableNioChannelHub;
    }

    internal static class Folders
    {
        internal const string Name = "Folders";
        internal const string Data = "Data";
        internal const string JarCache = "JarCache";
        internal const string Temp = "Temp";
        internal const string Home = "Home";
        internal const string Internal = "Internal";

        internal const string DataPath = Name + ":" + Data;
        internal const string JarCachePath = Name + ":" + JarCache;
        internal const string TempPath = Name + ":" + Temp;
        internal const string HomePath = Name + ":" + Home;
        internal const string InternalPath = Name + ":" + Internal;
    }

    internal static class Limits
    {
        internal const string Name = "Limits";
        internal const string MemoryMb = "MemoryMb";
        internal const string CpuPercent = "CpuPercent";
        internal const string Priority = "Priority";

        internal const string MemoryMbPath = Name + ":" + MemoryMb;
        internal const string CpuPercentPath = Name + ":" + CpuPercent;
        internal const string PriorityPath = Name + ":" + Priority;
    }

    internal static class JarUpdate
    {
        internal const string Name = "JarUpdate";
        internal const string Enabled = "Enabled";
        internal const string CheckEvery = "CheckEvery";
        internal const string IdleFor = "IdleFor";

        internal const string EnabledPath = Name + ":" + Enabled;
        internal const string CheckEveryPath = Name + ":" + CheckEvery;
        internal const string IdleForPath = Name + ":" + IdleFor;
    }

    internal static class Environment
    {
        internal const string Name = "Environment";
        internal const string Sanitize = "Sanitize";
        internal const string Allowed = "Allowed";

        internal const string SanitizePath = Name + ":" + Sanitize;
        internal const string AllowedPath = Name + ":" + Allowed;
    }

    internal static class Logging
    {
        internal const string Name = "Logging";
        internal const string Level = "Level";
        internal const string Compact = "Compact";
        internal const string Retained = "Retained";

        internal const string LevelPath = Name + ":" + Level;
        internal const string CompactPath = Name + ":" + Compact;
        internal const string RetainedPath = Name + ":" + Retained;
    }

    internal static class Recovery
    {
        internal const string Name = "Recovery";
        internal const string MaxRetries = "MaxRetries";

        internal const string MaxRetriesPath = Name + ":" + MaxRetries;
    }

    internal static class OrphanCleanup
    {
        internal const string Name = "OrphanCleanup";
        internal const string Enabled = "Enabled";
        internal const string After = "After";

        internal const string EnabledPath = Name + ":" + Enabled;
        internal const string AfterPath = Name + ":" + After;
    }

    internal static class Service
    {
        internal const string Name = "Service";
        internal const string StopTimeout = "StopTimeout";
        internal const string DelayedAutoStart = "DelayedAutoStart";
        internal const string Dependencies = "Dependencies";

        internal const string StopTimeoutPath = Name + ":" + StopTimeout;
        internal const string DelayedAutoStartPath = Name + ":" + DelayedAutoStart;
        internal const string DependenciesPath = Name + ":" + Dependencies;
    }

    internal static class Telemetry
    {
        internal const string Name = "Telemetry";
        internal const string Enabled = "Enabled";
        internal const string OtlpEndpoint = "OtlpEndpoint";
        internal const string ServiceName = "ServiceName";

        internal const string EnabledPath = Name + ":" + Enabled;
        internal const string OtlpEndpointPath = Name + ":" + OtlpEndpoint;
        internal const string ServiceNamePath = Name + ":" + ServiceName;
    }

    /// <summary>The configuration key of <paramref name="path"/>: the path under <see cref="Section"/>.</summary>
    internal static string Key(string path) => Section + ":" + path;
}
