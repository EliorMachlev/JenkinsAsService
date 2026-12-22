<#
.SYNOPSIS
    End-to-end MSI test: install, in-place upgrade, uninstall.

.DESCRIPTION
    ServiceSettingsNormalizer is unit-tested, but the thing that actually breaks on a customer box is the
    custom-action SEQUENCING during a real upgrade - WIX_UPGRADE_DETECTED gating, UpgradeConfig running
    before StartServices, the config surviving the RemoveExistingProducts pass. None of that is reachable
    from a unit test, so it sat on the "not verified against real infra" list indefinitely.

    Asserted here:
      * install registers the service, writes appsettings.json, creates the data folder
      * an in-place upgrade PRESERVES operator edits, the secret, and the data folder
      * the upgrade ADDS a schema key missing from the old config, at its default
      * the upgrade PRUNES a key the schema does not define
      * uninstall removes the service, the install folder (incl. the CA-generated appsettings.json) AND the
        data folder - neither of the latter two is a tracked MSI file, so both depend on the purge custom
        action, which must fire on a real uninstall and never during an upgrade's removal of the old product

      * the install-time VERIFICATION of the controller URL is real: an unreachable URL fails the install,
        leaves nothing behind and records the reason in the Application event log; a reachable one (a
        loopback TCP listener this script holds open for the install) passes without any skip property
        (the skip property itself is exercised by Test-MsiArchMigration.ps1 and Test-Bundle.ps1)

    No Jenkins controller is involved: the listener accepts TCP connections and never answers, and it is
    closed once the install returns, so the agent never connects. That is fine - every other assertion is
    about files, the registry and SCM, not about connectivity.
#>
[CmdletBinding()]
# Write-Host is deliberate: this writes a human-readable PASS/FAIL transcript to the CI console. The
# alternatives are wrong here - Write-Output would pollute the return value of the functions it is called
# from, and Write-Verbose/Information are hidden by default, which is the opposite of what a test log needs.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingWriteHost', '', Justification = 'Intentional CI transcript output')]
param(
    [Parameter(Mandatory)][string]$V1Msi,
    [Parameter(Mandatory)][string]$V2Msi,
    # The architecture BOTH packages target. Everything arch-dependent here - the default install folder and
    # which location key is expected to hold the paths - follows from it, so the suite runs unchanged against
    # the arm64 packages on an ARM64 runner. Defaults to x64, which is what the x64 job relies on.
    [ValidateSet('x64', 'x86', 'arm64')][string]$Platform = 'x64'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'MsiQuery.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'MsiTestHelpers.psm1') -Force

$installFolder = Get-JasDefaultInstallFolder -Platform $Platform
$dataFolder = Join-Path $env:ProgramData 'JenkinsAsServiceTest'
$configPath = Join-Path $installFolder 'appsettings.json'
$serviceName = Get-JasServiceName
# The event source update-secret creates and writes to (EventLogSourceInstaller.DefaultSource). Not the service
# name: the service is "Jenkins", the source is the product name.
$eventSource = 'JenkinsAsService'
$productName = 'Jenkins Agent Service'
# A port nothing listens on, for the install that must FAIL verification (step 1a).
$unreachableUrl = 'https://127.0.0.1:59999'
# Fresh-install properties, minus the URL, which differs between steps 1a and 1. The upgrade deliberately
# supplies NONE of these - see step 2.
$installProperties = @(
    "DATAFOLDER=$dataFolder",
    'JENKINS_SECRET=ci-smoke-secret',
    'JENKINS_SECRET_MODE=Unprotected'
)

# Where the package records the locations it installed to, so the NEXT package can find them instead of
# resetting both to their defaults. Each architecture owns a named subkey, and which one exists IS the
# statement of what is installed. The paths themselves live in MsiTestHelpers, which is what
# Get-RecordedLocation -Platform reads; this is only used to name the key in the assertion messages.
$locationKey = Get-JasLocationKeyPath -Platform $Platform

# Every install here must succeed, so the exit code is checked rather than returned.
function Invoke-Msi {
    param([Parameter(Mandatory)][string[]]$Arguments, [Parameter(Mandatory)][string]$LogName)
    $log = Get-MsiLogPath -Name $LogName
    $code = Invoke-Msiexec -Arguments $Arguments -LogPath $log
    Assert-InstallerSucceeded -ExitCode $code -LogPath $log -Activity 'msiexec'
}

# The installed product's version, from the uninstall registry keys.
#
# Deliberately NOT Win32_Product: querying that class makes Windows Installer walk every installed package
# and reconfigure it, which took 1m42s of this job's runtime and can itself repair or alter packages - a
# test must not mutate the machine state it is inspecting. The registry is read-only and immediate.
# Every property access is guarded through PSObject.Properties because Set-StrictMode -Version Latest turns
# reading an absent property into a terminating error, and a great many uninstall keys carry no DisplayName
# (or no DisplayVersion) at all. `$_.DisplayName -eq ...` therefore throws on the first such key rather than
# simply not matching it.
function Get-InstalledVersion {
    param([Parameter(Mandatory)][string]$DisplayName)
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entry = Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq $DisplayName } |
        Select-Object -First 1

    if ($null -eq $entry -or -not $entry.PSObject.Properties['DisplayVersion']) { return $null }
    return $entry.DisplayVersion
}

# --------------------------------------------------------------------------------------------------
# Precondition, checked BEFORE anything is installed: the upgrade package must outrank the baseline. See
# Assert-VersionLadder for why this is a hard stop and not an assertion - it is the failure mode that lets a
# suite report green for an upgrade that never happened, and it is how this job first failed.
Write-Host "`n=== 0. Package preconditions ==="
$v1Version = Get-MsiProperty -Path $V1Msi -Name 'ProductVersion'
$v2Version = Get-MsiProperty -Path $V2Msi -Name 'ProductVersion'
Assert-VersionLadder -Rungs ([ordered]@{
        'v1 baseline' = $v1Version
        'v2 upgrade'  = $v2Version
    })

# --------------------------------------------------------------------------------------------------
# The wizard is never shown by this job - every msiexec call below is /quiet - so the upgrade UI gating is
# checked by reading the navigation graph back out of the package instead.
#
# The invariant: on an upgrade the operator must not be routed into the configuration pages. Those pages
# collect properties that WriteConfig / WriteAdvanced1-11 / SetDataDir consume, and all thirteen are gated
# NOT WIX_UPGRADE_DETECTED - so an upgrade would demand the controller URL and the AGENT SECRET (blocking
# Next until both are filled in) and then discard both. Every edge INTO the config flow from outside it must
# therefore carry that same gate; edges between the config pages are the flow's own Back/Next and are
# unreachable once the entry points are gated.
#
# Asserting the routes exist at all is load-bearing too: this fragment is pulled in by a UIRef, and when that
# reference was missing the linker dropped the whole thing and shipped an MSI with no custom pages.
Write-Host "`n=== 0b. Upgrade skips the configuration pages ==="
# WizardCheckDlg is the config page's own failure page (#141), reached only from its Next. ConnectionModeDlg is the
# flow's first page (InstallDirDlg's gated Next) and SshAgentDlg its Ssh branch (#113).
$configDialogs = @('ConnectionModeDlg', 'SshAgentDlg', 'JenkinsConfigDlg', 'WizardCheckDlg', 'SecurityOptionsDlg', 'AdvancedOptionsDlg', 'NetworkOptionsDlg', 'AgentFoldersDlg')
# @() so an empty result is an empty array rather than $null: Set-StrictMode turns .Count on $null into a
# terminating error, which would abort the run instead of failing the assertion it is meant to fail.
$intoConfigFlow = @(Get-MsiControlEvent -Path $V2Msi |
    Where-Object { $_.Event -eq 'NewDialog' -and $_.Argument -in $configDialogs -and $_.Dialog -notin $configDialogs })

Assert-That ($intoConfigFlow.Count -gt 0) `
    "the custom configuration pages are present in the package (the UIRef still pulls the fragment in)"
foreach ($edge in $intoConfigFlow) {
    Assert-That ($edge.Condition -match 'NOT\s+WIX_UPGRADE_DETECTED') `
        "$($edge.Dialog)/$($edge.Control) -> $($edge.Argument) is gated off on upgrade (condition: '$($edge.Condition)')"
}

# --------------------------------------------------------------------------------------------------
# update-secret verifies the URL it writes - absolute, explicit port, and answering a TCP connect - and that
# runs inside WriteConfig, a deferred custom action with Return="check", so a failure fails the install. No
# skip property here: this is the default every operator gets. The reason cannot be asserted from the MSI log -
# an EXE custom action's console output never reaches it, the log only says WriteConfig returned 1 - which is
# exactly why update-secret also writes it to the Application event log, and that is what is asserted.
Write-Host "`n=== 1a. An unreachable controller URL fails the install ==="
$verificationStart = Get-Date
$log = Get-MsiLogPath -Name 'install-v1-unverified'
$code = Invoke-Msiexec -LogPath $log -Arguments (@('/i', $V1Msi) + $installProperties + "JENKINS_URL=$unreachableUrl")

Assert-That (-not (Test-InstallerSuccess -ExitCode $code)) `
    "the install FAILS when the controller URL is unreachable and verification is not skipped (exit $code)"
Assert-That ((Get-Content -Path $log -Raw) -match 'WriteConfig returned actual error code 1') `
    "the failure is WriteConfig's exit code 1, i.e. update-secret refusing the URL (see $log)"
Assert-That ($null -eq (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) `
    "nothing is left registered after the rolled-back install"
Assert-That (-not (Test-Path $configPath)) "no appsettings.json is left behind by the rolled-back install"
Assert-That ($null -eq (Get-InstalledVersion -DisplayName $productName)) "the product is not installed"

# Filtered by provider in the pipeline, not in the hashtable: a ProviderName key naming a provider that is not
# registered makes Get-WinEvent throw "The parameter is incorrect" instead of returning nothing, which would end
# the run here rather than fail this one assertion if the source were never created. The text is read from the
# event's insertion strings as well as its rendered Message, because the rendering needs the source's message
# file, which a single-file self-contained exe may not register usably - the inserted string is there either way.
$events = @(try {
        Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $verificationStart } -ErrorAction Stop |
            Where-Object { $_.ProviderName -eq $eventSource } |
            ForEach-Object { (@($_.Message) + @($_.Properties | ForEach-Object { $_.Value })) -join ' ' } |
            Where-Object { $_ -match 'verification failed' }
    }
    catch {
        Write-Host "  Get-WinEvent: $($_.Exception.Message)"
    })
Assert-That ($events.Count -gt 0) "the reason is recorded in the Application event log (source $eventSource)"
if ($events.Count -gt 0) {
    $reason = [string]$events[0]
    Assert-That ($reason -match '--url' -and $reason -match 'not reachable' -and $reason.Contains($unreachableUrl)) `
        "the event names the option, the reason and the URL: $reason"
    Assert-That ($reason -notmatch 'ci-smoke-secret') "the event does not contain the agent secret"
}

# --------------------------------------------------------------------------------------------------
# The positive half, against a real socket: a loopback listener that accepts connections (the OS completes the
# handshake from the backlog) and never answers. Verification only needs the TCP connect; the URL then stays in
# the config for the rest of this suite, and after the listener closes the service simply retries, exactly as
# it did against the old closed-port URL.
Write-Host "`n=== 1. Fresh install ($Platform $v1Version), verified against a reachable URL ==="
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$controllerUrl = "https://127.0.0.1:$(([System.Net.IPEndPoint]$listener.LocalEndpoint).Port)"
try {
    Invoke-Msi -LogName 'install-v1' `
        -Arguments (@('/i', $V1Msi) + $installProperties + "JENKINS_URL=$controllerUrl" + 'JENKINS_AGENT_NAME=ci-node' +
            'JENKINS_DELAYED_AUTO_START=1' + 'JENKINS_SERVICE_DEPENDENCIES=Tcpip')
}
finally {
    $listener.Stop()
}

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
Assert-That ($null -ne $service) "service '$serviceName' is registered"
Assert-That (Test-Path $configPath) "appsettings.json written to the install folder"
Assert-That (Test-Path $dataFolder) "data folder created at $dataFolder"

$cfg = Get-InstalledConfig -Path $configPath
Assert-That ($cfg.Jenkins.Connection.Url -eq $controllerUrl) "Connection:Url persisted from the property"
Assert-That ($cfg.Jenkins.Connection.AgentName -eq 'ci-node') "Connection:AgentName persisted from the property"
Assert-That ($cfg.Jenkins.Secret.Value -eq 'ci-smoke-secret') "Secret:Value persisted"
Assert-That ($null -ne $cfg.Telemetry) "the Telemetry section is emitted on a fresh install"
Assert-That ($cfg.Jenkins.Agent.DataDirectory -eq $dataFolder) "Agent:DataDirectory points at DATAFOLDER"

# The service is expected to be running even though the controller is unreachable: bring-up retries
# forever rather than faulting. A stopped service here means startup itself broke - exactly the class of
# bug (wrong config path, DI failure) that no unit test can see.
$service.Refresh()
Assert-That ($service.Status -eq 'Running') "service is Running after install (bring-up retries, it must not exit)"

# The locations are recorded so the next package can recover them. Without this the upgrade below would reset
# INSTALLFOLDER and DATAFOLDER to their defaults - and since appsettings.json is written by a custom action
# rather than installed as a tracked file, a relocated install folder would strand the only copy of the
# secret at the old path. DATAFOLDER here is deliberately NOT the default, so a value that merely looks
# plausible cannot pass.
Assert-That ((Get-RecordedLocation -Platform $Platform -Name 'InstallPath') -eq "$installFolder\") `
    "install location recorded at $locationKey\InstallPath"
Assert-That ((Get-RecordedLocation -Platform $Platform -Name 'DataPath') -eq "$dataFolder\") `
    "data location recorded at $locationKey\DataPath (the non-default DATAFOLDER, not the default)"
# Which key holds the paths is how a later package tells a same-arch upgrade from a cross-arch migration, so
# an install writing under any OTHER architecture's key would break that distinction in the quietest way
# possible. Asked through Get-InstalledPlatform rather than by naming one other key: it enumerates every
# architecture's key and answers 'multiple' when more than one holds a path, so this covers both of the
# others at once - and keeps covering them if a fourth is ever added.
Assert-That ((Get-InstalledPlatform) -eq $Platform) `
    "the install recorded itself under the $Platform key ($locationKey) and no other architecture's"

# The two settings that moved out of the WiX Util extension and into EXE custom actions, because its
# arch-suffixed native CA DLLs cannot be mixed across architectures inside one transaction (that is what
# broke the x64 -> arm64 migration with 1157 -> 1723 -> 1603). Asserted from the SCM and the filesystem
# rather than from the MSI tables: the point is that the BEHAVIOUR survived the move, and a package can
# schedule a custom action perfectly while the action itself does nothing.
$failure = & "$env:SystemRoot\System32\sc.exe" qfailure $serviceName 2>&1 | Out-String
Assert-That ($failure -match 'RESTART') `
    "SCM failure actions are set to RESTART (ConfigureRecovery replaced util:ServiceConfig)"
Assert-That ($failure -match 'RESET_PERIOD.*86400') `
    "SCM failure count resets after a day"
# The service gives up by stopping cleanly with exit code 1, which SCM only counts as a failure with this flag.
$failureFlag = & "$env:SystemRoot\System32\sc.exe" qfailureflag $serviceName 2>&1 | Out-String
Assert-That ($failureFlag -match 'NONCRASH_FAILURES\s*:\s*TRUE') `
    "SCM failure actions also run for a stop with a failure exit code"

# Jenkins:Service, applied by the same custom action (issues #133/#134): read back from the SCM's own registry
# key, for the same reason as the failure actions above. The pre-shutdown timeout is the default stop timeout
# (10 s) plus the 15 s margin; the other two come from the properties passed to the install.
function Assert-ServiceLifecycle([string]$When) {
    $key = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName" -ErrorAction SilentlyContinue
    Assert-That ($key.PreshutdownTimeout -eq 25000) `
        "SCM pre-shutdown timeout is 25000 ms $When - found '$($key.PreshutdownTimeout)'"
    Assert-That ($key.DelayedAutostart -eq 1) "delayed automatic start is on $When (JENKINS_DELAYED_AUTO_START=1)"
    Assert-That (@($key.DependOnService) -contains 'Tcpip') `
        "the service depends on Tcpip $When (JENKINS_SERVICE_DEPENDENCIES=Tcpip)"
}
Assert-ServiceLifecycle -When 'after install'
# The low-privilege service account must be able to WRITE here: this is where agent.jar is cached, the
# logs are written, the secret file lives and the agent -workDir is created. The folder's DACL is its own
# (DataDirectoryAcl, #166 A2): inheritance from %ProgramData% is OFF, because that parent lets every local user
# create files and own them, and SYSTEM/Administrators get explicit full control in its place.
$dataAcl = Get-Acl -Path $dataFolder
$serviceAccount = "NT SERVICE\$serviceName"   # the installer's default identity; the suite overrides nothing
$serviceAce = @($dataAcl.Access | Where-Object {
        $_.IdentityReference.Value -eq $serviceAccount -and $_.AccessControlType -eq 'Allow'
    })
Assert-That ($serviceAce.Count -gt 0) `
    "the service account is granted access to the data folder (GrantDataAccess replaced util:PermissionEx)"
Assert-That ([bool]($serviceAce.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Write)) `
    "that grant includes Write - the service must be able to cache agent.jar and write its logs"
Assert-That ($dataAcl.AreAccessRulesProtected) `
    "the data folder does not inherit from its parent (a local user could otherwise plant files in it)"
foreach ($privileged in 'NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators') {
    Assert-That (@($dataAcl.Access | Where-Object {
                $_.IdentityReference.Value -eq $privileged -and $_.AccessControlType -eq 'Allow' -and
                $_.FileSystemRights -eq [System.Security.AccessControl.FileSystemRights]::FullControl
            }).Count -gt 0) "$privileged keeps full control of the data folder"
}
Assert-That (@($dataAcl.Access | Where-Object { $_.IdentityReference.Value -eq 'BUILTIN\Users' }).Count -eq 0) `
    "no entry for BUILTIN\Users on the data folder"

# The config file holds the secret (#166 A1): its own DACL, SYSTEM and Administrators full control, the service
# account Read, and nothing for Users.
$configAcl = Get-Acl -Path $configPath
Assert-That ($configAcl.AreAccessRulesProtected) "appsettings.json does not inherit from the install folder"
Assert-That (@($configAcl.Access | Where-Object { $_.IdentityReference.Value -eq 'BUILTIN\Users' }).Count -eq 0) `
    "no entry for BUILTIN\Users on appsettings.json"
$configService = @($configAcl.Access | Where-Object {
        $_.IdentityReference.Value -eq $serviceAccount -and $_.AccessControlType -eq 'Allow' })
Assert-That ($configService.Count -eq 1 -and
    -not ($configService[0].FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData)) `
    "the service account may read appsettings.json but not write it"

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 2. Operator edits the config, then upgrades to $v2Version ==="

# (a) an edited in-schema value that must survive; (b) a schema key removed, standing in for a config
# written by an older version, which the reconcile must re-add at its default; (c) an unknown key that
# must be pruned.
$raw = Get-Content $configPath -Raw | ConvertFrom-Json
$raw.Jenkins.Logging.RetainedLogs = 9
$raw.Jenkins.Connection.PSObject.Properties.Remove('ControllerCertThumbprint')
$raw.Jenkins.Logging | Add-Member -NotePropertyName 'NoSuchSetting' -NotePropertyValue 'remove-me'
$raw | ConvertTo-Json -Depth 8 | Set-Content $configPath -Encoding utf8

# Uninstall now purges the data folder, and a major upgrade removes the OLD product first
# (MajorUpgrade Schedule="afterInstallInitialize") - so if the purge is not correctly gated on
# NOT UPGRADINGPRODUCTCODE, an upgrade silently destroys the operator's logs and the cached agent.jar.
# This file is planted before the upgrade and checked after it.
$sentinel = Join-Path $dataFolder 'operator-data.txt'
Set-Content -Path $sentinel -Value 'operator data that must survive an upgrade and die on uninstall' -Encoding utf8

# NO properties. An upgrade must not need to be told the URL, the data folder or - above all - the agent
# secret: the wizard no longer asks for them, so a scripted upgrade must not have to supply them either.
# This is also the stronger assertion. Passing the same values on both runs made a preserved value
# indistinguishable from a re-written one; withholding them means every check below can only pass if
# UpgradeConfig really did reconcile the config that was already on disk.
Invoke-Msi -LogName 'upgrade-v2' -Arguments @('/i', $V2Msi)

$cfg = Get-InstalledConfig -Path $configPath
Assert-That ($null -ne $cfg) "appsettings.json still exists after the upgrade"
Assert-That ($cfg.Jenkins.Logging.RetainedLogs -eq 9) "an operator's edited value survives the upgrade"
Assert-That ($cfg.Jenkins.Connection.AgentName -eq 'ci-node') "an unrelated value survives the upgrade"
Assert-That ($cfg.Jenkins.Connection.Url -eq $controllerUrl) `
    "Connection:Url survives an upgrade that was never given JENKINS_URL"
Assert-That ($cfg.Jenkins.Agent.DataDirectory -eq $dataFolder) `
    "Agent:DataDirectory survives an upgrade that was never given DATAFOLDER"
Assert-That ($cfg.Jenkins.Secret.Value -eq 'ci-smoke-secret') `
    "the secret survives an upgrade that was never given JENKINS_SECRET"
Assert-That ($null -ne $cfg.Jenkins.Connection.PSObject.Properties['ControllerCertThumbprint']) `
    "a schema key missing from the old config is re-added by the reconcile"
Assert-That ($null -eq $cfg.Jenkins.Logging.PSObject.Properties['NoSuchSetting']) `
    "a key the schema does not define is pruned"

Assert-That (Test-Path $sentinel) "the data folder SURVIVES an upgrade (the purge must be gated on NOT UPGRADINGPRODUCTCODE)"

# The upgrade was given no DATAFOLDER, so it had to recover the recorded one. If it fell back to the default
# instead, the DataFolderAcl component would create and ACL a stray %ProgramData%\JenkinsAsService - granting
# the service account write on a folder nothing uses, which uninstall's purge (it reads DataDirectory out of
# the config) would then leave behind for good. Nothing here should ever create the default path.
$strayDataFolder = Join-Path $env:ProgramData 'JenkinsAsService'
Assert-That (-not (Test-Path $strayDataFolder)) `
    "no stray default data folder at $strayDataFolder - the recorded DATAFOLDER was recovered"
Assert-That ((Get-RecordedLocation -Platform $Platform -Name 'InstallPath') -eq "$installFolder\") `
    "the recorded install location survives the upgrade and still points at the real folder"
Assert-That ((Get-RecordedLocation -Platform $Platform -Name 'DataPath') -eq "$dataFolder\") `
    "the recorded data location survives the upgrade"

$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
Assert-That ($null -ne $service -and $service.Status -eq 'Running') "service is Running after the upgrade"
# The upgrade passed no properties: ConfigureRecovery re-applies Jenkins:Service from the preserved config to
# the freshly registered service, so the settings survive rather than reverting to the SCM defaults.
Assert-ServiceLifecycle -When 'after the upgrade'

# Unconditional: an absent product is a failure, not a reason to skip the check. The previous `if ($installed)`
# guard meant a lookup that found nothing silently reported success.
$installedVersion = Get-InstalledVersion -DisplayName $productName
Assert-That ($installedVersion -eq $v2Version) `
    "installed product version is $v2Version (in-place upgrade, not side-by-side) - found '$installedVersion'"

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 3. Uninstall ==="

# The sentinel planted before the upgrade is still there, and now has to disappear: uninstall removes BOTH
# trees. The service is running and holds its own agent.log open, so the data folder is deliberately probed
# with an inert file - a handle the service happens to hold would otherwise confuse the result.
Assert-That (Test-Path $sentinel) "sentinel is present going into the uninstall (guards the assertion below)"

$uninstallLog = Get-MsiLogPath -Name 'uninstall'
$code = Invoke-Msiexec -Arguments @('/x', $V2Msi) -LogPath $uninstallLog
Assert-InstallerSucceeded -ExitCode $code -LogPath $uninstallLog -Activity 'msiexec'
Assert-UninstallClean -ExitCode $code -LogPath $uninstallLog -Activity 'the uninstall'

Assert-That ($null -eq (Get-Service -Name $serviceName -ErrorAction SilentlyContinue)) "service is removed"
Assert-That (-not (Test-Path $configPath)) "appsettings.json is removed from the install folder"
Assert-That (-not (Test-Path $installFolder)) "the install folder is removed"
Assert-That (-not (Test-Path $dataFolder)) "the data folder is removed, with the logs, agent.jar and work tree"

# The location key is a tracked component, so a genuine uninstall takes it with everything else. Leaving it
# would point the next fresh install at a folder that no longer exists.
Assert-That ($null -eq (Get-RecordedLocation -Platform $Platform -Name 'InstallPath')) `
    "the recorded install location is removed - a later fresh install must not inherit a dead path"

# --------------------------------------------------------------------------------------------------
Complete-AssertionReport -Subject 'MSI lifecycle'
