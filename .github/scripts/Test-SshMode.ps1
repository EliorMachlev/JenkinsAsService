<#
.SYNOPSIS
    End-to-end test of an Ssh-mode install (#113): the MSI against a real OpenSSH Server and a real ssh logon.

.DESCRIPTION
    The unit tests drive SshSetup through a fake ISshHost, so everything that only a real machine can answer was
    unverified: that the OpenSSH Server capability installs from inside an MSI transaction, that sshd accepts the
    agent block, that the __PROGRAMDATA__ token in its AuthorizedKeysFile resolves to the keys file the installer
    writes, and that the controller can then actually log on with its key. This suite answers those questions on a
    throwaway runner, playing the controller itself with a key pair it generates.

    Asserted here:
      * a setup-ssh failure (a domain account that does not exist) fails the install and rolls the sshd changes
        back, with the reason in the Application event log
      * a failure after setup-ssh's writes (sshd cannot bind a port this script holds) rolls the keys file and the
        sshd_config block back, leaving sshd_config as it was
      * a failure after SetupSsh succeeded (an action added to a copy of the package) is undone by the MSI's
        RollbackSetupSsh: the firewall rule, the keys file and the block go, sshd_config is as it was
      * a fresh Ssh-mode install: sshd installed, automatic and running; the agent account created; the keys file
        holding the controller's key; the agent block in sshd_config; sshd -T's effective config for the account
        naming that keys file with public-key logon only; the firewall rule; Mode = Ssh; the service
        running
      * the controller's logon: ssh with the private key runs a command as the agent account, including java.exe;
        sshd offers the account public-key logon only
      * setup-ssh re-run by hand: idempotent, and its verification passes against the real sshd (banner, java.exe);
        a --java-path without java.exe fails it
      * uninstall removes the block, the keys file and the firewall rule, and the key no longer logs on; the
        account and OpenSSH Server stay, as documented, and setup-ssh's record still names what it added
      * a reinstall, then an uninstall with JENKINS_SSH_REMOVE_SERVER / _RESTORE_SHELL / _DELETE_ACCOUNT = 1:
        the account is deleted, the default shell is back to what it was before the first install, and OpenSSH
        Server is removed if setup-ssh installed it (kept if the runner had it)
#>
[CmdletBinding()]
# Write-Host is deliberate: this writes a human-readable PASS/FAIL transcript to the CI console (see
# Test-MsiLifecycle.ps1 for why the alternatives are wrong here).
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingWriteHost', '', Justification = 'Intentional CI transcript output')]
param(
    [Parameter(Mandatory)][string]$Msi,
    # Fresh: OpenSSH Server is removed first, so the MSI installs it (minutes). Existing: the image's server stays, and
    # the rollback cases 1b and 1c run too. CI runs both, side by side.
    [ValidateSet('Fresh', 'Existing')][string]$Server = 'Fresh',
    # Where to put the controller's key pair and known_hosts file; RUNNER_TEMP on CI.
    [string]$WorkFolder = (Join-Path ($env:RUNNER_TEMP ?? [IO.Path]::GetTempPath()) 'jas-ssh')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'MsiTestHelpers.psm1') -Force

$installFolder = Get-JasDefaultInstallFolder -Platform x64
$exe = Join-Path $installFolder 'JenkinsAsService.exe'
$configPath = Join-Path $installFolder 'appsettings.json'
$serviceName = Get-JasServiceName
$eventSource = 'JenkinsAsService'
$account = 'jenkins'
$sshDir = Join-Path $env:ProgramData 'ssh'
$sshdConfig = Join-Path $sshDir 'sshd_config'
$keysFile = Join-Path $sshDir 'jenkinsasservice_authorized_keys'

# A snapshot's copies (*.jenkinsasservice.undo / .rollback) and markers. Not sshd_config.jenkinsasservice.bak: every
# config swap keeps the previous file there on purpose.
function Get-SnapshotCopy {
    @(Get-ChildItem -Path $sshDir -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '\.jenkinsasservice\.(undo|rollback)$|^jenkinsasservice_(undo|rollback)\.txt$' } |
        ForEach-Object Name)
}
$blockMarker = '# BEGIN JenkinsAsService agent'
$firewallRule = 'JenkinsAsService SSH agent'
$recordFile = Join-Path $sshDir 'jenkinsasservice_setup.txt'
$shellKey = 'HKLM:\SOFTWARE\OpenSSH'
$openSsh = Join-Path $env:SystemRoot 'System32\OpenSSH'
$sshExe = Join-Path $openSsh 'ssh.exe'
$sshdExe = Join-Path $openSsh 'sshd.exe'
# The first install may add the OpenSSH Server capability, which takes Windows 8 to 15 minutes. Keep this under the
# step limit in build.yml (35 minutes), with room for the rest of the suite (about 5).
$installTimeoutSeconds = 1500

# Runs a native tool and returns its exit code and its stdout+stderr as one string. Stderr is data here (ssh -v,
# java -version), so it must not trip $ErrorActionPreference. Empty arguments are real ones (ssh-keygen -N "").
function Invoke-Tool {
    param([Parameter(Mandatory)][string]$FilePath, [Parameter(Mandatory)][AllowEmptyString()][string[]]$Arguments)
    $ErrorActionPreference = 'Continue'
    $output = (& $FilePath @Arguments 2>&1 | ForEach-Object { "$_" }) -join "`n"
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
}

function Test-ProductInstalled {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    return $null -ne (Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -eq 'Jenkins Agent Service' } |
            Select-Object -First 1)
}

# The Application-log events this product wrote since $Since, as text (message and insertion strings: see
# Test-MsiLifecycle.ps1 for why both).
function Get-ProductEvent {
    param([Parameter(Mandatory)][datetime]$Since)
    @(try {
            Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $Since } -ErrorAction Stop |
                Where-Object { $_.ProviderName -eq $eventSource } |
                ForEach-Object { (@($_.Message) + @($_.Properties | ForEach-Object { $_.Value })) -join ' ' }
        }
        catch { Write-Host "  Get-WinEvent: $($_.Exception.Message)" })
}

function Test-BlockPresent {
    return (Test-Path $sshdConfig) -and (Get-Content -Path $sshdConfig -Raw).Contains($blockMarker)
}

function Test-FirewallRule {
    return $null -ne (Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue)
}

# Runs a command line as SYSTEM through a one-off scheduled task. sshd -T needs it: it resolves the account's groups
# for the stock "Match Group administrators" block with an S4U logon, which an elevated administrator may not make
# ("ga_init, unable to resolve user"); the MSI's custom actions run as SYSTEM. Invoke-AsSystemDetached returns at once (the
# sshd -d diagnostic must be listening while ssh connects); Wait-AsSystem collects the exit code and output.
$systemTaskName = 'JenkinsAsService SSH verification'
$systemOutFile = Join-Path $WorkFolder 'as-system.txt'

function Invoke-AsSystemDetached {
    param([Parameter(Mandatory)][string]$CommandLine)
    Remove-Item -Path $systemOutFile -Force -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /s /c `"$CommandLine > `"$systemOutFile`" 2>&1`""
    Register-ScheduledTask -TaskName $systemTaskName -Action $action -User 'NT AUTHORITY\SYSTEM' -RunLevel Highest -Force | Out-Null
    $started = (Get-Date).AddSeconds(-2)
    Start-ScheduledTask -TaskName $systemTaskName
    return $started
}

function Wait-AsSystem {
    param([Parameter(Mandatory)][datetime]$Started, [int]$TimeoutSeconds = 120)
    try {
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        do {
            Start-Sleep -Milliseconds 500
            $info = Get-ScheduledTaskInfo -TaskName $systemTaskName
            $done = $info.LastRunTime -ge $Started -and (Get-ScheduledTask -TaskName $systemTaskName).State -ne 'Running'
        } until ($done -or (Get-Date) -gt $deadline)
        if (-not $done) { Stop-ScheduledTask -TaskName $systemTaskName -ErrorAction SilentlyContinue }
        $output = if (Test-Path $systemOutFile) { (Get-Content -Path $systemOutFile -Raw) ?? '' } else { '' }
        $code = if ($done) { [int]$info.LastTaskResult } else { -1 }
        return [pscustomobject]@{ ExitCode = $code; Output = $output.Replace("`r`n", "`n") }
    }
    finally {
        Unregister-ScheduledTask -TaskName $systemTaskName -Confirm:$false -ErrorAction SilentlyContinue
    }
}

function Invoke-AsSystem {
    param([Parameter(Mandatory)][string]$CommandLine)
    return Wait-AsSystem -Started (Invoke-AsSystemDetached -CommandLine $CommandLine)
}

# sshd's own account of the logons since $Since (OpenSSH for Windows logs to OpenSSH/Operational), for a failure.
function Write-SshdLog {
    param([Parameter(Mandatory)][datetime]$Since)
    try {
        Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; StartTime = $Since } -ErrorAction Stop |
            Sort-Object TimeCreated | Select-Object -Last 40 | ForEach-Object { Write-Host "    sshd: $($_.Message)" }
    }
    catch { Write-Host "  OpenSSH/Operational: $($_.Exception.Message)" }
    # A SyslogFacility LOCAL0 config logs to a file instead.
    $logFile = Join-Path $env:ProgramData 'ssh\logs\sshd.log'
    if (Test-Path -LiteralPath $logFile) {
        Get-Content -LiteralPath $logFile -Tail 40 | ForEach-Object { Write-Host "    sshd.log: $_" }
    }
}

# The controller's side: ssh as the agent account with the private key, never prompting.
function Invoke-AgentSsh {
    param([Parameter(Mandatory)][string[]]$Command, [string[]]$Options = @())
    $arguments = @('-i', $privateKey, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'ConnectTimeout=15',
        '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHosts") + $Options + @("$account@localhost") + $Command
    return Invoke-Tool -FilePath $sshExe -Arguments $arguments
}

# Runs one MSI SQL statement on a database opened for writing; ? markers take $Values (an int is an integer field).
# A SELECT returns its rows' first two fields as Action and Sequence, which is all 1c reads.
function Invoke-MsiSql {
    param([Parameter(Mandatory)]$Installer, [Parameter(Mandatory)]$Database, [Parameter(Mandatory)][string]$Sql, [object[]]$Values = @())
    $view = $Database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $Database, @([string]$Sql))
    try {
        $record = $null
        if ($Values.Count -gt 0) {
            $record = $Installer.GetType().InvokeMember('CreateRecord', 'InvokeMethod', $null, $Installer, @($Values.Count))
            for ($i = 0; $i -lt $Values.Count; $i++) {
                # Plain [int]/[string]: a PSObject-wrapped value (cmdlet output) is a COM type mismatch.
                $field, $value = if ($Values[$i] -is [int]) { 'IntegerData', [int]$Values[$i] } else { 'StringData', [string]$Values[$i] }
                $record.GetType().InvokeMember($field, 'SetProperty', $null, $record, @([int]($i + 1), $value)) | Out-Null
            }
        }
        # Execute takes the record, or no argument at all: a null one is a COM type mismatch.
        $executeArgs = if ($null -ne $record) { @($record) } else { $null }
        $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $executeArgs) | Out-Null
        $rows = @()
        while ($Sql -like 'SELECT*') {
            $row = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
            if ($null -eq $row) { break }
            $rows += [pscustomobject]@{
                Action   = $row.GetType().InvokeMember('StringData', 'GetProperty', $null, $row, @(1))
                Sequence = [int]$row.GetType().InvokeMember('IntegerData', 'GetProperty', $null, $row, @(2))
            }
        }
        return $rows
    }
    catch { throw "MSI SQL failed: $Sql ($($_.Exception.InnerException.Message ?? $_.Exception.Message))" }
    finally {
        $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
        if ($null -ne $record) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($record) }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    }
}

# --------------------------------------------------------------------------------------------------
Write-Host '=== 0. Machine and controller key ==='
$capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
Write-Host "  OpenSSH Server on the runner image: $($capability.State)"
if ($Server -eq 'Existing' -and $capability.State -ne 'Installed') {
    throw 'The runner image has no OpenSSH Server; the existing-server run cannot start.'
}
if ($Server -eq 'Fresh' -and $capability.State -eq 'Installed') {
    # The image ships OpenSSH Server. Removed (with %ProgramData%\ssh) so that the run covers what a fresh machine
    # sees: setup-ssh installing the capability, making the folder ahead of sshd, and remove-ssh removing it again.
    # The case of a server that was there before (and stays) is the Existing run.
    Write-Host '  Removing it, and its folder, so the run starts from a machine without OpenSSH Server...'
    $removeStart = Get-Date
    Stop-Service -Name sshd -Force -ErrorAction SilentlyContinue
    Remove-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
    Remove-Item -Path $sshDir -Recurse -Force -ErrorAction SilentlyContinue
    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0'
    Write-Host "  Removed in $([int]((Get-Date) - $removeStart).TotalSeconds) s; now: $($capability.State)"
    if ($capability.State -eq 'Installed' -or (Test-Path $sshDir)) {
        throw "OpenSSH Server or $sshDir is still there; the fresh-machine run cannot start."
    }
}
Write-Host "  OpenSSH Server before the install: $($capability.State)"
Write-Host "  sshd service: $((Get-Service sshd -ErrorAction SilentlyContinue)?.Status ?? 'not registered')"
$serverBefore = $capability.State -eq 'Installed'
# setup-ssh makes %ProgramData%\ssh itself on a fresh install (before sshd's first start), as sshd would.
$sshDirBefore = Test-Path $sshDir
Write-Host "  $sshDir before the install: $(if ($sshDirBefore) { 'exists' } else { 'missing' })"
$shellBefore = (Get-ItemProperty -Path $shellKey -Name 'DefaultShell' -ErrorAction SilentlyContinue)?.DefaultShell
Write-Host "  OpenSSH default shell before the install: $($shellBefore ?? '(unset: cmd)')"

$javaHome = $env:JAVA_HOME
if (-not $javaHome) { $javaHome = Split-Path (Split-Path (Get-Command java.exe).Source -Parent) -Parent }
$javaBin = Join-Path $javaHome 'bin'
$javaExe = Join-Path $javaBin 'java.exe'
if (-not (Test-Path $javaExe)) { throw "No java.exe at $javaExe; the runner image is expected to have a JDK." }
Write-Host "  Java for the agent: $javaExe"

Remove-Item -Path $WorkFolder -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $WorkFolder -Force | Out-Null
$privateKey = Join-Path $WorkFolder 'controller_ed25519'
$publicKeyFile = "$privateKey.pub"
$knownHosts = Join-Path $WorkFolder 'known_hosts'
$keygen = Invoke-Tool -FilePath (Join-Path $openSsh 'ssh-keygen.exe') -Arguments @('-q', '-t', 'ed25519', '-N', '', '-C', 'ci-controller', '-f', $privateKey)
if ($keygen.ExitCode -ne 0) { throw "ssh-keygen failed: $($keygen.Output)" }
# ssh refuses a private key that anyone but its owner can read.
$me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls.exe $privateKey /inheritance:r /grant:r "${me}:F" | Out-Null
$publicKey = (Get-Content -Path $publicKeyFile -Raw).Trim()
$keyBlob = ($publicKey -split ' ')[1]

# Start-Process joins -ArgumentList without quoting, and the key line has spaces.
$sshProperties = @('JENKINS_CONNECTION_MODE=Ssh', "JENKINS_SSH_KEY=`"$publicKey`"", "JENKINS_JAVA_PATH=`"$javaBin`"")

# --------------------------------------------------------------------------------------------------
# A failure inside setup-ssh, after it changed sshd: a domain account must already exist, so this one fails the
# account step. The OpenSSH Server capability is installed by then (rollback keeps it, as documented).
Write-Host "`n=== 1a. A setup-ssh failure fails the install and rolls back ==="
$failStart = Get-Date
$log = Get-MsiLogPath -Name 'install-ssh-bad-account'
$code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
    -Arguments (@('/i', $Msi) + $sshProperties + @('JENKINS_SSH_ACCOUNT=NOSUCHDOMAIN\nobody', '/quiet', '/norestart', '/l*v', $log))
Assert-That (-not (Test-InstallerSuccess -ExitCode $code)) "the install fails (exit $code)"
Assert-That ((Get-Content -Path $log -Raw) -match 'SetupSsh returned actual error code 1') "the failing action is SetupSsh (see $log)"
Assert-That (-not (Test-ProductInstalled)) 'the product is not installed'
Assert-That (-not (Test-BlockPresent)) 'rollback left no agent block in sshd_config'
Assert-That (-not (Test-Path $keysFile)) 'rollback left no keys file'
Assert-That (-not (Test-FirewallRule)) 'rollback left no firewall rule'
$events = @(Get-ProductEvent -Since $failStart | Where-Object { $_ -match 'setup-ssh failed' })
Assert-That ($events.Count -gt 0) 'the setup-ssh transcript is in the Application event log'
if ($events.Count -gt 0) {
    Assert-That ($events[0] -match 'NOSUCHDOMAIN\\nobody was not found') "the event names the account: $($events[0])"
    Assert-That (-not $events[0].Contains($keyBlob)) 'the event does not contain the key'
}

# --------------------------------------------------------------------------------------------------
# Existing only: these two do not depend on who installed the server, and the Fresh run is long enough without them.
if ($Server -eq 'Existing') {
    # 1a fails before setup-ssh writes anything, so it cannot show that a rollback undoes the writes. This one fails
    # after them: the port is held (exclusively, on IPv4 and IPv6) by this script, so sshd cannot bind it and its restart
    # fails once the account, the keys file and the sshd_config block are in place. setup-ssh puts its own snapshot back
    # and RollbackSetupSsh then puts back the one SnapshotSsh took before the install.
    Write-Host "`n=== 1b. A failure after setup-ssh's writes rolls them back ==="
    $heldPort = 2299
    $holder = [Net.Sockets.Socket]::new([Net.Sockets.AddressFamily]::InterNetworkV6, [Net.Sockets.SocketType]::Stream, [Net.Sockets.ProtocolType]::Tcp)
    try {
        $holder.DualMode = $true
        $holder.ExclusiveAddressUse = $true
        $holder.Bind([Net.IPEndPoint]::new([Net.IPAddress]::IPv6Any, $heldPort))
        $holder.Listen(1)
        # sshd writes its stock sshd_config on its first start, which 1a may not have reached.
        $configBefore = if (Test-Path $sshdConfig) { Get-Content -Path $sshdConfig -Raw } else { $null }
        $log = Get-MsiLogPath -Name 'install-ssh-port-taken'
        $code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
            -Arguments (@('/i', $Msi) + $sshProperties + @("JENKINS_SSH_PORT=$heldPort", '/quiet', '/norestart', '/l*v', $log))
    }
    finally { $holder.Dispose() }
    Assert-That (-not (Test-InstallerSuccess -ExitCode $code)) "the install fails (exit $code)"
    Assert-That ((Get-Content -Path $log -Raw) -match 'SetupSsh returned actual error code 1') "the failing action is SetupSsh (see $log)"
    Assert-That ($null -ne (Get-LocalUser -Name $account -ErrorAction SilentlyContinue)) "setup-ssh got past its account step ($account exists; rollback keeps it)"
    Assert-That (-not (Test-ProductInstalled)) 'the product is not installed'
    Assert-That (-not (Test-BlockPresent)) 'rollback removed the agent block from sshd_config'
    if ($null -ne $configBefore) {
        Assert-That ((Get-Content -Path $sshdConfig -Raw) -eq $configBefore) 'rollback put sshd_config back as it was'
    }
    Assert-That (-not (Test-Path $sshdConfig) -or (Get-Content -Path $sshdConfig -Raw) -notmatch "(?m)^Port $heldPort\s*$") "rollback removed Port $heldPort"
    Assert-That (-not (Test-Path $keysFile)) 'rollback removed the keys file'
    Assert-That (-not (Test-FirewallRule)) 'rollback left no firewall rule'
    Assert-That ((Get-Content -Path $log -Raw) -notmatch 'RollbackSetupSsh returned actual error code') "RollbackSetupSsh succeeded (see $log)"
    $left = @(Get-SnapshotCopy)
    Assert-That ($left.Count -eq 0) ('rollback left no snapshot copies' + $(if ($left.Count) { ": $($left -join ', ')" }))

    # --------------------------------------------------------------------------------------------------
    # 1b's failure is inside setup-ssh, which puts its own snapshot back before RollbackSetupSsh runs, so it passes even
    # with that action broken. Here setup-ssh succeeds and the transaction fails afterwards: a copy of the package gets a
    # deferred action after SetupSsh that exits 3 when the firewall rule, the keys file and the sshd_config block are all
    # in place (proof setup-ssh made them) and 1 otherwise. Only RollbackSetupSsh can then take them away.
    Write-Host "`n=== 1c. A failure after SetupSsh succeeded: MSI rollback undoes it ==="
    $failingMsi = Join-Path $WorkFolder 'failing-after-setup-ssh.msi'
    Copy-Item -LiteralPath $Msi -Destination $failingMsi -Force
    $cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $probe = "/d /c netsh advfirewall firewall show rule name=`"$firewallRule`" >nul && if exist `"$keysFile`" " +
        "(findstr /c:`"$blockMarker`" `"$sshdConfig`" >nul && exit 3) & exit 1"
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $database = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @([string]$failingMsi, [int]1))
    try {
        $sequence = @(Invoke-MsiSql -Installer $installer -Database $database -Sql 'SELECT Action, Sequence FROM InstallExecuteSequence')
        $after = ($sequence | Where-Object Action -EQ 'SetupSsh').Sequence
        $finalize = ($sequence | Where-Object Action -EQ 'InstallFinalize').Sequence
        $taken = @($sequence.Sequence)
        $slot = ($finalize - 1)..($after + 1) | Where-Object { $_ -notin $taken } | Select-Object -First 1
        if ($null -eq $slot) { throw "No free InstallExecuteSequence number between SetupSsh ($after) and InstallFinalize ($finalize)." }
        # Type 50 (an exe named by a property) + 1024 (deferred) + 2048 (as SYSTEM, like SetupSsh).
        Invoke-MsiSql -Installer $installer -Database $database -Sql 'INSERT INTO Property (Property, Value) VALUES (?, ?)' -Values @('JasTestCmd', [string]$cmdExe) | Out-Null
        Invoke-MsiSql -Installer $installer -Database $database -Sql 'INSERT INTO CustomAction (Action, Type, Source, Target) VALUES (?, ?, ?, ?)' `
            -Values @('JasTestFail', [int]3122, 'JasTestCmd', [string]$probe) | Out-Null
        Invoke-MsiSql -Installer $installer -Database $database -Sql 'INSERT INTO InstallExecuteSequence (Action, Condition, Sequence) VALUES (?, ?, ?)' `
            -Values @('JasTestFail', 'NOT Installed', [int]$slot) | Out-Null
        $database.GetType().InvokeMember('Commit', 'InvokeMethod', $null, $database, $null) | Out-Null
    }
    finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($database)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
        $database = $installer = $null
        # Fetched rows are COM objects too; until they are collected the database stays open and msiexec gets a sharing
        # violation (1619).
        [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect()
    }
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        try { [IO.File]::Open($failingMsi, 'Open', 'Read', 'None').Dispose(); break }
        catch [IO.IOException] {
            if ((Get-Date) -gt $deadline) { throw "$failingMsi is still open after editing it: $($_.Exception.Message)" }
            Start-Sleep -Milliseconds 500
        }
    }
    Write-Host "  JasTestFail at sequence $slot (SetupSsh $after, InstallFinalize $finalize)"
    $configBefore = if (Test-Path $sshdConfig) { Get-Content -Path $sshdConfig -Raw } else { $null }
    $log = Get-MsiLogPath -Name 'install-ssh-fail-after-setup'
    $code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
        -Arguments (@('/i', $failingMsi) + $sshProperties + @('/quiet', '/norestart', '/l*v', $log))
    $logText = Get-Content -Path $log -Raw
    Assert-That ($code -eq 1603) "the install fails with 1603 (exit $code)"
    Assert-That ($logText -match 'CustomActionSchedule\(Action=SetupSsh,') "SetupSsh ran (see $log)"
    Assert-That ($logText -notmatch 'SetupSsh returned actual error code') "SetupSsh succeeded (see $log)"
    Assert-That ($logText -match 'JasTestFail returned actual error code 3') "setup-ssh had made the rule, the keys file and the block when the later action failed (see $log)"
    Assert-That ($logText -match 'CustomActionRollback\(Action=RollbackSetupSsh,') "RollbackSetupSsh ran (see $log)"
    Assert-That ($logText -notmatch 'RollbackSetupSsh returned actual error code') "RollbackSetupSsh succeeded: it is Return=ignore, so only the log shows a failure (see $log)"
    Assert-That (-not (Test-ProductInstalled)) 'the product is not installed'
    Assert-That (-not (Test-BlockPresent)) 'MSI rollback removed the agent block from sshd_config'
    if ($null -ne $configBefore) {
        Assert-That ((Get-Content -Path $sshdConfig -Raw) -eq $configBefore) 'MSI rollback put sshd_config back as it was'
    }
    Assert-That (-not (Test-Path $keysFile)) 'MSI rollback removed the keys file'
    Assert-That (-not (Test-FirewallRule)) 'MSI rollback removed the firewall rule'
    $left = @(Get-SnapshotCopy)
    Assert-That ($left.Count -eq 0) ('no snapshot copies are left' + $(if ($left.Count) { ": $($left -join ', ')" }))
}

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 1. Fresh Ssh-mode install ==="
$log = Get-MsiLogPath -Name 'install-ssh'
$installStart = Get-Date
$code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
    -Arguments (@('/i', $Msi) + $sshProperties + @('/quiet', '/norestart', '/l*v', $log))
if (-not (Test-InstallerSuccess -ExitCode $code)) {
    # setup-ssh's transcript is in the Application log, not the MSI log.
    Get-ProductEvent -Since $installStart | ForEach-Object { Write-Host "  event: $_" }
}
Assert-InstallerSucceeded -ExitCode $code -LogPath $log -Activity 'Ssh-mode install'
Assert-That (-not (Get-Content -Path $log -Raw).Contains($keyBlob)) 'the verbose MSI log does not contain the key (Hidden, HideTarget)'

$sshd = Get-Service sshd -ErrorAction SilentlyContinue
Assert-That ($null -ne $sshd -and $sshd.Status -eq 'Running') 'sshd is running'
Assert-That ($null -ne $sshd -and $sshd.StartType -eq 'Automatic') 'sshd starts automatically'
Assert-That ($null -ne (Get-LocalUser -Name $account -ErrorAction SilentlyContinue)) "the local account $account exists"
Assert-That ((Test-Path $keysFile) -and (Get-Content -Path $keysFile -Raw).Contains($keyBlob)) "$keysFile holds the controller's key"
if (Test-Path $keysFile) {
    $writers = @((Get-Acl -Path $keysFile).Access | Where-Object {
            $_.AccessControlType -eq 'Allow' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::WriteData) -and
            $_.IdentityReference.Value -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators)$' })
    Assert-That ($writers.Count -eq 0) "only SYSTEM and Administrators can write the keys file ($(($writers | ForEach-Object { $_.IdentityReference.Value }) -join ', '))"
}
Assert-That (Test-BlockPresent) 'sshd_config has the agent block'
Assert-That (Test-FirewallRule) "the firewall rule '$firewallRule' exists"
if (-not $sshDirBefore) {
    # Made by setup-ssh ahead of sshd: it must carry exactly what sshd's own first start would give it.
    # Compared by meaning: the owner, whether inheritance is blocked (P), and the set of ACEs. .NET writes the ACEs in
    # canonical order and drops AI (auto-inherited), which means nothing once P blocks inheritance.
    $dirSddl = (Get-Acl -Path $sshDir).GetSecurityDescriptorSddlForm('Owner, Access')
    $sshdSddl = 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)'
    $shape = {
        param([string] $sddl)
        if ($sddl -notmatch '^O:(?<owner>.+?)D:(?<flags>[A-Z]*)(?<aces>\(.*\))$') { return $sddl }
        $aces = @([regex]::Matches($Matches.aces, '\([^)]*\)') | ForEach-Object Value | Sort-Object) -join ''
        "O:$($Matches.owner) protected=$($Matches.flags.Contains('P')) $aces"
    }
    Assert-That ((& $shape $dirSddl) -eq (& $shape $sshdSddl)) "$sshDir has sshd's own owner and DACL ($dirSddl)"
}

# The question the unit tests cannot answer: does the real sshd read the keys file through __PROGRAMDATA__?
$effective = Invoke-AsSystem -CommandLine "`"$sshdExe`" -T -f `"$sshdConfig`" -C user=$account,host=localhost,addr=127.0.0.1"
Assert-That ($effective.ExitCode -eq 0) "sshd -T, as SYSTEM, shows the effective config for $account (exit $($effective.ExitCode))"
if ($effective.ExitCode -ne 0) { Write-Host "  sshd -T: $($effective.Output)" }
$keysLine = @($effective.Output -split "`n" | Where-Object { $_ -match '^authorizedkeysfile ' }) | Select-Object -First 1
Write-Host "  sshd -T: $keysLine"
Assert-That ("$keysLine" -match 'jenkinsasservice_authorized_keys') "sshd takes $account's keys from the installer's file"
Assert-That ($effective.Output -match '(?m)^passwordauthentication no') "sshd refuses password logon for $account"
Assert-That ($effective.Output -match '(?m)^authenticationmethods publickey') "sshd requires public-key logon for $account"

$cfg = Get-Content -Path $configPath -Raw | ConvertFrom-Json
Assert-That ($cfg.Mode -eq 'Ssh') 'Mode = Ssh in appsettings.json'
$service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
Assert-That ($null -ne $service -and $service.Status -eq 'Running') "service '$serviceName' is running (SSH health checks)"

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 2. The controller logs on ==="
$logonStart = Get-Date
$whoami = Invoke-AgentSsh -Command @('whoami')
Write-Host "  whoami: $($whoami.Output)"
if ($whoami.ExitCode -ne 0) {
    $verbose = Invoke-AgentSsh -Command @('whoami') -Options @('-vvv')
    $verbose.Output -split "`n" | Select-Object -Last 40 | ForEach-Object { Write-Host "    ssh: $_" }
    Write-SshdLog -Since $logonStart
    Write-Host '  keys file ACL:'
    & icacls.exe $keysFile | ForEach-Object { Write-Host "    $_" }
    Write-Host "  keys file starts: $(([IO.File]::ReadAllBytes($keysFile) | Select-Object -First 16 | ForEach-Object { $_.ToString('x2') }) -join ' ')"
    $effective.Output -split "`n" | Where-Object { $_ -match '^(allowusers|denyusers|allowgroups|denygroups|strictmodes|pubkeyauthentication|authorizedkeyscommand|pubkeyacceptedalgorithms) ' } |
        ForEach-Object { Write-Host "  sshd -T: $_" }
    # sshd's side: a second sshd in debug mode (one connection, then it exits) on another port, as SYSTEM.
    Write-Host '  sshd -ddd on port 2222:'
    $debugStart = Invoke-AsSystemDetached -CommandLine "`"$sshdExe`" -ddd -p 2222 -f `"$sshdConfig`""
    Start-Sleep -Seconds 3
    $null = Invoke-AgentSsh -Command @('whoami') -Options @('-p', '2222')
    $debug = Wait-AsSystem -Started $debugStart -TimeoutSeconds 30
    $debug.Output -split "`n" | Where-Object { $_ -notmatch 'debug3: (send|receive) packet' } | Select-Object -Last 80 |
        ForEach-Object { Write-Host "    sshd-d: $_" }
}
Assert-That ($whoami.ExitCode -eq 0 -and $whoami.Output -match "\\$account\s*$") "ssh with the controller's key runs as $account"
$java = Invoke-AgentSsh -Command @("`"$javaExe`" -version")
Write-Host "  java -version: $(($java.Output -split "`n")[0])"
Assert-That ($java.ExitCode -eq 0 -and $java.Output -match 'version') "the agent account can run $javaExe over ssh"
# What sshd offers once the key is withheld: "Authentications that can continue: publickey" and nothing else.
$offer = Invoke-AgentSsh -Command @('whoami') -Options @('-v', '-o', 'PubkeyAuthentication=no')
$methods = @($offer.Output -split "`n" | Where-Object { $_ -match 'Authentications that can continue: (.*)' } |
        ForEach-Object { $Matches[1].Trim() }) | Select-Object -First 1
Write-Host "  offered: $methods"
Assert-That ($offer.ExitCode -ne 0 -and "$methods" -eq 'publickey') "sshd offers $account public-key logon only"

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 3. setup-ssh re-run by hand (key rotation path) ==="
$rerun = Invoke-Tool -FilePath $exe -Arguments @('setup-ssh', '--key-file', $publicKeyFile, '--shell', 'keep', '--java-path', $javaBin)
$rerun.Output -split "`n" | ForEach-Object { Write-Host "    $_" }
Assert-That ($rerun.ExitCode -eq 0) "setup-ssh exits 0 (exit $($rerun.ExitCode))"
Assert-That ($rerun.Output -match 'already has the agent block') 'the block is left as it is'
Assert-That ($rerun.Output -match 'sshd answers on .*: SSH-2\.0-') "verification reads sshd's banner"
Assert-That ($rerun.Output.Contains("java.exe found: $javaExe")) 'verification finds java.exe'
Assert-That ($rerun.Output -match 'SSH agent ready') 'setup-ssh reports the agent ready'
Assert-That ($rerun.Output -notmatch '(?m)^Error:') 'no check failed'
# This run is an elevated administrator, not SYSTEM: sshd -T cannot resolve the account's groups here, so setup-ssh runs
# it as SYSTEM through a task of its own, which must be gone afterwards.
Assert-That ($rerun.Output -match 'running it through a one-time scheduled task') 'outside SYSTEM the effective-config check runs as SYSTEM'
Assert-That ($rerun.Output -notmatch 'sshd -T could not') 'the effective-config check passed'
$leftTasks = @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { $_.TaskName } | Where-Object { $_ -like 'JenkinsAsService sshd check*' })
Assert-That ($leftTasks.Count -eq 0) "setup-ssh leaves no scheduled task behind ($($leftTasks -join ', '))"
$badPipe = Invoke-Tool -FilePath $exe -Arguments @('sshd-config-report', '--pipe', 'other', '--user', $account)
Assert-That ($badPipe.ExitCode -eq 1) "sshd-config-report refuses a pipe that is not setup-ssh's (exit $($badPipe.ExitCode))"

$badJava = Invoke-Tool -FilePath $exe -Arguments @('setup-ssh', '--key-file', $publicKeyFile, '--shell', 'keep', '--java-path', $env:SystemRoot)
Assert-That ($badJava.ExitCode -eq 1) "setup-ssh fails for a --java-path without java.exe (exit $($badJava.ExitCode))"
Assert-That ($badJava.Output -match 'does not contain java\.exe') "it says why: $(($badJava.Output -split "`n" | Where-Object { $_ -match '^Error:' }) -join ' ')"

$rule = Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue
Assert-That ($null -ne $rule -and "$($rule.Profile)" -eq 'Domain, Private') "the default rule covers the Domain and Private profiles only (got '$($rule.Profile)')"

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 3b. A non-default port, a firewall rule for one address, and --firewall false ==="
$altPort = 2200
$moved = Invoke-Tool -FilePath $exe -Arguments @('setup-ssh', '--key-file', $publicKeyFile, '--shell', 'keep', '--port', "$altPort",
    '--firewall', '127.0.0.1', '--java-path', $javaBin)
$moved.Output -split "`n" | ForEach-Object { Write-Host "    $_" }
Assert-That ($moved.ExitCode -eq 0) "setup-ssh --port $altPort exits 0 (exit $($moved.ExitCode))"
if ($moved.ExitCode -ne 0 -and $moved.Output -match 'also admit TCP') {
    # What made setup-ssh count them, for the first few rules it named.
    foreach ($name in @([regex]::Matches($moved.Output.Substring($moved.Output.IndexOf('also admit TCP')), "'([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Select-Object -First 3)) {
        foreach ($r in @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName $name -ErrorAction SilentlyContinue)) {
            $app = $r | Get-NetFirewallApplicationFilter
            $port = $r | Get-NetFirewallPortFilter
            Write-Host ("    rule '{0}' id={1} owner={2} package={3} program={4} protocol={5} localport={6} profile={7} store={8}" -f
                $name, $r.Name, $r.Owner, $app.Package, $app.Program, $port.Protocol, ($port.LocalPort -join ','), $r.Profile, $r.PolicyStoreSourceType)
        }
    }
}
Assert-That ($moved.Output -match "sshd answers on .*:$altPort\b.*SSH-2\.0-") "verification reads sshd's banner on port $altPort"
Assert-That ((Get-Content -Path $sshdConfig -Raw) -match "(?m)^Port $altPort\s*$") "sshd_config has Port $altPort"
$rule = Get-NetFirewallRule -DisplayName $firewallRule -ErrorAction SilentlyContinue
$ports = if ($rule) { @($rule | Get-NetFirewallPortFilter).LocalPort } else { @() }
$remote = if ($rule) { @($rule | Get-NetFirewallAddressFilter).RemoteAddress } else { @() }
Assert-That (@($ports) -contains "$altPort") "the firewall rule opens port $altPort (got '$($ports -join ',')')"
Assert-That (@($remote) -contains '127.0.0.1') "the firewall rule admits 127.0.0.1 only (got '$($remote -join ',')')"
$onAlt = Invoke-AgentSsh -Command @('whoami') -Options @('-p', "$altPort")
Assert-That ($onAlt.ExitCode -eq 0) "the controller logs on at port $altPort (exit $($onAlt.ExitCode))"
$on22 = Invoke-AgentSsh -Command @('whoami') -Options @('-o', 'ConnectTimeout=5')
Assert-That ($on22.ExitCode -ne 0) "sshd no longer listens on port 22 (exit $($on22.ExitCode))"

$closed = Invoke-Tool -FilePath $exe -Arguments @('setup-ssh', '--key-file', $publicKeyFile, '--shell', 'keep', '--firewall', 'false',
    '--java-path', $javaBin)
Assert-That ($closed.ExitCode -eq 0) "setup-ssh --firewall false exits 0 (exit $($closed.ExitCode))"
Assert-That (-not (Test-FirewallRule)) 'setup-ssh --firewall false removes the rule an earlier run added'
Assert-That ((Get-Content -Path $sshdConfig -Raw) -match "(?m)^Port $altPort\s*$") 'a re-run without --port keeps the port'

# --------------------------------------------------------------------------------------------------
Write-Host "`n=== 4. Uninstall ==="
$log = Get-MsiLogPath -Name 'uninstall-ssh'
$code = Invoke-Msiexec -Arguments @('/x', $Msi) -LogPath $log
Assert-UninstallClean -ExitCode $code -LogPath $log -Activity 'Ssh-mode uninstall'
Assert-That (-not (Test-ProductInstalled)) 'the product is not installed'
Assert-That (-not (Test-BlockPresent)) 'the agent block is gone from sshd_config'
Assert-That (-not (Test-Path $keysFile)) 'the keys file is gone'
Assert-That (-not (Test-FirewallRule)) 'the firewall rule is gone'
Assert-That ((Get-Content -Path $sshdConfig -Raw) -notmatch "(?m)^Port $altPort\s*$") "sshd's own port is back (no Port $altPort)"
$after = Invoke-AgentSsh -Command @('whoami')
Assert-That ($after.ExitCode -ne 0) "the controller's key no longer logs on (exit $($after.ExitCode))"
Assert-That ($null -ne (Get-LocalUser -Name $account -ErrorAction SilentlyContinue)) "the account $account stays (documented)"
Assert-That ($null -ne (Get-Service sshd -ErrorAction SilentlyContinue)) 'OpenSSH Server stays (documented)'
# The rollbacks in steps 1a and 1b and this uninstall each left the record alone, so it still names what setup-ssh added.
$record = if (Test-Path $recordFile) { Get-Content -Path $recordFile -Raw } else { '' }
$accountSid = (Get-LocalUser -Name $account -ErrorAction SilentlyContinue).SID.Value
Assert-That ($record -match "(?m)^CreatedAccount=$([regex]::Escape($account))\|$([regex]::Escape([string]$accountSid))\s*$") "$recordFile still lists the account setup-ssh created, with its SID ($accountSid)"
Assert-That ($record -match "(?m)^InstalledServer=$(if ($serverBefore) { '0' } else { '1' })\s*$") "$recordFile says whether setup-ssh installed OpenSSH Server ($(-not $serverBefore))"

# --------------------------------------------------------------------------------------------------
# A reinstall finds the account and the server already there and adds neither; its uninstall can still remove them.
Write-Host "`n=== 5. Reinstall, then uninstall removing the server, the shell and the account ==="
$log = Get-MsiLogPath -Name 'reinstall-ssh'
$code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
    -Arguments (@('/i', $Msi) + $sshProperties + @('/quiet', '/norestart', '/l*v', $log))
Assert-InstallerSucceeded -ExitCode $code -LogPath $log -Activity 'Ssh-mode reinstall'
$profileFolder = (Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq (Get-LocalUser -Name $account).SID.Value })?.LocalPath

$since = Get-Date
$log = Get-MsiLogPath -Name 'uninstall-ssh-everything'
$code = Invoke-InstallerProcess -FilePath 'msiexec.exe' -TimeoutSeconds $installTimeoutSeconds -LogPath $log `
    -Arguments @('/x', $Msi, 'JENKINS_SSH_REMOVE_SERVER=true', 'JENKINS_SSH_RESTORE_SHELL=true', 'JENKINS_SSH_DELETE_ACCOUNT=true', '/quiet', '/norestart', '/l*v', $log)
Assert-UninstallClean -ExitCode $code -LogPath $log -Activity 'Ssh-mode uninstall with every removal'
$failures = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = $eventSource; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'remove-ssh failed' } | ForEach-Object { $_.Message })
Assert-That ($failures.Count -eq 0) "remove-ssh logged no failure: $($failures -join ' | ')"
Assert-That (-not (Test-ProductInstalled)) 'the product is not installed'
Assert-That ($null -eq (Get-LocalUser -Name $account -ErrorAction SilentlyContinue)) "the account $account setup-ssh created is deleted"
if ($profileFolder) {
    # A file still held open keeps the folder, which remove-ssh reports as a warning only.
    if (Test-Path $profileFolder) { Write-Host "  NOTE: the profile folder $profileFolder is still there" }
    else { Write-Host "  PASS: the profile folder $profileFolder is deleted" }
}
$shellAfter = (Get-ItemProperty -Path $shellKey -Name 'DefaultShell' -ErrorAction SilentlyContinue)?.DefaultShell
Assert-That ($shellAfter -eq $shellBefore) "the default shell is back to $($shellBefore ?? '(unset)') (got $($shellAfter ?? '(unset)'))"
$stateAfter = (Get-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0').State
if ($serverBefore) {
    Assert-That ("$stateAfter" -eq 'Installed') "OpenSSH Server, there before the install, stays (got $stateAfter)"
}
else {
    Assert-That ("$stateAfter" -ne 'Installed') "OpenSSH Server, which setup-ssh installed, is removed (got $stateAfter)"
}
Assert-That (-not (Test-Path $recordFile)) "$recordFile is deleted once nothing is left to undo"

Complete-AssertionReport -Subject 'SSH verification'
