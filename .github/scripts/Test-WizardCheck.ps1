<#
.SYNOPSIS
    Runs the wizard's check-before-Next custom action (issue #141) out of each built package and asserts what it
    reports.

.DESCRIPTION
    The wizard is never driven in CI - the lifecycle suites install with /quiet, which shows no dialog and so never
    presses Next - and a native DLL custom action that fails to load is, by design (Return="ignore"), silent. So
    nothing else would notice a DLL that does not load, exports the wrong name, or never sets JAS_CHECK_PROBLEM.

    This opens each package as an installer session WITHOUT installing it (OpenPackage; no install is started),
    sets the config page's properties, runs the action the Next button runs with DoAction, and reads the result:
      1. a loopback port that answers and a folder holding java.exe -> no problem (and the MSI log shows it ran)
      2. a released loopback port -> "cannot reach Jenkins"
      3. a folder without java.exe -> "java.exe was not found"
      4. a released port with JENKINS_PROXY set -> no problem (the install checks the route through the proxy)
      5. a java.exe folder typed with spaces, a trailing quote and backslash -> no problem (trimmed as the install does)
      6. a released port with HTTPS_PROXY set -> no problem (a system proxy may carry the URL)

    A DLL runs only on silicon that can execute it: on an x64 runner the x64 and x86 packages, on windows-11-arm
    all three (x64 and x86 under emulation). Pass only packages this host can run.
#>
[CmdletBinding()]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingWriteHost', '', Justification = 'Intentional CI transcript output')]
param(
    [Parameter(Mandatory)][string[]]$Msi
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'MsiTestHelpers.psm1') -Force

$action = 'JasCheckWizardInputs'
$work = Join-Path ([IO.Path]::GetTempPath()) ("jas-wizardcheck-{0}" -f [guid]::NewGuid().ToString('N'))
$withJava = Join-Path $work 'jdk\bin'
$withoutJava = Join-Path $work 'empty'
$null = New-Item -ItemType Directory -Path $withJava, $withoutJava -Force
# Only its presence is checked, never its content.
Set-Content -LiteralPath (Join-Path $withJava 'java.exe') -Value 'not a real java.exe'

# Runs the action in a session of $Path with $Properties set, and returns JAS_CHECK_PROBLEM and the session log.
function Invoke-WizardCheck {
    param([string]$Path, [hashtable]$Properties, [string]$Log)

    $installer = New-Object -ComObject WindowsInstaller.Installer
    $session = $null
    try {
        [void]$installer.GetType().InvokeMember('UILevel', 'SetProperty', $null, $installer, @(2)) # msiUILevelNone
        [void]$installer.GetType().InvokeMember('EnableLog', 'InvokeMethod', $null, $installer, @('voicewarmupx', [string]$Log))
        # Flags 0, NOT 1 (msiOpenPackageFlagsIgnoreMachineState): that flag opens a restricted engine, which refuses
        # every custom action ("not permitted in a restricted engine", DoAction status 0). A session opened this way
        # runs only what DoAction is asked to; nothing is installed.
        $session = $installer.GetType().InvokeMember('OpenPackage', 'InvokeMethod', $null, $installer, @([string]$Path, 0))
        foreach ($name in $Properties.Keys) {
            # [string]: Join-Path's result is a PSObject-wrapped string, which COM refuses (DISP_E_TYPEMISMATCH).
            [void]$session.GetType().InvokeMember('Property', 'SetProperty', $null, $session, @([string]$name, [string]$Properties[$name]))
        }
        # [void] above: a COM setter returns null, which PowerShell would emit into this function's output.
        $status = $session.GetType().InvokeMember('DoAction', 'InvokeMethod', $null, $session, @($action))
        $problem = [string]$session.GetType().InvokeMember('Property', 'GetProperty', $null, $session, @('JAS_CHECK_PROBLEM'))
        # Read back what was set, so a failure shows whether the inputs reached the session at all.
        $seen = ($Properties.Keys | Sort-Object | ForEach-Object {
                '{0}={1}' -f $_, [string]$session.GetType().InvokeMember('Property', 'GetProperty', $null, $session, @([string]$_))
            }) -join '; '
        return [pscustomobject]@{ Status = $status; Problem = $problem; Seen = $seen }
    }
    finally {
        if ($null -ne $session) { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($session) }
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    }
}

# A loopback port nothing listens on: bound, read, released. Never DNS, like the unit tests' TestVerifiers.
function Get-ReleasedPort {
    $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $probe.Start()
    try { return ([Net.IPEndPoint]$probe.LocalEndpoint).Port }
    finally { $probe.Stop() }
}

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
try {
    $open = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $closed = Get-ReleasedPort

    foreach ($path in $Msi) {
        $name = '{0}/{1}' -f (Split-Path (Split-Path $path -Parent) -Leaf), (Split-Path $path -Leaf)
        Write-Host "$name"
        $base = @{ JENKINS_SECRET = 'not-a-real-secret' }
        $cases = @(
            @{
                Label = 'reachable URL, java.exe present'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$open/"; JENKINS_JAVA_PATH = $withJava }
                Check = { param($r) $r.Problem -eq '' -and $r.Log -match 'JasWizardCheck: Jenkins answered at' }
                Want  = 'no problem, and the log shows the check ran'
            }
            @{
                Label = 'unreachable URL'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$closed/" }
                Check = { param($r) $r.Problem -like "Jenkins URL: cannot reach Jenkins at '127.0.0.1' on port $closed*" }
                Want  = 'cannot reach Jenkins'
            }
            @{
                Label = 'java.exe missing'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$open/"; JENKINS_JAVA_PATH = $withoutJava }
                Check = { param($r) $r.Problem -like 'Java Path: java.exe was not found*' -and $r.Problem -notlike '*Jenkins URL*' }
                Want  = 'java.exe was not found, and nothing about the URL'
            }
            @{
                Label = 'unreachable URL behind a proxy'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$closed/"; JENKINS_PROXY = 'http://127.0.0.1:3128' }
                Check = { param($r) $r.Problem -eq '' -and $r.Log -match 'JasWizardCheck: JENKINS_PROXY is set' }
                Want  = 'no problem: the install checks through the proxy'
            }
            @{
                # What a typed path can carry and update-secret's SanitizePathArgument removes: the page must agree.
                Label = 'java.exe present, path padded with spaces, a trailing quote and backslash'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$open/"; JENKINS_JAVA_PATH = "  $withJava\`"  " }
                Check = { param($r) $r.Problem -eq '' }
                Want  = 'no problem: the path is trimmed as the install trims it'
            }
            @{
                # JENKINS_PROXY empty means the system proxy, which the install's probe routes through.
                Label = 'unreachable URL with HTTPS_PROXY set'
                Set   = @{ JENKINS_URL = "http://127.0.0.1:$closed/" }
                Env   = @{ HTTPS_PROXY = 'http://127.0.0.1:3128' }
                Check = { param($r) $r.Problem -eq '' -and $r.Log -match 'HTTPS_PROXY is set and may carry the URL' }
                Want  = 'no problem: a system proxy may carry the URL'
            }
        )

        $index = 0
        foreach ($case in $cases) {
            $index++
            $log = Join-Path $work ("{0}-{1}.log" -f [guid]::NewGuid().ToString('N'), $index)
            $properties = $base.Clone()
            foreach ($key in $case.Set.Keys) { $properties[$key] = $case.Set[$key] }
            $envNames = if ($case.ContainsKey('Env')) { @($case.Env.Keys) } else { @() }
            foreach ($key in $envNames) { [Environment]::SetEnvironmentVariable($key, $case.Env[$key], 'Process') }
            try {
                $result = Invoke-WizardCheck -Path $path -Properties $properties -Log $log
                $text = if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Raw } else { '' }
                # 1 = msiDoActionStatusSuccess. Anything else means the DLL never ran, and every case below would read an
                # empty JAS_CHECK_PROBLEM - which two of them would wrongly accept.
                Assert-That ($result.Status -eq 1) "${name}: $($case.Label) -> DoAction ran the action (status: $($result.Status))"
                $result | Add-Member -NotePropertyName Log -NotePropertyValue $text
                $passed = [bool](& $case.Check $result)
                Assert-That $passed "${name}: $($case.Label) -> $($case.Want) (got: '$($result.Problem)')"
                if (-not $passed) {
                    # msiDoActionStatus: 0 no action, 1 success, 2 user exit, 3 failure, 4 suspend, 5 finished.
                    Write-Host "    DoAction status: $($result.Status); session saw: $($result.Seen)"
                    $text -split "`r?`n" |
                        Where-Object { $_ -match 'JasWizardCheck|JasCheckWizardInputs|CustomAction|Error \d|Note: 1: |DoAction' } |
                        Select-Object -Last 25 | ForEach-Object { Write-Host "    | $_" }
                    if (-not $text) { Write-Host '    (no MSI log was written)' }
                }
            }
            catch {
                Assert-That $false "${name}: $($case.Label) -> the action ran ($($_.Exception.Message))"
            }
            finally {
                foreach ($key in $envNames) { [Environment]::SetEnvironmentVariable($key, $null, 'Process') }
            }
        }
    }
}
finally {
    $listener.Stop()
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Complete-AssertionReport -Subject 'wizard check'
