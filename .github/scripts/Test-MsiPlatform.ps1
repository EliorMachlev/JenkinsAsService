<#
.SYNOPSIS
    Asserts that each MSI targets the architecture its filename and build claim.

.DESCRIPTION
    Guards a defect that shipped unnoticed in every release: both workflows build the installer project
    repeatedly from one directory, varying only MSBuild PROPERTIES (PublishDir, InstallerPlatform, Version).
    The up-to-date check does not track properties, so the second build finished in under a second and copied
    the FIRST package to the new output directory - the published x86 installer was a byte-identical x64
    package and could not install on a 32-bit machine.

    With a third architecture the blind spot gets worse, not better: an arm64 package that was silently a copy
    of the x64 one would install and RUN on every ARM64 machine, under emulation, looking entirely healthy
    while delivering none of the native performance the package exists to provide. So the content check looks
    for a duplicate among ALL the packages rather than comparing one chosen pair.

    The build now uses a separate intermediate directory per package, which fixes the cause. This checks the
    result, because nothing ever did: a fix that leaves the blind spot intact lets the defect return the
    moment someone edits the build steps.
#>
[CmdletBinding()]
# Write-Host is deliberate, matching Test-MsiLifecycle.ps1: this is a human-readable CI transcript.
# Write-Output would pollute the pipeline, and Write-Verbose/Information are hidden by default - the
# opposite of what a check whose whole value is visibility needs.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingWriteHost', '', Justification = 'Intentional CI transcript output')]
param(
    [Parameter(Mandatory)][string]$X64Msi,
    [Parameter(Mandatory)][string]$X86Msi,
    [Parameter(Mandatory)][string]$Arm64Msi
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'MsiQuery.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'MsiTestHelpers.psm1') -Force

# Which package is meant to be which architecture, and nothing more. The comparison is in x64/x86/arm64 terms
# rather than in raw summary tokens, so the facts that a 32-bit package spells itself "Intel" - the Windows
# Installer token for x86, not a vendor name - and that the ARM64 token is capitalised differently from the
# x64 one stay inside MsiQuery. A malformed Template still fails: Get-MsiArchitecture hands back the raw token
# when it normalises to no known architecture.
# Each package is carried through as ONE object - name, expected architecture, what it reports, and its
# content hash - so both checks below read a named field instead of two collections agreeing on an index.
#
# A list, never a hashtable keyed by path. Keying by path looks tidier and is a trap: pass the same file for
# two architectures - exactly what the copy-instead-of-build defect produces upstream, and exactly what a
# copy-pasted workflow argument produces - and the hashtable silently collapses to two entries, leaving the
# content check one fewer package to find a collision among. It would pass, which is the opposite of what it
# is for.
$packages = @(
    @{ Path = $X64Msi; Architecture = 'x64' }
    @{ Path = $X86Msi; Architecture = 'x86' }
    @{ Path = $Arm64Msi; Architecture = 'arm64' }
) | ForEach-Object {
    [pscustomobject]@{
        # Parent directory INCLUDED: both workflows build every package to the same file name
        # (JenkinsAsService.Installer.msi) in a per-architecture directory, so a bare leaf makes all three
        # print identically - and the collision message, whose entire job is to say WHICH two packages are
        # the same file, would name the same string twice.
        Name         = '{0}/{1}' -f (Split-Path (Split-Path $_.Path -Parent) -Leaf), (Split-Path $_.Path -Leaf)
        Architecture = $_.Architecture
        Path         = $_.Path
        Actual       = Get-MsiArchitecture -Path $_.Path
        Hash         = (Get-FileHash $_.Path).Hash
    }
}

foreach ($package in $packages) {
    Assert-That ($package.Actual -eq $package.Architecture) `
        "$($package.Name) targets $($package.Architecture) - it reports '$($package.Actual)'"
}

# Identical bytes is the signature of the copy-instead-of-build defect, and catches it even if the packages
# somehow carried plausible platform tokens. Grouping by hash rather than comparing chosen pairs: the defect
# copies whichever build ran first over whichever ran next, so WHICH packages collide depends on the order of
# the build steps - a hand-picked comparison would leave the outcome dependent on how the workflow happens to
# be written. A group of more than one is a collision whatever its members, and it names them.
$collisions = @($packages | Group-Object Hash | Where-Object { $_.Count -gt 1 })
$detail = ($collisions | ForEach-Object { ($_.Group.Name) -join ' == ' }) -join '; '

Assert-That ($collisions.Count -eq 0) `
    "all $($packages.Count) packages differ in content - none was copied rather than built$(if ($detail) { " (identical: $detail)" })"

# Custom-action ORDER, asserted statically because nothing else catches it cheaply. The service is registered by
# the RegisterService custom action (register-service), not ServiceInstall, after its snapshot for the rollback.
# Both of these CAs must land strictly between RegisterService and StartServices, and both for the same reason:
# the default identity is the VIRTUAL account NT SERVICE\Jenkins, whose SID does not exist until RegisterService
# creates the service - so an ACL grant or a recovery-config call scheduled earlier cannot resolve the account and dies
# 1722 -> 1603. They must also precede StartServices, which is where SCM actually launches the service into
# the folder they have just made writable. Both bounds shipped wrong once: GrantDataAccess sat after
# InstallFiles, which links, packages and passes every static check that existed - and fails only against a
# real install, ten minutes into CI.
foreach ($package in $packages) {
    $sequence = @{}
    $condition = @{}
    Get-MsiExecuteSequence -Path $package.Path | ForEach-Object {
        $sequence[$_.Action] = $_.Sequence
        $condition[$_.Action] = $_.Condition
    }

    foreach ($action in 'RollbackRegisterService', 'SnapshotService', 'RegisterService') {
        Assert-That ($sequence.ContainsKey($action)) "$($package.Name) schedules $action at all"
    }
    if ($sequence.ContainsKey('RegisterService')) {
        Assert-That ($sequence['RegisterService'] -gt $sequence['InstallFiles']) `
            ("$($package.Name): RegisterService ({0}) runs AFTER InstallFiles ({1}) - it runs the installed exe" -f $sequence['RegisterService'], $sequence['InstallFiles'])
        foreach ($undo in 'RollbackRegisterService', 'SnapshotService') {
            if ($sequence.ContainsKey($undo)) {
                Assert-That ($sequence[$undo] -lt $sequence['RegisterService']) `
                    ("$($package.Name): $undo ({0}) runs BEFORE RegisterService ({1}) - a rollback action undoes only what follows it" -f $sequence[$undo], $sequence['RegisterService'])
            }
        }
    }

    # Only a real uninstall deletes the service; the old product's removal during a major upgrade keeps it.
    Assert-That ($sequence.ContainsKey('UnregisterService')) "$($package.Name) schedules UnregisterService at all"
    if ($sequence.ContainsKey('UnregisterService')) {
        Assert-That ($condition['UnregisterService'] -match 'NOT UPGRADINGPRODUCTCODE') `
            "$($package.Name): UnregisterService is conditioned off UPGRADINGPRODUCTCODE - an upgrade keeps the service and its stored password"
        Assert-That ($sequence['UnregisterService'] -gt $sequence['StopServices'] -and $sequence['UnregisterService'] -lt $sequence['RemoveFiles']) `
            ("$($package.Name): UnregisterService ({0}) runs between StopServices and RemoveFiles" -f $sequence['UnregisterService'])
    }

    foreach ($action in 'GrantDataAccess', 'ConfigureRecovery') {
        Assert-That ($sequence.ContainsKey($action)) "$($package.Name) schedules $action at all"

        if ($sequence.ContainsKey($action)) {
            Assert-That ($sequence[$action] -gt $sequence['RegisterService']) `
                ("$($package.Name): $action ({0}) runs AFTER RegisterService ({1}) - the virtual service account does not exist before it" -f $sequence[$action], $sequence['RegisterService'])
            Assert-That ($sequence[$action] -lt $sequence['StartServices']) `
                ("$($package.Name): $action ({0}) runs BEFORE StartServices ({1}) - SCM launches the service there" -f $sequence[$action], $sequence['StartServices'])
        }
    }

    # The rollback that hands the data folder back to the previous account: same window (it resolves an
    # account too), and before GrantDataAccess, since a rollback action covers only what follows it.
    $rollback = 'RollbackGrantDataAccess'
    Assert-That ($sequence.ContainsKey($rollback)) "$($package.Name) schedules $rollback at all"
    if ($sequence.ContainsKey($rollback) -and $sequence.ContainsKey('GrantDataAccess')) {
        Assert-That ($sequence[$rollback] -gt $sequence['RegisterService']) `
            ("$($package.Name): $rollback ({0}) runs AFTER RegisterService ({1})" -f $sequence[$rollback], $sequence['RegisterService'])
        Assert-That ($sequence[$rollback] -lt $sequence['GrantDataAccess']) `
            ("$($package.Name): $rollback ({0}) runs BEFORE GrantDataAccess ({1}) - a rollback action undoes only what follows it" -f $sequence[$rollback], $sequence['GrantDataAccess'])
    }

    # The removal side. Both run after StopServices (the wait is for the stopping service's process, and purge
    # deletes what it writes) and before RemoveFiles (the exe they run from must still be there, and RemoveFiles is
    # what turns an exe still in use into 3010). Purge must also stay off the old product's removal during a major
    # upgrade, or the upgrade deletes the config it is about to reconcile; the wait must not.
    foreach ($action in 'WaitForServiceExit', 'PurgeInstallation') {
        Assert-That ($sequence.ContainsKey($action)) "$($package.Name) schedules $action at all"
        if ($sequence.ContainsKey($action)) {
            Assert-That ($sequence[$action] -gt $sequence['StopServices']) `
                ("$($package.Name): $action ({0}) runs AFTER StopServices ({1})" -f $sequence[$action], $sequence['StopServices'])
            Assert-That ($sequence[$action] -lt $sequence['RemoveFiles']) `
                ("$($package.Name): $action ({0}) runs BEFORE RemoveFiles ({1})" -f $sequence[$action], $sequence['RemoveFiles'])
        }
    }
    if ($sequence.ContainsKey('WaitForServiceExit') -and $sequence.ContainsKey('PurgeInstallation')) {
        Assert-That ($sequence['WaitForServiceExit'] -lt $sequence['PurgeInstallation']) `
            "$($package.Name): WaitForServiceExit runs BEFORE PurgeInstallation - purge deletes what the exiting service holds"
        Assert-That ($condition['WaitForServiceExit'] -notmatch 'UPGRADINGPRODUCTCODE') `
            "$($package.Name): WaitForServiceExit also runs when an upgrade removes the old product (condition: $($condition['WaitForServiceExit']))"
        Assert-That ($condition['PurgeInstallation'] -match 'NOT\s+UPGRADINGPRODUCTCODE') `
            "$($package.Name): PurgeInstallation is skipped when an upgrade removes the old product (condition: $($condition['PurgeInstallation']))"
    }
}

# Every [PROPERTY] in a custom-action command line must be quoted. An empty property expands to nothing, so
# an unquoted one lets its flag swallow the NEXT flag as a value and the rest of the command line is re-read
# wrongly - one blank optional setting silently corrupting several. Quoted, an empty value arrives as "" and
# parses to null, meaning "not set", which is what it is.
# Checked on the built package rather than the source: the .wxs is preprocessed per architecture, and this is
# the string msiexec actually runs. Nothing else validates it - ICE03 caps Target at 255 characters and has
# no opinion on its content.
# Only the custom actions whose Target IS a command line. The low 6 bits of Type are the base type: 2 and 18
# are EXE from the Binary table / from an installed file, 34 and 50 the directory- and property-anchored EXE
# forms. Everything else stores something that is not a command line in the same column - type 51 sets a
# property (INSTALLFOLDER is recovered that way, and quoting there would put quotes IN the path), 19 is an
# error message, 35 sets a directory, 37/38 are script bodies.
$commandLineTypes = 2, 18, 34, 50
# Any property name, PRIVATE ones included: JasSkipVerificationArg is mixed-case by design (so it cannot be set
# from the command line), and an upper-case-only pattern would let an unquoted expansion of it through.
# [regex]::Matches is case-sensitive, unlike -match, so the class has to spell lower case out.
$propertyExpansion = '\[[A-Za-z_][A-Za-z0-9_.]*\]'

foreach ($package in $packages) {
    $bare = @(
        Get-MsiCustomAction -Path $package.Path |
            Where-Object { (([int]$_.Type) -band 0x3F) -in $commandLineTypes } |
            Where-Object { $_.Target -cmatch $propertyExpansion } |
            ForEach-Object {
                # A property expansion counts as quoted when a double quote sits immediately either side.
                $unquoted = [regex]::Matches($_.Target, "(?<!`")$propertyExpansion(?!`")")
                if ($unquoted.Count -gt 0) { '{0}: {1}' -f $_.Action, (($unquoted.Value) -join ', ') }
            }
    )

    Assert-That ($bare.Count -eq 0) `
        "$($package.Name): every custom-action property expansion is quoted$(if ($bare) { " (bare: $($bare -join '; '))" })"
}

# The verification escape hatch, end to end through the BUILT tables. update-secret verifies the URL and Java
# path it writes and fails the install on a bad one, so JENKINS_SKIP_VERIFICATION=true has to reach both custom
# actions that can write them: WriteConfig (fresh install) and UpgradeConfig (its repair-write). It travels as
# the private JasSkipVerificationArg, set to the flag by a type-51 row that must run in the EXECUTE sequence
# before either is formatted - a /quiet install runs nothing else, and CI's real installs depend on it.
foreach ($package in $packages) {
    $actions = @{}
    Get-MsiCustomAction -Path $package.Path | ForEach-Object { $actions[$_.Action] = $_ }
    $sequence = @{}
    Get-MsiExecuteSequence -Path $package.Path | ForEach-Object { $sequence[$_.Action] = $_.Sequence }

    $setter = 'SetJasSkipVerificationArg'
    Assert-That ($actions.ContainsKey($setter) -and $actions[$setter].Target -ceq '--svs') `
        "$($package.Name): $setter sets the skip flag"
    Assert-That ($sequence.ContainsKey($setter)) "$($package.Name): $setter is in the execute sequence"
    foreach ($writer in 'WriteConfig', 'UpgradeConfig') {
        Assert-That ($actions.ContainsKey($writer) -and $actions[$writer].Target.Contains('"[JasSkipVerificationArg]"')) `
            "$($package.Name): $writer carries the quoted skip argument"
        if ($sequence.ContainsKey($setter) -and $sequence.ContainsKey($writer)) {
            Assert-That ($sequence[$setter] -lt $sequence[$writer]) `
                ("$($package.Name): $setter ({0}) runs before $writer ({1}) formats its command line" -f $sequence[$setter], $sequence[$writer])
        }
    }

    # A fresh install with a proxy defers WriteConfig's reachability check to WriteNetwork1, which checks the
    # stored URL through the proxy it writes (#112); WriteNetwork1 takes the skip flag through its own property.
    foreach ($pair in @(
            @{ Setter = 'SetJasDeferReachabilityArg'; Target = '--defer-reachability'; Writer = 'WriteConfig'; Arg = 'JasSkipVerificationArg' },
            @{ Setter = 'SetJasSkipNetworkVerificationArg'; Target = '--svs'; Writer = 'WriteNetwork1'; Arg = 'JasSkipNetworkVerificationArg' })) {
        $s = $pair.Setter; $w = $pair.Writer
        Assert-That ($actions.ContainsKey($s) -and $actions[$s].Target -ceq $pair.Target) "$($package.Name): $s sets $($pair.Target)"
        Assert-That ($actions.ContainsKey($w) -and $actions[$w].Target.Contains("`"[$($pair.Arg)]`"")) `
            "$($package.Name): $w carries the quoted $($pair.Arg)"
        Assert-That ($sequence.ContainsKey($s) -and $sequence.ContainsKey($w) -and $sequence[$s] -lt $sequence[$w]) `
            "$($package.Name): $s runs in the execute sequence before $w"
    }
}

# The wizard's check before the config page's Next (issue #141) is a native DLL, one per architecture. Two things
# keep it from repeating the failure that removed the WiX Util extension (an x64 -> arm64 migration dying 1603
# because the two products' native custom actions shared one execute-time server): it is in NO sequence table,
# only behind the Next button's DoAction, and it is an immediate DLL action with Return="ignore", so a DLL that
# cannot load costs the wizard its check, never the install. And the DLL embedded must be the package's own
# architecture: the copy-instead-of-build defect above has a per-DLL twin. Test-WizardCheck.ps1 runs it.
$wizardCheck = 'JasCheckWizardInputs'
foreach ($package in $packages) {
    $scheduled = @(Get-MsiSequenceAction -Path $package.Path | Where-Object Action -EQ $wizardCheck |
            ForEach-Object Table)
    Assert-That ($scheduled.Count -eq 0) `
        "$($package.Name): $wizardCheck is in no sequence table$(if ($scheduled) { " (found in: $($scheduled -join ', '))" })"

    $action = Get-MsiCustomAction -Path $package.Path | Where-Object Action -EQ $wizardCheck
    # 1 = DLL from the Binary table; +64 = msidbCustomActionTypeContinue (Return="ignore"); no in-script bits.
    Assert-That ($null -ne $action -and [int]$action.Type -eq 65) `
        "$($package.Name): $wizardCheck is an immediate Binary-table DLL action that ignores its result (type: $(if ($action) { $action.Type }))"

    $runs = @(Get-MsiControlEvent -Path $package.Path |
            Where-Object { $_.Event -eq 'DoAction' -and $_.Argument -eq $wizardCheck })
    Assert-That ($runs.Count -eq 1 -and $runs[0].Dialog -eq 'JenkinsConfigDlg' -and $runs[0].Control -eq 'Next') `
        "$($package.Name): $wizardCheck runs only from JenkinsConfigDlg's Next button"

    $exported = Join-Path ([IO.Path]::GetTempPath()) ("jas-binary-{0}" -f [guid]::NewGuid().ToString('N'))
    try {
        $dll = Export-MsiBinary -Path $package.Path -Name 'JasWizardCheck' -Destination $exported
        $machine = Get-PeMachine -Path $dll
        Assert-That ($machine -eq $package.Architecture) `
            "$($package.Name): the embedded wizard check DLL is $($package.Architecture) - it is '$machine'"
    }
    catch {
        Assert-That $false "$($package.Name): the wizard check DLL can be read out of the package ($($_.Exception.Message))"
    }
    finally { Remove-Item -LiteralPath $exported -Recurse -Force -ErrorAction SilentlyContinue }
}

Complete-AssertionReport -Subject 'MSI architecture'
