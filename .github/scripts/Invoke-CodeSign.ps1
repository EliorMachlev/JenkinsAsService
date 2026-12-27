# Authenticode-signs files with the pinned certificate and checks the result (CodeSigning.psm1). Called by the
# release workflow and by src/Signing.targets, which WiX runs for the MSIs and the bundle when SignOutput=true.
# Needs a SimplySign session (Connect-SimplySign) and JAS_SIGNING_THUMBPRINT.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$Path
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'CodeSigning.psm1') -Force
Invoke-CodeSign -Path $Path
