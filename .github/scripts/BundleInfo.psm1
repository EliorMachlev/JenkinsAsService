<#
.SYNOPSIS
    Reads the identity of a built WiX Burn bundle.
#>
Set-StrictMode -Version Latest

function Get-BundleId {
    <#
    .SYNOPSIS
        The bundle's own id, as '{GUID}': the name of the Add/Remove Programs key an install creates. It is new in
        every build, unlike the UpgradeCode. Read from the header Burn keeps in the exe's .wixburn section
        (BURN_SECTION_HEADER in WiX's section.cpp: magic, version, bundle id).
    #>
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)
    $pe = [Reflection.PortableExecutable.PEReader]::new([IO.File]::OpenRead((Resolve-Path -LiteralPath $Path).ProviderPath))
    try {
        $section = $pe.GetSectionData('.wixburn')
        if ($section.Length -lt 24) { throw "$Path is not a Burn bundle: it has no .wixburn section." }
        $header = [byte[]]$section.GetContent(0, 24)
        if ([BitConverter]::ToUInt32($header, 0) -ne 0x00F14300) { throw "$Path has a .wixburn section with an unknown header." }
        return [Guid]::new([byte[]]$header[8..23]).ToString('B').ToUpperInvariant()
    }
    finally { $pe.Dispose() }
}

Export-ModuleMember -Function Get-BundleId
