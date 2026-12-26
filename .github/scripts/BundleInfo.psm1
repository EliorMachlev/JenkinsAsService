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
    $stream = [IO.File]::OpenRead((Resolve-Path -LiteralPath $Path).ProviderPath)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        if ($stream.Length -lt 0x40) { throw "$Path is not a PE file." }
        $stream.Position = 0x3C
        $pe = $reader.ReadUInt32()
        if ($pe + 24 -gt $stream.Length) { throw "$Path is not a PE file." }
        $stream.Position = $pe
        if ($reader.ReadUInt32() -ne 0x4550) { throw "$Path is not a PE file." }
        $stream.Position = $pe + 6
        $sections = $reader.ReadUInt16()
        $stream.Position = $pe + 20
        $table = $pe + 24 + $reader.ReadUInt16()
        for ($i = 0; $i -lt $sections; $i++) {
            $stream.Position = $table + 40 * $i
            if ([Text.Encoding]::ASCII.GetString($reader.ReadBytes(8)) -ne '.wixburn') { continue }
            $stream.Position = $table + 40 * $i + 20  # PointerToRawData
            $stream.Position = $reader.ReadUInt32()
            if ($reader.ReadUInt32() -ne 0x00F14300) { throw "$Path has a .wixburn section with an unknown header." }
            $null = $reader.ReadUInt32()  # header version
            return [Guid]::new($reader.ReadBytes(16)).ToString('B').ToUpperInvariant()
        }
        throw "$Path is not a Burn bundle: it has no .wixburn section."
    }
    finally { $reader.Dispose() }
}

Export-ModuleMember -Function Get-BundleId
