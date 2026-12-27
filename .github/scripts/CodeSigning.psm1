<#
.SYNOPSIS
    Authenticode signing for release.yml, with the Certum certificate whose key sits in the SimplySign cloud.

.DESCRIPTION
    The certificate is Certum's "Open Source Developer" one. SimplySign Desktop maps the cloud key into
    Cert:\CurrentUser\My for as long as it is signed in, and signtool then signs with it like with any
    certificate in the store. The login takes the account name and a TOTP code; the code is generated here
    from the seed of the SimplySign activation QR code (an otpauth:// URI, or its Base32 secret), which the
    code-signing environment holds as a secret.

      Install-SimplySign     pinned SimplySign Desktop build, hash and publisher checked before it runs
      Connect-SimplySign     signs in, waits for the pinned certificate
      Invoke-CodeSign        signtool sign + timestamp, then Test-CodeSignature
      Test-CodeSignature     valid signature, by the pinned certificate, timestamped
      Disconnect-SimplySign  ends the session (always run it)

    The pinned certificate is $env:JAS_SIGNING_THUMBPRINT (SHA-1, as signtool /sha1 takes it), set by the
    workflow. Renewing the certificate changes it.

    Workflow commands (::add-mask::, ::warning::) are written with [Console]::WriteLine: they must reach the
    runner's stdout at once, and from inside a function whose pipeline output is its return value.
#>

[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidUsingWriteHost', '', Justification = 'Workflow commands go straight to stdout')]
param()

Set-StrictMode -Version Latest

$script:SimplySignVersion = '9.4.5.95'
$script:SimplySignSha256 = '6309E8B46F1F4E786288E777AEF515A2C30D885165B71A21191E9941BADEBD6B'
$script:SimplySignPublisher = 'CN=Asseco Data Systems S.A.,'
$script:SimplySignExe = "$env:ProgramFiles\Certum\SimplySign Desktop\SimplySignDesktop.exe"
$script:TimestampUrl = 'http://time.certum.pl'
$script:CodeSigningEku = '1.3.6.1.5.5.7.3.3'
# Each rejected code counts against the account; Certum locks it after repeated failures.
$script:MaxLoginAttempts = 3

function Get-PinnedThumbprint {
    $thumbprint = ("$env:JAS_SIGNING_THUMBPRINT" -replace '\s', '').ToUpperInvariant()
    if ($thumbprint -notmatch '^[0-9A-F]{40}$') { throw 'JAS_SIGNING_THUMBPRINT must be the 40-digit SHA-1 thumbprint of the signing certificate.' }
    $thumbprint
}

function ConvertFrom-Base32 {
    <#
    .SYNOPSIS
        Decodes RFC 4648 Base32 (the TOTP secret), ignoring spaces, dashes and padding.
    #>
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][string]$Text)
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    $clean = ($Text -replace '[\s=-]', '').ToUpperInvariant()
    if ($clean.Length -eq 0) { throw 'The TOTP secret is empty.' }
    $bytes = [Collections.Generic.List[byte]]::new()
    $buffer = 0
    $bits = 0
    foreach ($char in $clean.ToCharArray()) {
        $value = $alphabet.IndexOf($char)
        # The message names the problem, never the character: it is part of the secret.
        if ($value -lt 0) { throw 'The TOTP secret is not Base32.' }
        $buffer = (($buffer -shl 5) -bor $value) -band 0xFFFF
        $bits += 5
        if ($bits -ge 8) {
            $bits -= 8
            $bytes.Add([byte](($buffer -shr $bits) -band 0xFF))
        }
    }
    , $bytes.ToArray()
}

function ConvertFrom-OtpSecret {
    <#
    .SYNOPSIS
        An otpauth://totp/... URI (secret, algorithm, digits, period) or a bare Base32 secret (SHA1, 6 digits, 30 s).
    #>
    param([Parameter(Mandatory)][string]$Value)
    $value = $Value.Trim()
    $otp = [ordered]@{ Secret = $value; Algorithm = 'SHA1'; Digits = 6; Period = 30 }
    if ($value -match '^otpauth://') {
        $uri = [Uri]$value
        if ($uri.Host -ne 'totp') { throw 'The otpauth URI is not a TOTP URI.' }
        $otp.Secret = $null
        foreach ($pair in $uri.Query.TrimStart('?').Split('&', [StringSplitOptions]::RemoveEmptyEntries)) {
            $name, $text = $pair.Split('=', 2)
            $text = [Uri]::UnescapeDataString("$text")
            switch ($name.ToLowerInvariant()) {
                'secret' { $otp.Secret = $text }
                'algorithm' { $otp.Algorithm = $text.ToUpperInvariant() }
                'digits' { $otp.Digits = [int]$text }
                'period' { $otp.Period = [int]$text }
            }
        }
        if (-not $otp.Secret) { throw 'The otpauth URI has no secret.' }
    }
    if ($otp.Algorithm -notin 'SHA1', 'SHA256', 'SHA512') { throw 'The otpauth URI names an unsupported algorithm.' }
    if ($otp.Digits -notin 6, 7, 8) { throw 'The otpauth URI asks for an unsupported number of digits.' }
    if ($otp.Period -lt 1) { throw 'The otpauth URI has an invalid period.' }
    [pscustomobject]$otp
}

function Get-TotpCode {
    <#
    .SYNOPSIS
        RFC 6238 (HOTP of RFC 4226 over the time step).
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][byte[]]$Key,
        [Parameter(Mandatory)][long]$Counter,
        [string]$Algorithm = 'SHA1',
        [int]$Digits = 6
    )
    $message = [BitConverter]::GetBytes($Counter)
    if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($message) }
    $hmac = switch ($Algorithm) {
        'SHA1' { [Security.Cryptography.HMACSHA1]::new($Key) }
        'SHA256' { [Security.Cryptography.HMACSHA256]::new($Key) }
        'SHA512' { [Security.Cryptography.HMACSHA512]::new($Key) }
        default { throw 'Unsupported TOTP algorithm.' }
    }
    try { $hash = $hmac.ComputeHash($message) } finally { $hmac.Dispose() }
    $offset = $hash[-1] -band 0x0F
    $binary = (([int]$hash[$offset] -band 0x7F) -shl 24) -bor ([int]$hash[$offset + 1] -shl 16) -bor
        ([int]$hash[$offset + 2] -shl 8) -bor [int]$hash[$offset + 3]
    ($binary % [Math]::Pow(10, $Digits)).ToString().PadLeft($Digits, '0')
}

function Get-SignTool {
    <#
    .SYNOPSIS
        The newest x64 signtool.exe among the installed Windows SDKs.
    #>
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe (Windows SDK) was not found.' }
    $signtool.FullName
}

function Install-SimplySign {
    <#
    .SYNOPSIS
        Downloads the pinned SimplySign Desktop build, checks its hash and publisher, installs it and
        sets it up for an unattended session: no login dialog, no stored credential, certificate removed on disconnect.
    #>
    $msi = Join-Path $env:RUNNER_TEMP "SimplySignDesktop-$script:SimplySignVersion.msi"
    $url = "https://files.certum.eu/software/SimplySignDesktop/Windows/$script:SimplySignVersion/SimplySignDesktop-$script:SimplySignVersion-64-bit-en.msi"
    for ($attempt = 1; ; $attempt++) {
        try { Invoke-WebRequest -Uri $url -OutFile $msi -TimeoutSec 300; break }
        catch {
            if ($attempt -ge 3) { throw }
            Write-Information "Download attempt $attempt failed: $($_.Exception.Message)" -InformationAction Continue
            Start-Sleep -Seconds (10 * $attempt)
        }
    }
    # The hash is the pin; the publisher check also catches a pin updated to a file nobody verified.
    $actual = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash
    if ($actual -ne $script:SimplySignSha256) { throw "The SimplySign Desktop installer's SHA-256 is $actual, not the pinned $script:SimplySignSha256." }
    $signature = Get-AuthenticodeSignature -LiteralPath $msi
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate.Subject.StartsWith($script:SimplySignPublisher)) {
        throw "The SimplySign Desktop installer is not validly signed by Asseco Data Systems ($($signature.Status))."
    }
    $log = Join-Path $env:RUNNER_TEMP 'simplysign-install.log'
    $process = Start-Process msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
    if ($process.ExitCode -notin 0, 3010) { throw "SimplySign Desktop failed to install (msiexec exit code $($process.ExitCode); log: $log)." }
    if (-not (Test-Path -LiteralPath $script:SimplySignExe)) { throw "SimplySign Desktop is not at $script:SimplySignExe after installing." }

    # No login dialog when signtool needs the key: a dropped session fails the step instead of hanging the job.
    # The certificate leaves the store when the session ends. No credential is stored. English UI (LangID 9), so the
    # fallback login finds the dialog's fields in the order it types them.
    $key = 'HKCU:\Software\Certum\SimplySign'
    New-Item -Path $key -Force | Out-Null
    $settings = [ordered]@{
        ShowLoginDialogOnStart = 0; ShowLoginDialogOnAppRequest = 0; RememberLastUserName = 0; Autostart = 0
        UnregisterCertificatesOnDisconnect = 1; RememberPINinCSP = 1; ForgetPINinCSPonDisconnect = 1; LangID = 9
    }
    foreach ($name in $settings.Keys) { New-ItemProperty -Path $key -Name $name -Value $settings[$name] -PropertyType DWord -Force | Out-Null }
    Write-Information "SimplySign Desktop $script:SimplySignVersion installed." -InformationAction Continue
}

function Wait-SigningCertificate {
    param([Parameter(Mandatory)][string]$Thumbprint, [int]$Seconds = 60)
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $certificate = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object {
            $_.Thumbprint -eq $Thumbprint -and $_.HasPrivateKey -and
            ($_.EnhancedKeyUsageList.ObjectId -contains $script:CodeSigningEku)
        } | Select-Object -First 1
        if ($certificate) { return $certificate }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
}

# The code of the first time step after -After's that has at least 20 s left (half the period, if shorter).
# Masked in the log before it is returned: workflow commands go straight to stdout, not into the pipeline.
function Get-FreshTotp {
    param([Parameter(Mandatory)]$Otp, [Parameter(Mandatory)][byte[]]$Key, $After)
    $lastStep = if ($After) { $After.Step } else { -1L }
    while ($true) {
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $step = [long][Math]::Floor($now / $Otp.Period)
        $left = $Otp.Period - ($now % $Otp.Period)
        if ($step -gt $lastStep -and $left -ge [Math]::Min(20, $Otp.Period / 2)) { break }
        Start-Sleep -Seconds ($left + 1)
    }
    $code = Get-TotpCode -Key $Key -Counter $step -Algorithm $Otp.Algorithm -Digits $Otp.Digits
    [Console]::WriteLine("::add-mask::$code")
    [pscustomobject]@{ Code = $code; Step = $step; Expires = [DateTimeOffset]::FromUnixTimeSeconds(($step + 1) * $Otp.Period) }
}

function Connect-SimplySign {
    <#
    .SYNOPSIS
        Signs in with $env:CERTUM_USERNAME and a code from $env:CERTUM_OTP_URI. Each attempt uses a code from a new
        time step, at least 20 s before it expires: Certum refuses a second try within a step whose code it rejected.
        The documented route is the login dialog; SimplySign Desktop also takes /autologin <user> <code>, which is
        tried first because it needs no window. At most three codes are sent in all.
    #>
    $thumbprint = Get-PinnedThumbprint
    $user = "$env:CERTUM_USERNAME".Trim()
    $uri = "$env:CERTUM_OTP_URI".Trim()
    # Out of the environment before any process starts: SimplySign Desktop, which stays up for the rest of the
    # job, would otherwise inherit the TOTP seed.
    Remove-Item Env:CERTUM_USERNAME, Env:CERTUM_OTP_URI -ErrorAction SilentlyContinue
    if (-not $user -or -not $uri) { throw 'CERTUM_USERNAME or CERTUM_OTP_URI is empty: both are secrets of the code-signing environment.' }
    $otp = ConvertFrom-OtpSecret $uri
    [Console]::WriteLine("::add-mask::$($otp.Secret)")
    $key = ConvertFrom-Base32 $otp.Secret
    $uri = $null

    $code = $null
    $certificate = $null
    try {
        for ($attempt = 1; $attempt -le $script:MaxLoginAttempts -and -not $certificate; $attempt++) {
            $code = Get-FreshTotp -Otp $otp -Key $key -After $code
            if ($attempt -lt $script:MaxLoginAttempts) {
                Write-Information "Login attempt $attempt (/autologin)" -InformationAction Continue
                Start-Process -FilePath $script:SimplySignExe -ArgumentList @('/autologin', $user, $code.Code) | Out-Null
            }
            else {
                Write-Information "Login attempt $attempt (login dialog)" -InformationAction Continue
                Get-Process SimplySignDesktop -ErrorAction SilentlyContinue | Stop-Process -Force
                Set-ItemProperty -Path 'HKCU:\Software\Certum\SimplySign' -Name ShowLoginDialogOnStart -Value 1
                $process = Start-Process -FilePath $script:SimplySignExe -PassThru
                $shell = New-Object -ComObject WScript.Shell
                $deadline = (Get-Date).AddSeconds(30)
                while (-not $shell.AppActivate($process.Id) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 1 }
                # The window took time to come up: a code about to expire is replaced by the next step's.
                if ($code.Expires -lt [DateTimeOffset]::UtcNow.AddSeconds(10)) { $code = Get-FreshTotp -Otp $otp -Key $key -After $code }
                # Checked last, right before typing: without it the credentials would go to whichever window has the focus.
                if (-not $shell.AppActivate($process.Id)) { throw 'The SimplySign login dialog could not be brought to the front, so no credentials were typed.' }
                # Typed through the clipboard: SendKeys gives + ^ % ~ ( ) { } meanings, and an account name may hold them.
                Set-Clipboard -Value $user
                $shell.SendKeys('^a'); $shell.SendKeys('^v'); Start-Sleep -Milliseconds 300
                $shell.SendKeys('{TAB}'); Start-Sleep -Milliseconds 300
                Set-Clipboard -Value $code.Code
                $shell.SendKeys('^a'); $shell.SendKeys('^v'); Start-Sleep -Milliseconds 300
                $shell.SendKeys('{ENTER}')
                Set-Clipboard -Value ' '
            }
            $certificate = Wait-SigningCertificate -Thumbprint $thumbprint -Seconds 60
        }
    }
    finally {
        # The seed is no longer needed once the session is up (or the login has failed).
        [Array]::Clear($key, 0, $key.Length)
        $otp.Secret = $null
    }
    if (-not $certificate) {
        throw "No certificate with thumbprint $thumbprint and its key appeared in Cert:\CurrentUser\My: the SimplySign login failed, or the account's certificate is not the pinned one."
    }
    Write-Information "Signed in to SimplySign; certificate $thumbprint valid until $($certificate.NotAfter.ToString('yyyy-MM-dd'))." -InformationAction Continue
    if ($certificate.NotAfter -lt (Get-Date).AddDays(30)) {
        [Console]::WriteLine("::warning::The code-signing certificate expires on $($certificate.NotAfter.ToString('yyyy-MM-dd')): renew it at Certum and update JAS_SIGNING_THUMBPRINT.")
    }
}

function Test-CodeSignature {
    <#
    .SYNOPSIS
        Throws unless every file has a valid Authenticode signature by the pinned certificate, with a timestamp.
    #>
    param([Parameter(Mandatory)][string[]]$Path)
    $thumbprint = Get-PinnedThumbprint
    foreach ($file in $Path) {
        $signature = Get-AuthenticodeSignature -LiteralPath $file
        if ($signature.Status -ne 'Valid') { throw "${file}: the Authenticode signature is $($signature.Status): $($signature.StatusMessage)" }
        if ($signature.SignerCertificate.Thumbprint -ne $thumbprint) { throw "${file}: signed by $($signature.SignerCertificate.Thumbprint), not the pinned certificate $thumbprint." }
        if (-not $signature.TimeStamperCertificate) { throw "${file}: the signature has no timestamp, so it would stop validating when the certificate expires." }
    }
}

function Invoke-CodeSign {
    <#
    .SYNOPSIS
        SHA-256 file and signature digests, RFC 3161 timestamp from Certum. Retried: the cloud key and the timestamp
        server each fail now and then. Re-signing a file replaces its signature, so a retry is safe.
    #>
    param([Parameter(Mandatory)][string[]]$Path)
    $thumbprint = Get-PinnedThumbprint
    $signtool = Get-SignTool
    foreach ($file in $Path) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Nothing to sign at $file." }
    }
    for ($attempt = 1; ; $attempt++) {
        & $signtool sign /fd SHA256 /sha1 $thumbprint /tr $script:TimestampUrl /td SHA256 `
            /d JenkinsAsService /du https://jenkinsasservice.machlev.org @Path
        if ($LASTEXITCODE -eq 0) { break }
        if ($attempt -ge 3) { throw "signtool failed $attempt times (exit code $LASTEXITCODE)." }
        Write-Information "signtool failed (exit code $LASTEXITCODE); retrying." -InformationAction Continue
        Start-Sleep -Seconds (15 * $attempt)
    }
    Test-CodeSignature -Path $Path
}

function Get-PeImageHash {
    <#
    .SYNOPSIS
        SHA-256 of a PE file as it was before Authenticode signing: signing changes only the header checksum and the
        security directory entry, and appends the certificate table after zero-padding the file to 8 bytes. Those are
        left out and the padding is applied to both, so the unsigned build and the signed release give the same value.
        docs/installation.html#reproduce carries the same code (Windows PowerShell 5.1 compatible) for rebuilding a release.
    #>
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Path).ProviderPath)
    $pe = if ($bytes.Length -ge 0x40) { [BitConverter]::ToInt32($bytes, 0x3C) } else { -1 }
    if ($pe -lt 0 -or $pe + 248 -gt $bytes.Length -or [BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550) { throw "$Path is not a PE file." }
    $optional = $pe + 24
    # Data directory 4 (certificate table): offset 128 in a PE32 optional header, 144 in PE32+.
    $security = $optional + $(if ([BitConverter]::ToUInt16($bytes, $optional) -eq 0x20B) { 144 } else { 128 })
    $table = [BitConverter]::ToInt32($bytes, $security)
    $length = if ($table -gt 0) { $table } else { $bytes.Length }
    $image = New-Object byte[] ([Math]::Ceiling($length / 8) * 8)
    [Array]::Copy($bytes, $image, $length)
    [Array]::Clear($image, $optional + 64, 4)
    [Array]::Clear($image, $security, 8)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($image)) -replace '-' } finally { $sha.Dispose() }
}

function Disconnect-SimplySign {
    <#
    .SYNOPSIS
        Ends the SimplySign session: stops SimplySign Desktop, removes the mapped certificate, clears the clipboard.
    #>
    $thumbprint = Get-PinnedThumbprint
    Get-Process SimplySignDesktop -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue | Where-Object Thumbprint -eq $thumbprint |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Set-Clipboard -Value ' ' -ErrorAction SilentlyContinue
    Write-Information 'SimplySign session ended.' -InformationAction Continue
}

Export-ModuleMember -Function ConvertFrom-Base32, ConvertFrom-OtpSecret, Get-TotpCode, Install-SimplySign,
    Connect-SimplySign, Test-CodeSignature, Invoke-CodeSign, Get-PeImageHash, Disconnect-SimplySign
