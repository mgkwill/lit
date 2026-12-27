# Build and install OpenLit from this checkout, or install a verified release binary.
# The command remains lit.exe.
[CmdletBinding()]
param(
    [string]$InstallRoot,
    [switch]$FromRelease,
    [string]$Version,
    [string]$ReleaseBaseUrl,
    [string]$MinisignPubkey,
    [string]$Target
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-RegularNonEmptyFile {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label is missing or not a file: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label must not be a symlink or reparse point: $Path"
    }
    if ($item.Length -le 0) {
        throw "$Label is empty: $Path"
    }
}

function Read-CargoVersion {
    $manifest = Join-Path $PSScriptRoot 'Cargo.toml'
    Assert-RegularNonEmptyFile -Path $manifest -Label 'Cargo.toml'
    $inPackage = $false
    foreach ($line in [System.IO.File]::ReadLines($manifest)) {
        if ($line -match '^\[package\]\s*$') {
            $inPackage = $true
            continue
        }
        if ($line -match '^\[') {
            $inPackage = $false
        }
        if ($inPackage -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "Could not read [package] version from $manifest; pass -Version explicitly."
}

function Download-ReleaseAsset {
    param(
        [Parameter(Mandatory = $true)][string]$BaseUrl,
        [Parameter(Mandatory = $true)][string]$AssetName,
        [Parameter(Mandatory = $true)][string]$Destination,
        [Parameter(Mandatory = $true)][string]$Mode
    )
    $maxBytes = 268435456L
    $url = "$BaseUrl/$AssetName"
    if ($Mode -eq 'file') {
        $uri = [System.Uri]$url
        $localPath = $uri.LocalPath
        Assert-RegularNonEmptyFile -Path $localPath -Label "Release asset $AssetName"
        $info = Get-Item -LiteralPath $localPath -Force
        if ($info.Length -gt $maxBytes) {
            throw "Release asset $AssetName exceeds maximum allowed size."
        }
        [System.IO.File]::Copy($localPath, $Destination, $false)
        Assert-RegularNonEmptyFile -Path $Destination -Label "Downloaded $AssetName"
        return
    }

    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [System.TimeSpan]::FromSeconds(120)
    try {
        $currentUri = [System.Uri]$url
        $maxRedirects = if ($Mode -eq 'https') { 5 } else { 0 }
        $response = $null
        for ($i = 0; $i -le $maxRedirects; $i++) {
            $response = $client.GetAsync($currentUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            $code = [int]$response.StatusCode
            if ($code -in 301, 302, 303, 307, 308) {
                if ($i -eq $maxRedirects) {
                    throw "Too many redirects downloading $AssetName"
                }
                $location = $response.Headers.Location
                $response.Dispose()
                if (-not $location) {
                    throw "Redirect missing Location header for $AssetName"
                }
                $nextUri = if ($location.IsAbsoluteUri) { $location } else { [System.Uri]::new($currentUri, $location) }
                if ($Mode -eq 'https' -and $nextUri.Scheme -ne 'https') {
                    throw "Refusing non-HTTPS redirect for ${AssetName}: $nextUri"
                }
                $currentUri = $nextUri
                continue
            }
            break
        }
        try {
            if (-not $response.IsSuccessStatusCode) {
                throw "Failed to download $AssetName (HTTP $([int]$response.StatusCode))"
            }
            if ($response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -gt $maxBytes) {
                throw "Release asset $AssetName exceeds maximum allowed size."
            }
            $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $fileStream = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] 65536
                $total = 0L
                while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $maxBytes) {
                        throw "Release asset $AssetName exceeds maximum allowed size."
                    }
                    $fileStream.Write($buffer, 0, $read)
                }
            } finally {
                $fileStream.Dispose()
                $stream.Dispose()
            }
        } finally {
            $response.Dispose()
        }
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }
    Assert-RegularNonEmptyFile -Path $Destination -Label "Downloaded $AssetName"
}

function Verify-Sha256Sums {
    param(
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$ArchiveName,
        [Parameter(Mandatory = $true)][string]$ActualSha256
    )
    $raw = [System.IO.File]::ReadAllText($SumsPath, [System.Text.UTF8Encoding]::new($false, $true))
    if ($raw.Contains("`r")) {
        throw 'SHA256SUMS contains invalid carriage return characters.'
    }
    $lines = $raw -split "`n"
    if ($lines.Length -gt 0 -and $lines[$lines.Length - 1] -eq '') {
        $lines = if ($lines.Length -eq 1) { @() } else { $lines[0..($lines.Length - 2)] }
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $expected = $null
    $count = 0
    foreach ($line in $lines) {
        if ($line -notmatch '^([a-f0-9]{64})  ([A-Za-z0-9._-]+)$') {
            throw "SHA256SUMS contains a malformed entry: $line"
        }
        $hash = $Matches[1]
        $fname = $Matches[2]
        if ($fname.StartsWith('.') -or $fname.Contains('..')) {
            throw "SHA256SUMS contains an unsafe filename: $fname"
        }
        if (-not $seen.Add($fname)) {
            throw "SHA256SUMS contains a duplicate entry: $fname"
        }
        if ($fname -ceq $ArchiveName) {
            $expected = $hash
            $count++
        }
    }
    if ($count -ne 1) {
        throw "SHA256SUMS does not contain a unique entry for $ArchiveName"
    }
    if ($ActualSha256 -cne $expected) {
        throw "SHA-256 checksum mismatch for $ArchiveName (expected $expected, got $ActualSha256)"
    }
}

function Expand-VerifiedZip {
    param(
        [Parameter(Mandatory = $true)][string]$ArchivePath,
        [Parameter(Mandatory = $true)][string]$ExtractDir
    )
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $allowed = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($name in @('lit.exe', 'LICENSE', 'NOTICE.md', 'THIRD_PARTY_NOTICES.txt')) {
        [void]$allowed.Add($name)
    }
    $seenExact = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $seenCI = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $maxFileBytes = 134217728L
    $maxTotalBytes = 268435456L
    $totalBytes = 0L

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if (
                [string]::IsNullOrEmpty($name) -or
                $name.Contains('/') -or
                $name.Contains('\') -or
                $name.Contains(':') -or
                $name.Contains('..') -or
                (-not $allowed.Contains($name))
            ) {
                throw "Unsafe or unexpected archive entry: $name"
            }
            if (-not $seenCI.Add($name)) {
                throw "Duplicate archive entry: $name"
            }
            [void]$seenExact.Add($name)
            $unixType = (($entry.ExternalAttributes -shr 16) -band 0xF000)
            if ($unixType -ne 0 -and $unixType -ne 0x8000) {
                throw "Archive entry is not a regular file: $name"
            }
            if (($entry.ExternalAttributes -band 0x400) -ne 0) {
                throw "Archive entry must not be a reparse point: $name"
            }
            if ($entry.Length -lt 0 -or $entry.Length -gt $maxFileBytes) {
                throw "Archive entry size out of bounds: $name ($($entry.Length))"
            }
            $totalBytes += $entry.Length
            if ($totalBytes -gt $maxTotalBytes) {
                throw 'Archive exceeds maximum allowed extracted size.'
            }
        }
        if ($seenExact.Count -ne $allowed.Count) {
            throw 'Archive must contain exactly lit.exe, LICENSE, NOTICE.md, and THIRD_PARTY_NOTICES.txt.'
        }

        foreach ($entry in $zip.Entries) {
            $destPath = [System.IO.Path]::Combine($ExtractDir, $entry.FullName)
            $srcStream = $entry.Open()
            $dstStream = [System.IO.File]::Open($destPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
            try {
                $buffer = New-Object byte[] 65536
                $written = 0L
                while (($read = $srcStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $written += $read
                    if ($written -gt $maxFileBytes -or $written -gt $entry.Length) {
                        throw "Archive entry exceeded declared size: $($entry.FullName)"
                    }
                    $dstStream.Write($buffer, 0, $read)
                }
                if ($written -ne $entry.Length) {
                    throw "Archive entry truncated: $($entry.FullName)"
                }
            } finally {
                $dstStream.Dispose()
                $srcStream.Dispose()
            }
        }
    } finally {
        $zip.Dispose()
    }
}

function Install-FileAtomically {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationDir,
        [Parameter(Mandatory = $true)][string]$FileName
    )
    $destPath = Join-Path $DestinationDir $FileName
    $stagedPath = Join-Path $DestinationDir (".$FileName.tmp.$([System.Guid]::NewGuid().ToString('N'))")
    try {
        [System.IO.File]::Copy($SourcePath, $stagedPath, $false)
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            [System.IO.File]::Move($stagedPath, $destPath, $true)
        } else {
            Move-Item -LiteralPath $stagedPath -Destination $destPath -Force
        }
    } finally {
        if (Test-Path -LiteralPath $stagedPath) {
            Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
        }
    }
}

if (-not $FromRelease) {
    if ($Version -or $ReleaseBaseUrl -or $MinisignPubkey -or $Target) {
        throw 'Flags -Version, -ReleaseBaseUrl, -MinisignPubkey, and -Target require -FromRelease.'
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Cargo is required. Install Rust and the C++ build tools, then try again.'
    }
    $installArgs = @('install', '--locked', '--path', $PSScriptRoot, '--bin', 'lit')
    if ($InstallRoot) {
        $installArgs += @('--root', $InstallRoot)
    }
    & cargo @installArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    Write-Host 'OpenLit is installed. The executable is lit.exe in your Cargo installation directory.'
    Write-Host 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
    exit 0
}

# -FromRelease verified binary installation mode
$resolvedVersion = if ($Version) { $Version } else { Read-CargoVersion }
if ($resolvedVersion.StartsWith('v')) {
    $resolvedVersion = $resolvedVersion.Substring(1)
}
if ($resolvedVersion -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$') {
    throw "Invalid release version: $resolvedVersion"
}

$resolvedTarget = if ($Target) { $Target } else { 'x86_64-pc-windows-msvc' }
if ($resolvedTarget -cne 'x86_64-pc-windows-msvc') {
    throw "Unsupported Windows release target: $resolvedTarget"
}

$pubkeyPath = if ($MinisignPubkey) { $MinisignPubkey } else { Join-Path $PSScriptRoot 'keys\openlit.pub' }
Assert-RegularNonEmptyFile -Path $pubkeyPath -Label 'Minisign public key'

$baseUrl = if ($ReleaseBaseUrl) { $ReleaseBaseUrl } else { "https://github.com/mgkwill/lit/releases/download/v$resolvedVersion" }
if ($baseUrl -match '[\s\x00-\x1F\x7F\\?#@]' -or $baseUrl -match '(/\.\./|/\.\.$)') {
    throw "Invalid release base URL: $baseUrl"
}
$baseUrl = $baseUrl.TrimEnd('/')
$urlMode = if ($baseUrl -match '^https://[A-Za-z0-9.-]+(:[0-9]+)?(/.*)?$') {
    'https'
} elseif ($baseUrl -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/.*)?$') {
    'http'
} elseif ($baseUrl -match '^file:///.*$') {
    'file'
} else {
    throw "Release base URL must use https://, loopback http://, or file:///: $baseUrl"
}

if (-not (Get-Command minisign -ErrorAction SilentlyContinue)) {
    throw 'minisign is required for -FromRelease installation.'
}

$effectiveRoot = if ($InstallRoot) {
    $InstallRoot
} elseif ($env:CARGO_HOME) {
    $env:CARGO_HOME
} elseif ($env:USERPROFILE) {
    Join-Path $env:USERPROFILE '.cargo'
} else {
    throw 'Unable to determine install directory; pass -InstallRoot.'
}

$archiveName = "openlit-$resolvedVersion-$resolvedTarget.zip"
$sigName = "$archiveName.minisig"
$sumsName = 'SHA256SUMS'

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("openlit-release-" + [System.Guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmpDir)
try {
    $archivePath = Join-Path $tmpDir $archiveName
    $sigPath = Join-Path $tmpDir $sigName
    $sumsPath = Join-Path $tmpDir $sumsName

    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $archiveName -Destination $archivePath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $sigName -Destination $sigPath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $sumsName -Destination $sumsPath -Mode $urlMode

    # 1. Verify Minisign signature BEFORE trusting checksums or extracting.
    & minisign -V -H -q -p $pubkeyPath -x $sigPath -m $archivePath
    if ($LASTEXITCODE -ne 0) {
        throw "Minisign signature verification failed for $archiveName."
    }

    # 2. Verify SHA-256 digest against SHA256SUMS.
    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Verify-Sha256Sums -SumsPath $sumsPath -ArchiveName $archiveName -ActualSha256 $actualSha

    # 3. Validate every zip entry and extract to an isolated directory.
    $extractDir = Join-Path $tmpDir 'extract'
    [void][System.IO.Directory]::CreateDirectory($extractDir)
    Expand-VerifiedZip -ArchivePath $archivePath -ExtractDir $extractDir

    foreach ($name in @('lit.exe', 'LICENSE', 'NOTICE.md', 'THIRD_PARTY_NOTICES.txt')) {
        Assert-RegularNonEmptyFile -Path (Join-Path $extractDir $name) -Label "Extracted $name"
    }

    # 4. Install atomically into bin and share/doc/openlit.
    $binDir = Join-Path $effectiveRoot 'bin'
    $docDir = Join-Path $effectiveRoot 'share\doc\openlit'
    [void][System.IO.Directory]::CreateDirectory($binDir)
    [void][System.IO.Directory]::CreateDirectory($docDir)

    Install-FileAtomically -SourcePath (Join-Path $extractDir 'lit.exe') -DestinationDir $binDir -FileName 'lit.exe'
    foreach ($notice in @('LICENSE', 'NOTICE.md', 'THIRD_PARTY_NOTICES.txt')) {
        Install-FileAtomically -SourcePath (Join-Path $extractDir $notice) -DestinationDir $docDir -FileName $notice
    }

    Write-Host "Verified and installed OpenLit $resolvedVersion ($resolvedTarget) to $(Join-Path $binDir 'lit.exe')"
    Write-Host "License and notices installed to $docDir"
    Write-Host 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
