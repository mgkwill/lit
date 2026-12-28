# Build and install OpenLit from this checkout, or install a verified release binary.
# The command remains lit.exe.
[CmdletBinding()]
param(
    [string]$InstallRoot,
    [switch]$FromRelease,
    [string]$Version,
    [string]$ReleaseBaseUrl,
    [string]$MinisignPubkey,
    [string]$SourceCommit,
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

function Prepare-SafeInstallRoot {
    param([Parameter(Mandatory = $true)][string]$RawPath)
    if ([string]::IsNullOrWhiteSpace($RawPath)) {
        throw 'Install directory must not be empty.'
    }
    if ($RawPath -match '[\x00-\x1F\x7F]') {
        throw 'Install directory must not contain control characters.'
    }
    if ($RawPath -match '(^|[\\/])\.\.?([\\/]|$)') {
        throw "Install directory must not contain dot or parent traversal segments: $RawPath"
    }
    $resolved = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RawPath)
    if (-not [System.IO.Path]::IsPathRooted($resolved)) {
        throw "Install directory must resolve to an absolute filesystem path: $RawPath"
    }
    $pathRoot = [System.IO.Path]::GetPathRoot($resolved)
    if ([string]::IsNullOrEmpty($pathRoot)) {
        throw "Install directory must resolve to a fully qualified path: $RawPath"
    }
    $trimmed = $resolved.TrimEnd('\', '/')
    if ($trimmed.Length -lt $pathRoot.Length -or $resolved -eq $pathRoot) {
        $trimmed = $pathRoot
    }
    Assert-RealDirectory -Path $pathRoot
    $remainder = $trimmed.Substring($pathRoot.Length)
    $current = $pathRoot
    if ($remainder) {
        foreach ($segment in ($remainder -split '[\\/]+')) {
            if ([string]::IsNullOrEmpty($segment)) {
                continue
            }
            if ($segment -eq '.' -or $segment -eq '..') {
                throw "Install directory must not contain dot or parent traversal segments: $RawPath"
            }
            $current = Join-Path $current $segment
            Assert-RealDirectory -Path $current
        }
    }
    return $current
}

function Assert-RealDirectory {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path -Force
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to install through symlink or junction: $Path"
        }
        if (-not $item.PSIsContainer) {
            throw "Destination path is not a directory: $Path"
        }
    } else {
        [void][System.IO.Directory]::CreateDirectory($Path)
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
    try {
        $handler.SslProtocols = [System.Security.Authentication.SslProtocols]::Tls12 -bor [System.Security.Authentication.SslProtocols]::Tls13
    } catch {
        $handler.SslProtocols = [System.Security.Authentication.SslProtocols]::Tls12
    }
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

function Verify-ReleaseMetadata {
    param(
        [Parameter(Mandatory = $true)][string]$MetadataPath,
        [Parameter(Mandatory = $true)][string]$ExpectedVersion,
        [Parameter(Mandatory = $true)][string]$ArchiveName,
        [Parameter(Mandatory = $true)][string]$ActualSha256,
        [string]$ExpectedCommit
    )
    $raw = [System.IO.File]::ReadAllText($MetadataPath, [System.Text.UTF8Encoding]::new($false, $true))
    $trimmed = $raw.Trim()
    if (-not $trimmed.StartsWith('{')) {
        throw 'RELEASE.json must be a single JSON object.'
    }
    $data = ConvertFrom-Json -InputObject $raw
    if ($null -eq $data -or $data -isnot [pscustomobject]) {
        throw 'RELEASE.json schema mismatch.'
    }
    $keys = @($data.PSObject.Properties.Name | Sort-Object)
    $expectedKeys = @('archives', 'product', 'purpose', 'source_commit', 'version')
    if (($keys -join ',') -cne ($expectedKeys -join ',')) {
        throw 'RELEASE.json schema mismatch.'
    }
    if ($data.product -isnot [string] -or $data.product -cne 'OpenLit') {
        throw "RELEASE.json product mismatch: $($data.product)"
    }
    if ($data.version -isnot [string] -or $data.version -cne $ExpectedVersion) {
        throw "RELEASE.json version mismatch (expected $ExpectedVersion, got $($data.version))"
    }
    if ($data.purpose -isnot [string] -or $data.purpose -cne 'release-candidate') {
        throw "RELEASE.json purpose is not release-candidate: $($data.purpose)"
    }
    if ($data.source_commit -isnot [string] -or $data.source_commit -cnotmatch '\A[a-f0-9]{40}\z') {
        throw 'RELEASE.json source_commit is invalid.'
    }
    if ($ExpectedCommit -and $data.source_commit -cne $ExpectedCommit) {
        throw "RELEASE.json source_commit mismatch (expected $ExpectedCommit, got $($data.source_commit))"
    }
    if ($null -eq $data.archives -or $data.archives -isnot [pscustomobject]) {
        throw 'RELEASE.json archives map is missing or invalid.'
    }
    $archiveProps = @($data.archives.PSObject.Properties)
    if ($archiveProps.Count -eq 0) {
        throw 'RELEASE.json archives map is empty.'
    }
    $matched = $null
    foreach ($prop in $archiveProps) {
        $k = $prop.Name
        $v = $prop.Value
        if ($k -cnotmatch '\A[A-Za-z0-9._-]+\z' -or $k.StartsWith('.') -or $k.Contains('..')) {
            throw "RELEASE.json contains unsafe archive key: $k"
        }
        if ($v -isnot [string] -or $v -cnotmatch '\A[a-f0-9]{64}\z') {
            throw "RELEASE.json contains invalid digest for $k"
        }
        if ($k -ceq $ArchiveName) {
            $matched = $v
        }
    }
    if ($null -eq $matched) {
        throw "RELEASE.json does not list $ArchiveName"
    }
    if ($matched -cne $ActualSha256) {
        throw "RELEASE.json digest mismatch for $ArchiveName (expected $matched, got $ActualSha256)"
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

if ($PSBoundParameters.ContainsKey('InstallRoot') -and [string]::IsNullOrWhiteSpace($InstallRoot)) {
    throw '-InstallRoot must not be empty.'
}
if ($PSBoundParameters.ContainsKey('Version') -and [string]::IsNullOrWhiteSpace($Version)) {
    throw '-Version must not be empty.'
}
if ($PSBoundParameters.ContainsKey('ReleaseBaseUrl') -and [string]::IsNullOrWhiteSpace($ReleaseBaseUrl)) {
    throw '-ReleaseBaseUrl must not be empty.'
}
if ($PSBoundParameters.ContainsKey('MinisignPubkey') -and [string]::IsNullOrWhiteSpace($MinisignPubkey)) {
    throw '-MinisignPubkey must not be empty.'
}
if ($PSBoundParameters.ContainsKey('SourceCommit') -and [string]::IsNullOrWhiteSpace($SourceCommit)) {
    throw '-SourceCommit must not be empty.'
}
if ($PSBoundParameters.ContainsKey('Target') -and [string]::IsNullOrWhiteSpace($Target)) {
    throw '-Target must not be empty.'
}

if (-not $FromRelease) {
    if (
        $PSBoundParameters.ContainsKey('Version') -or
        $PSBoundParameters.ContainsKey('ReleaseBaseUrl') -or
        $PSBoundParameters.ContainsKey('MinisignPubkey') -or
        $PSBoundParameters.ContainsKey('SourceCommit') -or
        $PSBoundParameters.ContainsKey('Target')
    ) {
        throw 'Flags -Version, -ReleaseBaseUrl, -MinisignPubkey, -SourceCommit, and -Target require -FromRelease.'
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw 'Cargo is required. Install Rust and the C++ build tools, then try again.'
    }
    $installArgs = @('install', '--locked', '--path', $PSScriptRoot, '--bin', 'lit')
    if ($PSBoundParameters.ContainsKey('InstallRoot')) {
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
$resolvedVersion = if ($PSBoundParameters.ContainsKey('Version')) { $Version } else { Read-CargoVersion }
if ($resolvedVersion.StartsWith('v')) {
    $resolvedVersion = $resolvedVersion.Substring(1)
}
# Match SHA256SUMS filename grammar (no '+' build metadata).
if ($resolvedVersion -cnotmatch '\A[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?\z') {
    throw "Invalid release version: $resolvedVersion"
}

if ($PSBoundParameters.ContainsKey('SourceCommit') -and $SourceCommit -cnotmatch '\A[a-f0-9]{40}\z') {
    throw "Invalid -SourceCommit SHA (expected 40 lowercase hex chars): $SourceCommit"
}

$resolvedTarget = if ($PSBoundParameters.ContainsKey('Target')) { $Target } else { 'x86_64-pc-windows-msvc' }
if ($resolvedTarget -cne 'x86_64-pc-windows-msvc') {
    throw "Unsupported Windows release target: $resolvedTarget"
}

$pubkeyPath = if ($PSBoundParameters.ContainsKey('MinisignPubkey')) { $MinisignPubkey } else { Join-Path $PSScriptRoot 'keys\openlit.pub' }
Assert-RegularNonEmptyFile -Path $pubkeyPath -Label 'Minisign public key'

$baseUrl = if ($PSBoundParameters.ContainsKey('ReleaseBaseUrl')) { $ReleaseBaseUrl } else { "https://github.com/mgkwill/lit/releases/download/v$resolvedVersion" }
$lowerUrl = $baseUrl.ToLowerInvariant()
if (
    $baseUrl -match '[\s\x00-\x1F\x7F\\?#@{}]' -or
    $lowerUrl -match '(/\.\./|/\.\.$|/\./|/\.$|%2e|%2f|%5c)'
) {
    throw "Invalid release base URL: $baseUrl"
}
$baseUrl = $baseUrl.TrimEnd('/')
$urlNoIpv6Loopback = if ($baseUrl.StartsWith('http://[::1]', [System.StringComparison]::OrdinalIgnoreCase)) {
    $baseUrl.Substring('http://[::1]'.Length)
} else {
    $baseUrl
}
if ($urlNoIpv6Loopback.Contains('[') -or $urlNoIpv6Loopback.Contains(']')) {
    throw "Release base URL must not contain brackets outside IPv6 loopback host: $baseUrl"
}
$urlMode = if ($baseUrl -match '^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[^\s]*)?$') {
    'https'
} elseif ($baseUrl -match '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?(/[^\s]*)?$') {
    'http'
} elseif ($baseUrl -match '^file:///[^\s]*$') {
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
$archiveSigName = "$archiveName.minisig"
$sumsName = 'SHA256SUMS'
$sumsSigName = 'SHA256SUMS.minisig'
$releaseName = 'RELEASE.json'
$releaseSigName = 'RELEASE.json.minisig'

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("openlit-release-" + [System.Guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmpDir)
try {
    $archivePath = Join-Path $tmpDir $archiveName
    $archiveSigPath = Join-Path $tmpDir $archiveSigName
    $sumsPath = Join-Path $tmpDir $sumsName
    $sumsSigPath = Join-Path $tmpDir $sumsSigName
    $releasePath = Join-Path $tmpDir $releaseName
    $releaseSigPath = Join-Path $tmpDir $releaseSigName

    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $archiveName -Destination $archivePath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $archiveSigName -Destination $archiveSigPath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $sumsName -Destination $sumsPath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $sumsSigName -Destination $sumsSigPath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $releaseName -Destination $releasePath -Mode $urlMode
    Download-ReleaseAsset -BaseUrl $baseUrl -AssetName $releaseSigName -Destination $releaseSigPath -Mode $urlMode

    # 1. Authenticate archive, SHA256SUMS, and RELEASE.json BEFORE parsing metadata or extracting.
    & minisign -V -H -q -p $pubkeyPath -x $archiveSigPath -m $archivePath
    if ($LASTEXITCODE -ne 0) {
        throw "Minisign signature verification failed for $archiveName."
    }
    & minisign -V -H -q -p $pubkeyPath -x $sumsSigPath -m $sumsPath
    if ($LASTEXITCODE -ne 0) {
        throw "Minisign signature verification failed for $sumsName."
    }
    & minisign -V -H -q -p $pubkeyPath -x $releaseSigPath -m $releasePath
    if ($LASTEXITCODE -ne 0) {
        throw "Minisign signature verification failed for $releaseName."
    }

    # 2. Verify SHA-256 digest and signed release metadata bind the archive to the requested version.
    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    Verify-Sha256Sums -SumsPath $sumsPath -ArchiveName $archiveName -ActualSha256 $actualSha
    Verify-ReleaseMetadata -MetadataPath $releasePath -ExpectedVersion $resolvedVersion -ArchiveName $archiveName -ActualSha256 $actualSha -ExpectedCommit $SourceCommit

    # 3. Validate every zip entry and extract to an isolated directory.
    $extractDir = Join-Path $tmpDir 'extract'
    [void][System.IO.Directory]::CreateDirectory($extractDir)
    Expand-VerifiedZip -ArchivePath $archivePath -ExtractDir $extractDir

    foreach ($name in @('lit.exe', 'LICENSE', 'NOTICE.md', 'THIRD_PARTY_NOTICES.txt')) {
        Assert-RegularNonEmptyFile -Path (Join-Path $extractDir $name) -Label "Extracted $name"
    }

    # 4. Resolve and validate the install root and every ancestor/descendant directory
    #    (no symlinks/junctions), preflight all targets, stage every file, then publish notices before lit.exe.
    $effectiveRoot = Prepare-SafeInstallRoot -RawPath $effectiveRoot
    $binDir = Join-Path $effectiveRoot 'bin'
    $shareDir = Join-Path $effectiveRoot 'share'
    $docParent = Join-Path $shareDir 'doc'
    $docDir = Join-Path $docParent 'openlit'
    Assert-RealDirectory -Path $binDir
    Assert-RealDirectory -Path $shareDir
    Assert-RealDirectory -Path $docParent
    Assert-RealDirectory -Path $docDir

    $stagePlan = @(
        @{ Source = (Join-Path $extractDir 'LICENSE'); Dir = $docDir; Name = 'LICENSE' },
        @{ Source = (Join-Path $extractDir 'NOTICE.md'); Dir = $docDir; Name = 'NOTICE.md' },
        @{ Source = (Join-Path $extractDir 'THIRD_PARTY_NOTICES.txt'); Dir = $docDir; Name = 'THIRD_PARTY_NOTICES.txt' },
        @{ Source = (Join-Path $extractDir 'lit.exe'); Dir = $binDir; Name = 'lit.exe' }
    )
    $stagedEntries = @()
    try {
        foreach ($entry in $stagePlan) {
            $destPath = Join-Path $entry.Dir $entry.Name
            if (Test-Path -LiteralPath $destPath -PathType Container) {
                throw "Refusing to replace directory with file: $destPath"
            }
            $stagedPath = Join-Path $entry.Dir (".$($entry.Name).tmp.$([System.Guid]::NewGuid().ToString('N'))")
            [System.IO.File]::Copy($entry.Source, $stagedPath, $false)
            $stagedEntries += @{ Staged = $stagedPath; Dest = $destPath }
        }
        foreach ($item in $stagedEntries) {
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                [System.IO.File]::Move($item.Staged, $item.Dest, $true)
            } else {
                Move-Item -LiteralPath $item.Staged -Destination $item.Dest -Force
            }
        }
    } finally {
        foreach ($item in $stagedEntries) {
            if (Test-Path -LiteralPath $item.Staged) {
                Remove-Item -LiteralPath $item.Staged -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Write-Host "Verified and installed OpenLit $resolvedVersion ($resolvedTarget) to $(Join-Path $binDir 'lit.exe')"
    Write-Host "License and notices installed to $docDir"
    Write-Host 'Run lit --version from that directory. See docs/INSTALL.md for setup details.'
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
