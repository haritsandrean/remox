param(
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$')]
    [string]$Version = '0.1.0-rust.1',
    [switch]$SkipBuild,
    [string]$NsisToolsDir = ''
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$rustDir = $repo
$rustExe = Join-Path $rustDir 'target\release\remox.exe'
$package = Join-Path $repo 'build\remox-candidate\dist\Remox'
$release = Join-Path $repo 'build\remox-candidate\release'
$script = Join-Path $repo 'installer\Remox.nsi'
$expectedToolHash = '56581f90db321581c5381193d796fffcf2d24b2f8fed2160a6c6a3baa67f2c4f'

function Resolve-NsisToolsDir([string]$RepoRoot, [string]$OverrideDir) {
    if ($OverrideDir -and $OverrideDir.Trim()) {
        return (Resolve-Path -LiteralPath $OverrideDir.Trim()).Path
    }
    $localTools = Join-Path $RepoRoot 'build\tools'
    if (Test-Path -LiteralPath (Join-Path $localTools 'nsis-3.12\Bin\makensis.exe')) {
        return $localTools
    }
    $commonRaw = (& git -C $RepoRoot rev-parse --git-common-dir 2>$null)
    if ($LASTEXITCODE -eq 0 -and $commonRaw) {
        $commonText = ($commonRaw | Select-Object -First 1).ToString().Trim()
        if ($commonText) {
            $commonAbs = if ([IO.Path]::IsPathRooted($commonText)) {
                $commonText
            } else {
                [IO.Path]::GetFullPath((Join-Path $RepoRoot $commonText))
            }
            $commonParent = Split-Path -Parent $commonAbs
            $sharedTools = Join-Path $commonParent 'build\tools'
            if (Test-Path -LiteralPath (Join-Path $sharedTools 'nsis-3.12\Bin\makensis.exe')) {
                return $sharedTools
            }
        }
    }
    throw "NSIS 3.12 tools directory not found under '$localTools' or shared git worktree parent."
}

$toolsDir = Resolve-NsisToolsDir -RepoRoot $repo -OverrideDir $NsisToolsDir
$toolZip = Join-Path $toolsDir 'nsis-3.12.zip'
$compiler = Join-Path $toolsDir 'nsis-3.12\Bin\makensis.exe'

if (-not (Test-Path -LiteralPath $compiler)) {
    throw "NSIS 3.12 compiler not found at $compiler"
}
if (-not (Test-Path -LiteralPath $toolZip)) {
    throw "NSIS source archive not found at $toolZip"
}
$actualToolHash = (Get-FileHash -LiteralPath $toolZip -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualToolHash -ne $expectedToolHash) {
    throw "NSIS source archive checksum mismatch: $actualToolHash"
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [System.IO.Compression.ZipFile]::OpenRead($toolZip)
try {
    $entry = $archive.GetEntry('nsis-3.12/Bin/makensis.exe')
    if ($null -eq $entry) { throw 'NSIS archive does not contain the expected compiler.' }
    $stream = $entry.Open()
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $zipCompilerHash = -join ($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('x2') })
    } finally {
        $sha.Dispose()
        $stream.Dispose()
    }
} finally {
    $archive.Dispose()
}
$compilerHash = (Get-FileHash -LiteralPath $compiler -Algorithm SHA256).Hash.ToLowerInvariant()
if ($compilerHash -ne $zipCompilerHash) {
    throw "Extracted NSIS compiler checksum mismatch: $compilerHash"
}

if (-not $SkipBuild -or -not (Test-Path -LiteralPath $rustExe)) {
    Push-Location $rustDir
    try {
        cargo build --release -p remox-app
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release -p remox-app failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}
if (-not (Test-Path -LiteralPath $rustExe)) {
    throw "Release binary is missing: $rustExe"
}

$smokeOut = & $rustExe --smoke-test | Out-String
if ($LASTEXITCODE -ne 0 -or $smokeOut -notmatch '"status"\s*:\s*"PASS"') {
    throw "Release binary failed --smoke-test gate (exit=$LASTEXITCODE): $smokeOut"
}

if (Test-Path -LiteralPath $package) {
    Remove-Item -LiteralPath $package -Recurse -Force
}
$packageLicenses = Join-Path $package 'licenses'
New-Item -ItemType Directory -Path $packageLicenses -Force | Out-Null

Copy-Item -LiteralPath $rustExe -Destination (Join-Path $package 'Remox.exe') -Force
foreach ($doc in @('LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md')) {
    $srcDoc = Join-Path $repo $doc
    if (-not (Test-Path -LiteralPath $srcDoc)) {
        throw "Required package file is missing: $srcDoc"
    }
    Copy-Item -LiteralPath $srcDoc -Destination (Join-Path $package $doc) -Force
}
foreach ($fontLic in @('PlusJakartaSans-OFL.txt', 'JetBrainsMono-OFL.txt')) {
    $srcLic = Join-Path (Join-Path $repo 'licenses') $fontLic
    if (-not (Test-Path -LiteralPath $srcLic)) {
        throw "Required bundled font license is missing: $srcLic"
    }
    Copy-Item -LiteralPath $srcLic -Destination (Join-Path $packageLicenses $fontLic) -Force
}

New-Item -ItemType Directory -Path $release -Force | Out-Null
$setup = Join-Path $release "Remox-$Version-Setup.exe"
$zip = Join-Path $release "Remox-$Version-portable.zip"
$started = Get-Date
& $compiler "/DAPP_VERSION=$Version" "/DSOURCE_DIR=$package" "/DOUTPUT_DIR=$release" $script
if ($LASTEXITCODE -ne 0) { throw "NSIS compiler failed with exit code $LASTEXITCODE" }
if (-not (Test-Path -LiteralPath $setup)) { throw "Expected setup is missing: $setup" }
if ((Get-Item -LiteralPath $setup).LastWriteTime -lt $started.AddSeconds(-2)) {
    throw 'Setup output predates this build; refusing to report a stale installer.'
}

Compress-Archive -LiteralPath $package -DestinationPath $zip -CompressionLevel Optimal -Force
if (-not (Test-Path -LiteralPath $zip)) { throw "Portable ZIP is missing: $zip" }

$hashes = @($setup, $zip) | ForEach-Object {
    $digest = (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $(Split-Path -Leaf $_)"
}
$sumsPath = Join-Path $release 'SHA256SUMS.txt'
$hashes | Set-Content -LiteralPath $sumsPath -Encoding ascii

$setupBytes = (Get-Item -LiteralPath $setup).Length
$zipBytes = (Get-Item -LiteralPath $zip).Length
Write-Output ("Setup: {0} ({1} bytes, {2:N2} MB)" -f $setup, $setupBytes, ($setupBytes / 1MB))
Write-Output ("Portable ZIP: {0} ({1} bytes, {2:N2} MB)" -f $zip, $zipBytes, ($zipBytes / 1MB))
Write-Output "Checksums: $sumsPath"
