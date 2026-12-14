# Uji pemeriksaan "Remox masih berjalan" pada installer dan uninstaller.
# Installer uji memakai installer\RemoxRunning.nsh yang sama dengan Remox.nsi, tetapi hanya
# menulis berkas penanda di build\installer-qa; registry, shortcut Start Menu, dan instalasi
# pengguna tidak disentuh. Proses pengunci adalah salinan PING.EXE milik uji ini sendiri.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$compiler = Join-Path $repo 'build\tools\nsis-3.12\Bin\makensis.exe'
if (-not (Test-Path -LiteralPath $compiler)) {
    $commonRaw = (& git -C $repo rev-parse --git-common-dir 2>$null)
    if ($LASTEXITCODE -eq 0 -and $commonRaw) {
        $commonText = ($commonRaw | Select-Object -First 1).ToString().Trim()
        if ($commonText) {
            $commonAbs = if ([IO.Path]::IsPathRooted($commonText)) {
                $commonText
            } else {
                [IO.Path]::GetFullPath((Join-Path $repo $commonText))
            }
            $sharedCompiler = Join-Path (Split-Path -Parent $commonAbs) 'build\tools\nsis-3.12\Bin\makensis.exe'
            if (Test-Path -LiteralPath $sharedCompiler) {
                $compiler = $sharedCompiler
            }
        }
    }
}
$qa = Join-Path $repo 'build\installer-qa'
$app = Join-Path $qa 'app'
$qtBin = Join-Path $app '_internal\PyQt6\Qt6\bin'
$marker = Join-Path $app 'installed.marker'
$include = Join-Path $repo 'installer\RemoxRunning.nsh'

if (-not (Test-Path -LiteralPath $compiler)) { throw "NSIS 3.12 compiler not found at $compiler" }
if (Test-Path -LiteralPath $qa) { Remove-Item -LiteralPath $qa -Recurse -Force }
New-Item -ItemType Directory -Path $qtBin -Force | Out-Null

$script = @"
!include "LogicLib.nsh"
!include "$include"
Name "Remox installer QA"
OutFile "$qa\qa-setup.exe"
InstallDir "$app"
RequestExecutionLevel user
Unicode true
SilentInstall silent
SilentUnInstall silent
!insertmacro REMOX_REQUIRE_CLOSED ""
!insertmacro REMOX_REQUIRE_CLOSED "un."
Section
  Call RequireRemoxClosed
  !insertmacro REMOX_CLEAN_PAYLOAD
  FileOpen `$0 "`$INSTDIR\installed.marker" w
  FileClose `$0
  WriteUninstaller "`$INSTDIR\qa-uninstall.exe"
SectionEnd
Section "Uninstall"
  Call un.RequireRemoxClosed
  Delete "`$INSTDIR\installed.marker"
SectionEnd
"@
$nsi = Join-Path $qa 'qa.nsi'
[IO.File]::WriteAllText($nsi, $script, (New-Object Text.UTF8Encoding($true)))
& $compiler /V2 $nsi | Out-Null
if ($LASTEXITCODE -ne 0) { throw "makensis failed with exit code $LASTEXITCODE" }

function Invoke-Setup([string]$exe, [string[]]$arguments) {
    $p = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -Wait -WindowStyle Hidden
    return $p.ExitCode
}
function Start-Locker([string]$path) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\PING.EXE') -Destination $path -Force
    $p = Start-Process -FilePath $path -ArgumentList '-n', '60', '127.0.0.1' -PassThru -WindowStyle Hidden
    Start-Sleep -Milliseconds 400
    return $p
}
function Assert-True([bool]$condition, [string]$message) {
    if (-not $condition) { throw "FAIL: $message" }
    Write-Output "PASS: $message"
}

$setup = Join-Path $qa 'qa-setup.exe'
$code = Invoke-Setup $setup @('/S')
Assert-True ($code -eq 0 -and (Test-Path -LiteralPath $marker)) "install proceeds when Remox is not present (exit $code)"
Remove-Item -LiteralPath $marker -Force

# Berkas sisa versi lama di _internal: harus bertahan bila pemasangan batal, dan hilang
# sesudah pemasangan berhasil.
$stale = Join-Path $app '_internal\stale-from-old-version.dll'
New-Item -ItemType Directory -Path (Split-Path -Parent $stale) -Force | Out-Null
Set-Content -LiteralPath $stale -Value 'old' -Encoding ascii

$remox = Join-Path $app 'Remox.exe'
$locker = Start-Locker $remox
try {
    $code = Invoke-Setup $setup @('/S')
    Assert-True ($code -eq 2 -and -not (Test-Path -LiteralPath $marker) -and (Test-Path -LiteralPath $stale)) "install stops before writing or cleaning while Remox.exe runs (exit $code)"
} finally { Stop-Process -Id $locker.Id -Force; $locker.WaitForExit() }

$web = Join-Path $qtBin 'QtWebEngineProcess.exe'
$locker = Start-Locker $web
try {
    $code = Invoke-Setup $setup @('/S')
    Assert-True ($code -eq 2 -and -not (Test-Path -LiteralPath $marker)) "install stops while only QtWebEngineProcess.exe runs (exit $code)"
} finally { Stop-Process -Id $locker.Id -Force; $locker.WaitForExit() }

$code = Invoke-Setup $setup @('/S')
Assert-True ($code -eq 0 -and (Test-Path -LiteralPath $marker) -and -not (Test-Path -LiteralPath $stale)) "install proceeds after Remox closes and removes files left by the old version (exit $code)"

$uninstall = Join-Path $app 'qa-uninstall.exe'
$locker = Start-Locker $remox
try {
    $code = Invoke-Setup $uninstall @('/S', "_?=$app")
    Assert-True ($code -eq 2 -and (Test-Path -LiteralPath $marker)) "uninstall stops before deleting while Remox.exe runs (exit $code)"
} finally { Stop-Process -Id $locker.Id -Force; $locker.WaitForExit() }

$code = Invoke-Setup $uninstall @('/S', "_?=$app")
Assert-True ($code -eq 0 -and -not (Test-Path -LiteralPath $marker)) "uninstall proceeds after Remox closes (exit $code)"
