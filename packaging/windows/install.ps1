[CmdletBinding()]
param(
    [string]$SourceDir = "",
    [string]$InstallDir = "",
    [switch]$SkipPathUpdate
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrEmpty($SourceDir)) {
    $SourceDir = $PSScriptRoot
}
if ([string]::IsNullOrEmpty($SourceDir)) {
    $SourceDir = (Get-Location).Path
}
if ([string]::IsNullOrEmpty($InstallDir)) {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Koi"
}

# Koi Windows Installer (ASCII-only for Windows PowerShell 5.1+ and PowerShell 7+)
# Installs koi-runtime.exe into %LOCALAPPDATA%\Programs\Koi\ (Keeper-trusted root)
# alongside koi.exe and optional Portal APKs, and adds InstallDir to User PATH.

function Find-Asset {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string]$BaseDir
    )
    $candidates = @(
        (Join-Path $BaseDir $FileName),
        (Join-Path (Split-Path $BaseDir -Parent) $FileName),
        (Join-Path (Split-Path (Split-Path $BaseDir -Parent) -Parent) ("target\release\" + $FileName))
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }
    return $null
}

$runtimeSrc = Find-Asset -FileName "koi-runtime.exe" -BaseDir $SourceDir
$cliSrc = Find-Asset -FileName "koi.exe" -BaseDir $SourceDir

if (-not $runtimeSrc) {
    throw "koi-runtime.exe not found in '$SourceDir' or target\release."
}
if (-not $cliSrc) {
    throw "koi.exe not found in '$SourceDir' or target\release."
}

if (-not (Test-Path -LiteralPath $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}

$resolvedInstallDir = (Resolve-Path -LiteralPath $InstallDir).Path

Copy-Item -LiteralPath $runtimeSrc -Destination (Join-Path $resolvedInstallDir "koi-runtime.exe") -Force
Copy-Item -LiteralPath $cliSrc -Destination (Join-Path $resolvedInstallDir "koi.exe") -Force

foreach ($apkName in @("koi-portal-debug.apk", "koi-portal-release.apk")) {
    $apkSrc = Find-Asset -FileName $apkName -BaseDir $SourceDir
    if ($apkSrc) {
        Copy-Item -LiteralPath $apkSrc -Destination (Join-Path $resolvedInstallDir $apkName) -Force
        Write-Host ("Installed " + (Join-Path $resolvedInstallDir $apkName))
    }
}

if (-not $SkipPathUpdate) {
    $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($null -eq $currentUserPath) {
        $currentUserPath = ""
    }
    $entries = @()
    foreach ($part in ($currentUserPath -split ";")) {
        $trimmed = $part.Trim()
        if ($trimmed.Length -gt 0) {
            $entries += $trimmed
        }
    }
    $normalizedTarget = $resolvedInstallDir.TrimEnd("\").ToLowerInvariant()
    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.TrimEnd("\").ToLowerInvariant() -eq $normalizedTarget) {
            $alreadyPresent = $true
            break
        }
    }
    if (-not $alreadyPresent) {
        $entries += $resolvedInstallDir
        $newPath = $entries -join ";"
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host ("Added '" + $resolvedInstallDir + "' to User PATH.")
    } else {
        Write-Host ("User PATH already contains '" + $resolvedInstallDir + "'.")
    }
}

Write-Host ""
Write-Host "Koi installed cleanly:"
Write-Host ("  Daemon : " + (Join-Path $resolvedInstallDir "koi-runtime.exe"))
Write-Host ("  CLI    : " + (Join-Path $resolvedInstallDir "koi.exe"))
Write-Host ""
Write-Host "Next steps (open a new terminal so PATH takes effect):"
Write-Host "  koi-runtime.exe --print-pairing-snippet"
Write-Host "  koi-runtime.exe"
