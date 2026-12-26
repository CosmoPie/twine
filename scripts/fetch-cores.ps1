<#
.SYNOPSIS
    Downloads pinned sing-box and Xray-core Windows x64 binaries with SHA-256 verification.
.DESCRIPTION
    Fetches official GitHub release archives for the pinned versions of sing-box and Xray-core,
    verifies archive SHA-256 checksums before extraction, and places binaries into vendor/cores/.
#>
[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$OutDir   = Join-Path $RepoRoot "vendor\cores"
$TempDir  = Join-Path $RepoRoot "vendor\.tmp"

$Cores = @(
    @{
        Name       = "sing-box"
        Version    = "1.14.10"
        Url        = "https://github.com/SagerNet/sing-box/releases/download/v1.14.10/sing-box-1.14.10-windows-amd64.zip"
        Archive    = "sing-box-1.14.10-windows-amd64.zip"
        Sha256     = "d7511909646e200c4e37ca518755d9c111d890eb41db7314e88c92c5f8005a77"
        ExeSha256  = "60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663"
        ExeName    = "sing-box.exe"
        ExtraFiles = @()
    },
    @{
        Name       = "Xray-core"
        Version    = "26.12.22"
        Url        = "https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-windows-64.zip"
        Archive    = "Xray-windows-64.zip"
        Sha256     = "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d"
        ExeSha256  = "ae822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb"
        ExeName    = "xray.exe"
        ExtraFiles = @("geoip.dat", "geosite.dat")
    }
)

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    foreach ($core in $Cores) {
        $targetExe = Join-Path $OutDir $core.ExeName
        if ((Test-Path $targetExe) -and -not $Force) {
            $exeHash = (Get-FileHash -Path $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($exeHash -ne $core.ExeSha256.ToLowerInvariant()) {
                throw "Existing $($core.ExeName) SHA-256 mismatch! Expected: $($core.ExeSha256), Got: $exeHash (re-run with -Force)"
            }
            Write-Host "[OK] $($core.Name) v$($core.Version) verified on disk: $targetExe (sha256: $exeHash)"
            continue
        }

        $zipPath = Join-Path $TempDir $core.Archive
        $extractDir = Join-Path $TempDir "$($core.Name)-extract"
        if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }

        Write-Host "[DL] Downloading $($core.Name) v$($core.Version)..."
        Invoke-WebRequest -Uri $core.Url -OutFile $zipPath -UseBasicParsing -Headers @{ "User-Agent" = "twine-fetch-cores" }

        $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $core.Sha256.ToLowerInvariant()) {
            throw "SHA-256 mismatch for $($core.Archive)! Expected: $($core.Sha256), Got: $actualHash"
        }
        Write-Host "[OK] Archive SHA-256 verified: $actualHash"

        Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

        $foundExe = Get-ChildItem -Path $extractDir -Recurse -Filter $core.ExeName | Select-Object -First 1
        if (-not $foundExe) {
            throw "Could not find $($core.ExeName) inside $($core.Archive)"
        }
        Copy-Item -Path $foundExe.FullName -Destination $targetExe -Force

        foreach ($extra in $core.ExtraFiles) {
            $foundExtra = Get-ChildItem -Path $extractDir -Recurse -Filter $extra | Select-Object -First 1
            if ($foundExtra) {
                Copy-Item -Path $foundExtra.FullName -Destination (Join-Path $OutDir $extra) -Force
            }
        }

        $exeHash = (Get-FileHash -Path $targetExe -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($exeHash -ne $core.ExeSha256.ToLowerInvariant()) {
            Remove-Item -Force $targetExe -ErrorAction SilentlyContinue
            throw "Extracted $($core.ExeName) SHA-256 mismatch! Expected: $($core.ExeSha256), Got: $exeHash"
        }
        Write-Host "[OK] Installed and verified $targetExe (sha256: $exeHash)"
    }
}
finally {
    if (Test-Path $TempDir) {
        Remove-Item -Recurse -Force $TempDir
    }
}

Write-Host ""
Write-Host "=== Installed Core Versions ==="
& (Join-Path $OutDir "sing-box.exe") version
Write-Host "---"
& (Join-Path $OutDir "xray.exe") version
