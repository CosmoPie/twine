<#
.SYNOPSIS
    Builds verified Twine Windows x64 release binaries, portable archive, checksums, and optional Inno Setup installer.
.DESCRIPTION
    1. Auto-discovers MSVC Build Tools (link.exe, cl.exe, dumpbin.exe) and Windows SDK (rc.exe).
    2. Verifies pinned SHA-256 checksums of vendor/cores/sing-box.exe and xray.exe.
    3. Runs cargo fmt --check, cargo clippy --workspace --all-targets -- -D warnings, and cargo test --workspace.
    4. Builds --release binaries (twine.exe, twine-svc.exe) and verifies dumpbin /imports (no GetWindowSubclass).
    5. Assembles dist/Twine-<Version>-win64-portable/ with LICENSE, NOTICE, THIRD_PARTY_LICENSES.md, LICENSES/,
       vendor/cores/, internal SHA256SUMS.txt, and dist/Twine-<Version>-win64-portable.zip.
    6. Optionally compiles installer/twine.iss with Inno Setup 6 (-BuildInstaller) and writes dist/SHA256SUMS.txt.
#>
[CmdletBinding()]
param(
    [string]$Version = "0.3.0",
    [switch]$BuildInstaller,
    [switch]$SkipChecks
)

$ErrorActionPreference = "Stop"
$env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

function Resolve-MsvcAndSdkTools {
    $added = @()

    # 1. Discover latest MSVC Hostx64\x64 toolchain via vswhere.exe
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $msvcBin = $null
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vsPath) {
            $msvcRoot = Join-Path $vsPath "VC\Tools\MSVC"
            if (Test-Path $msvcRoot) {
                $latest = Get-ChildItem $msvcRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
                if ($latest) {
                    $candidate = Join-Path $latest.FullName "bin\Hostx64\x64"
                    if (Test-Path (Join-Path $candidate "link.exe")) {
                        $msvcBin = $candidate
                    }
                }
            }
        }
    }
    if ($msvcBin) {
        $env:Path = "$msvcBin;$env:Path"
        $added += "MSVC: $msvcBin"
    } else {
        Write-Warning "MSVC Build Tools bin directory not found via vswhere.exe; relying on existing PATH."
    }

    # 2. Discover latest Windows 10/11 SDK x64 bin directory for rc.exe
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    $sdkBin = $null
    if (Test-Path $kitsRoot) {
        $latestSdk = Get-ChildItem $kitsRoot -Directory |
            Where-Object { $_.Name -match '^10\.' -and (Test-Path (Join-Path $_.FullName "x64\rc.exe")) } |
            Sort-Object Name -Descending |
            Select-Object -First 1
        if ($latestSdk) {
            $sdkBin = Join-Path $latestSdk.FullName "x64"
        }
    }
    if ($sdkBin) {
        $env:Path = "$sdkBin;$env:Path"
        $added += "WinSDK: $sdkBin"
    } else {
        Write-Warning "Windows SDK rc.exe not found under Windows Kits\10\bin; icon embedding may fall back."
    }

    foreach ($tool in @("link.exe", "cl.exe", "rc.exe", "dumpbin.exe")) {
        $found = Get-Command $tool -ErrorAction SilentlyContinue
        if ($found) {
            Write-Host "[TOOL] $tool -> $($found.Source)"
        } else {
            Write-Warning "[TOOL] $tool not found on PATH"
        }
    }
    return $added
}

function Find-InnoSetupCompiler {
    $cmd = Get-Command iscc.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe")
    )
    foreach ($p in $candidates) {
        if (Test-Path $p) { return $p }
    }
    return $null
}

Write-Host "==> Resolving MSVC Build Tools and Windows SDK..."
$null = Resolve-MsvcAndSdkTools

Write-Host "==> Verifying pinned proxy cores (SHA-256)..."
& (Join-Path $PSScriptRoot "fetch-cores.ps1")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipChecks) {
    Write-Host "==> Checking formatting, clippy, and tests..."
    cargo fmt --all -- --check
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo clippy --workspace --all-targets -- -D warnings
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "==> Building release binaries (twine.exe, twine-svc.exe)..."
cargo build --release -p twine-desktop -p twine-service
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$ReleaseTwine = Join-Path $Root "target\release\twine.exe"
$ReleaseSvc   = Join-Path $Root "target\release\twine-svc.exe"

Write-Host "==> Inspecting PE imports via dumpbin /imports..."
$dumpbin = Get-Command dumpbin.exe -ErrorAction SilentlyContinue
if (-not $dumpbin) {
    throw "dumpbin.exe is required to verify PE imports of release binaries."
}
$twineImports = & $dumpbin.Source /imports $ReleaseTwine 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin /imports failed on twine.exe"
}
if ($twineImports -match "GetWindowSubclass") {
    throw "Forbidden import detected in twine.exe: GetWindowSubclass (breaks Windows without comctl32 v6 manifest)!"
}
Write-Host "[OK] twine.exe import check passed (no GetWindowSubclass)"

$null = & $dumpbin.Source /imports $ReleaseSvc 2>&1
if ($LASTEXITCODE -ne 0) {
    throw "dumpbin /imports failed on twine-svc.exe"
}
Write-Host "[OK] twine-svc.exe import check passed"

$OutName  = "Twine-$Version-win64-portable"
$DistRoot = Join-Path $Root "dist"
$DistDir  = Join-Path $DistRoot $OutName
$CoresOut = Join-Path $DistDir "vendor\cores"
$LicOut   = Join-Path $DistDir "LICENSES"

if (Test-Path $DistDir) { Remove-Item $DistDir -Recurse -Force }
New-Item -ItemType Directory -Path $CoresOut -Force | Out-Null
New-Item -ItemType Directory -Path $LicOut -Force | Out-Null

Copy-Item $ReleaseTwine $DistDir -Force
Copy-Item $ReleaseSvc $DistDir -Force
Copy-Item (Join-Path $Root "vendor\cores\*") $CoresOut -Recurse -Force

foreach ($doc in @("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.md")) {
    $src = Join-Path $Root $doc
    if (-not (Test-Path $src)) { throw "Required license/notice file missing: $src" }
    Copy-Item $src $DistDir -Force
}
Copy-Item (Join-Path $Root "LICENSES\*") $LicOut -Recurse -Force

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SumLines = Get-ChildItem -Path $DistDir -Recurse -File |
    Sort-Object FullName |
    ForEach-Object {
        $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $rel = $_.FullName.Substring($DistDir.Length + 1).Replace('\', '/')
        "$hash  $rel"
    }
[System.IO.File]::WriteAllLines((Join-Path $DistDir "SHA256SUMS.txt"), $SumLines, $Utf8NoBom)

$ZipPath = Join-Path $DistRoot "$OutName.zip"
if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
Compress-Archive -Path "$DistDir\*" -DestinationPath $ZipPath -Force
Write-Host "==> Portable release package ready: $ZipPath"

$ReleaseArtifacts = @($ZipPath)

if ($BuildInstaller) {
    $iscc = Find-InnoSetupCompiler
    if (-not $iscc) {
        throw "Inno Setup 6 compiler (ISCC.exe) not found. Install JRSoftware.InnoSetup first."
    }
    Write-Host "==> Building Inno Setup installer via $iscc..."
    & $iscc "/DMyAppVersion=$Version" (Join-Path $Root "installer\twine.iss")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $SetupExe = Join-Path $DistRoot "Twine-$Version-win64-setup.exe"
    if (-not (Test-Path $SetupExe)) {
        throw "Expected installer was not produced: $SetupExe"
    }
    $ReleaseArtifacts += $SetupExe
    Write-Host "==> Installer ready: $SetupExe"
}

$TopSumLines = $ReleaseArtifacts | ForEach-Object {
    $hash = (Get-FileHash -Path $_ -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = [System.IO.Path]::GetFileName($_)
    "$hash  $name"
}
[System.IO.File]::WriteAllLines((Join-Path $DistRoot "SHA256SUMS.txt"), $TopSumLines, $Utf8NoBom)
Write-Host "==> Release checksums written: $(Join-Path $DistRoot 'SHA256SUMS.txt')"
Get-Content (Join-Path $DistRoot "SHA256SUMS.txt")
