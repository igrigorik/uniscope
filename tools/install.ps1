# Install prebuilt `uniscope` binary on Windows from GitHub Releases with SHA-256 verification.
# Usage:
#   irm https://github.com/igrigorik/uniscope/releases/latest/download/install.ps1 | iex
# Environment overrides:
#   $env:UNISCOPE_VERSION      release tag (e.g. v1.0.0); defaults to latest GitHub release
#   $env:UNISCOPE_INSTALL_DIR  destination directory; defaults to $env:LOCALAPPDATA\uniscope\bin

$ErrorActionPreference = "Stop"

$Repo = "igrigorik/uniscope"
$Target = "x86_64-pc-windows-msvc"
$InstallDir = if ($env:UNISCOPE_INSTALL_DIR) { $env:UNISCOPE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "uniscope\bin" }

if ($env:UNISCOPE_VERSION) {
    $Tag = $env:UNISCOPE_VERSION
} else {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "uniscope-installer" }
    $Tag = $Release.tag_name
    if (-not $Tag) {
        throw "Could not resolve latest release tag from $Repo"
    }
}
if ($Tag -cnotmatch '\Av[0-9][A-Za-z0-9.+-]*\z') {
    throw "Invalid release tag '$Tag'; set UNISCOPE_VERSION to a tag such as v1.0.0"
}

$Archive = "uniscope-$Tag-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("uniscope-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "Downloading $Archive ($Tag)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing

    $Expected = $null
    foreach ($Line in Get-Content $SumsPath) {
        $Parts = ($Line.Trim() -split "\s+")
        if ($Parts.Length -ge 2 -and $Parts[1] -eq $Archive) {
            $Expected = $Parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "$Archive not found in SHA256SUMS.txt"
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for ${Archive}: expected $Expected, got $Actual"
    }

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $BinSrc = Join-Path $ExtractDir "uniscope-$Tag-$Target\uniscope.exe"
    $BinDst = Join-Path $InstallDir "uniscope.exe"
    Copy-Item -Path $BinSrc -Destination $BinDst -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $PathEntries = if ($UserPath) { $UserPath -split ";" } else { @() }
    if ($PathEntries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "Added $InstallDir to your User PATH (open a new shell to pick it up)."
    }

    Write-Host "Installed uniscope ($Tag) to $BinDst"
    Write-Host "Next steps: run 'uniscope skills add' and 'uniscope doctor'."
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
