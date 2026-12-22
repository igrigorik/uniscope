# Tests for tools/install.ps1. No network: the download is replaced by a
# function that serves a release from a local directory.
#
#   tools\test-install.ps1 -Archive uniscope-v1.0.0-x86_64-pc-windows-msvc.zip -Tag v1.0.0
#
# The archive must hold `uniscope-<tag>-x86_64-pc-windows-msvc\uniscope.exe`.
# The installer adds its directory to the user PATH; this script puts the
# PATH back the way it found it.
#
# -Installer names the script under test. Passing a deliberately broken copy
# is how these checks are themselves checked.
param(
    [Parameter(Mandatory = $true)][string]$Archive,
    [Parameter(Mandatory = $true)][string]$Tag,
    [string]$Installer = ""
)
$ErrorActionPreference = "Stop"

# Resolved here and not as the parameter's default: Windows PowerShell 5.1
# run with -File has no $PSScriptRoot yet while defaults are evaluated.
if (-not $Installer) { $Installer = Join-Path $PSScriptRoot "install.ps1" }
$Name = [System.IO.Path]::GetFileName($Archive)
$Root = Join-Path ([System.IO.Path]::GetTempPath()) ("uniscope-test-install-" + [System.Guid]::NewGuid().ToString("N"))
$Served = Join-Path $Root "served"
$Requested = Join-Path $Root "requested.txt"
$PathBefore = [Environment]::GetEnvironmentVariable("Path", "User")
New-Item -ItemType Directory -Path $Served -Force | Out-Null
Copy-Item $Archive $Served

function Write-Checksums([string]$ListedName) {
    $Hash = (Get-FileHash (Join-Path $Served $Name) -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path (Join-Path $Served "SHA256SUMS.txt") -Value "$Hash  $ListedName" -Encoding ascii
}

# Stand-in for the download. A function takes precedence over the cmdlet of
# the same name, so the installer runs unmodified. Every address asked for is
# written down: serving a file by its name alone would let an installer that
# downloads from the wrong place pass.
function Invoke-WebRequest {
    param($Uri, $OutFile, [switch]$UseBasicParsing)
    Add-Content -Path $Requested -Value ([string]$Uri)
    Copy-Item (Join-Path $Served ([System.IO.Path]::GetFileName($Uri))) $OutFile
}

# Run the installer into a fresh directory. Returns the message it failed
# with, or $null when it succeeded.
function Invoke-Installer([string]$InstallDir) {
    $env:UNISCOPE_INSTALL_DIR = $InstallDir
    try { & $Installer | Out-Null; return $null } catch { return $_.Exception.Message }
}

$env:UNISCOPE_VERSION = $Tag
$Problem = $null
try {
    # 1. A matching checksum installs a binary that starts.
    Write-Checksums $Name
    $Installed = Join-Path $Root "installed"
    $Failure = Invoke-Installer $Installed
    if ($Failure) { throw "the installer failed on a good archive: $Failure" }
    if (-not (Test-Path (Join-Path $Installed "uniscope.exe"))) { throw "the installer reported success and installed nothing" }
    $Got = (& (Join-Path $Installed "uniscope.exe") --version)
    if ($LASTEXITCODE -ne 0) { throw "the installed binary exited with $LASTEXITCODE" }
    $Want = "uniscope " + $Tag.TrimStart("v")
    if ($Got -ne $Want) { throw "the installed binary reports '$Got', expected '$Want'" }

    # 2. It downloaded this release's two files from GitHub over HTTPS, and
    #    nothing else.
    $Base = "https://github.com/igrigorik/uniscope/releases/download/$Tag"
    $Asked = (@(Get-Content $Requested) | Sort-Object) -join " "
    $Expected = (@("$Base/$Name", "$Base/SHA256SUMS.txt") | Sort-Object) -join " "
    # -cne: the path of a URL is case-sensitive, and -ne is not.
    if ($Asked -cne $Expected) { throw "the installer requested '$Asked', expected '$Expected'" }

    # 3. It put its directory on the user PATH.
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (($UserPath -split ";") -notcontains $Installed) { throw "the installer did not add $Installed to the user PATH" }

    # 4. An archive that is not in the checksum list is refused.
    Write-Checksums "some-other-file.zip"
    $Unlisted = Join-Path $Root "unlisted"
    $Failure = Invoke-Installer $Unlisted
    if ($Failure -notlike "*not found in SHA256SUMS.txt") { throw "an unlisted archive was not refused: '$Failure'" }
    if (Test-Path (Join-Path $Unlisted "uniscope.exe")) { throw "an unlisted archive left a binary behind" }

    # 5. An archive that does not match its checksum is refused.
    Write-Checksums $Name
    Add-Content -Path (Join-Path $Served $Name) -Value "x"
    $Changed = Join-Path $Root "changed"
    $Failure = Invoke-Installer $Changed
    if ($Failure -notlike "SHA-256 mismatch*") { throw "a changed archive was not refused: '$Failure'" }
    if (Test-Path (Join-Path $Changed "uniscope.exe")) { throw "a changed archive left a binary behind" }

    # 6. Malformed, uppercase, newline-suffixed, or path-traversing UNISCOPE_VERSION tags
    #    are refused before any HTTP request is issued.
    $RequestedBeforeBad = @(Get-Content $Requested) -join "`n"
    foreach ($BadTag in @("1.0.0", "V1.0.0", "v1.0.0`n", "latest", "v1/../../etc", "v1.0.0 bad")) {
        $env:UNISCOPE_VERSION = $BadTag
        $BadDir = Join-Path $Root "badtag"
        $Failure = Invoke-Installer $BadDir
        if ($Failure -notlike "Invalid release tag*") { throw "bad tag '$BadTag' was not refused: '$Failure'" }
    }
    $RequestedAfterBad = @(Get-Content $Requested) -join "`n"
    if ($RequestedAfterBad -cne $RequestedBeforeBad) {
        throw "a rejected tag still triggered a download request"
    }
    $env:UNISCOPE_VERSION = $Tag

    Write-Host "test-install.ps1: 6 checks passed ($Got)"
} catch {
    $Problem = $_.Exception.Message
} finally {
    [Environment]::SetEnvironmentVariable("Path", $PathBefore, "User")
    Remove-Item -Path $Root -Recurse -Force -ErrorAction SilentlyContinue
}

# A failed check ends in an exit code set here. Left to an uncaught error, a
# caller that reads $LASTEXITCODE afterwards would see whatever the last
# program run happened to return, which can be the installer's own 0.
if ($Problem) {
    Write-Host "test-install.ps1: FAILED: $Problem"
    exit 1
}
exit 0
