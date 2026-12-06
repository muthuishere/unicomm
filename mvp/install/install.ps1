# unicomm installer for Windows (PowerShell 5+): one binary, "unicomm", on your PATH.
#   .\install.ps1                 install the latest release (SHA256-verified) and add unicomm to your user PATH
#   .\install.ps1 -Setup          ... then run `unicomm cert setup` (local CA, localhost cert, trust; UAC/confirmation)
#   .\install.ps1 -Version 0.1.2  install a specific version
#   .\install.ps1 -Uninstall [-Purge]
# iwr https://github.com/muthuishere/unicomm/releases/latest/download/install.ps1 -OutFile install.ps1; .\install.ps1 -Setup
# Source: GitHub Releases of muthuishere/unicomm (override: $env:UNICOMM_DOWNLOAD_BASE = url or folder with the zip + SHA256SUMS).
# From a release archive (unicomm.exe next to this script) or a repo checkout (cargo) it installs without downloading.
param([switch]$Setup, [switch]$Uninstall, [switch]$Purge, [string]$Version = $env:UNICOMM_VERSION)
$ErrorActionPreference = "Stop"
$Repo = "muthuishere/unicomm"
$BinDir = if ($env:UNICOMM_BIN_DIR) { $env:UNICOMM_BIN_DIR } else { Join-Path $HOME ".unicomm\bin" }
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Exe = Join-Path $BinDir "unicomm.exe"

if ($Uninstall) {
  if (Test-Path $Exe) { & $Exe cert remove }
  Remove-Item -Force -ErrorAction SilentlyContinue $Exe, (Join-Path $BinDir "unicomm_core.dll")
  $p = [Environment]::GetEnvironmentVariable("Path", "User")
  if ($p) { [Environment]::SetEnvironmentVariable("Path", (($p -split ";" | Where-Object { $_ -and $_ -ne $BinDir }) -join ";"), "User") }
  if ($Purge) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".unicomm"); "removed ~/.unicomm" }
  "uninstalled"; exit 0
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
$Src = $null
if (Test-Path (Join-Path $Here "unicomm.exe")) { $Src = $Here; "installing from this release archive" }
elseif ($env:UNICOMM_DOWNLOAD_BASE -or -not (Test-Path (Join-Path $Here "..\Cargo.toml")) -or $Version) {
  if ($env:PROCESSOR_ARCHITECTURE -ne "AMD64") { throw "no release build for $($env:PROCESSOR_ARCHITECTURE); build from source with cargo" }
  if (-not $Version) { $Version = (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest").tag_name }
  $Version = $Version.TrimStart("v")
  $Base = if ($env:UNICOMM_DOWNLOAD_BASE) { $env:UNICOMM_DOWNLOAD_BASE } else { "https://github.com/$Repo/releases/download/v$Version" }
  $N = "unicomm-v$Version-windows-x64"; $T = Join-Path ([IO.Path]::GetTempPath()) "unicomm-install-$PID"
  New-Item -ItemType Directory -Force -Path $T | Out-Null
  foreach ($f in "$N.zip", "SHA256SUMS") {
    if ($Base -match "^https?://") { "downloading $Base/$f"; Invoke-WebRequest -UseBasicParsing "$Base/$f" -OutFile (Join-Path $T $f) } else { Copy-Item (Join-Path $Base $f) $T }
  }
  $line = Get-Content (Join-Path $T "SHA256SUMS") | Where-Object { ($_ -split "\s+")[1] -replace "^\*","" -eq "$N.zip" } | Select-Object -First 1
  if (-not $line) { throw "$N.zip is not listed in SHA256SUMS" }
  $want = ($line -split "\s+")[0].ToLower(); $got = (Get-FileHash -Algorithm SHA256 (Join-Path $T "$N.zip")).Hash.ToLower()
  if ($want -ne $got) { throw "SHA256 mismatch for $N.zip: refusing to install" }
  "sha256 ok"
  Expand-Archive -Force (Join-Path $T "$N.zip") $T
  $Src = Join-Path $T $N
} else {
  if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw "cargo not found: install Rust (https://rustup.rs) or use a release" }
  Push-Location (Join-Path $Here ".."); cargo build --release --bin unicomm; Pop-Location
  $Src = Join-Path $Here "..\target\release"
}
if (Test-Path $Exe) { Move-Item -Force $Exe "$Exe.old" -ErrorAction SilentlyContinue }
Copy-Item (Join-Path $Src "unicomm.exe") $Exe -Force
foreach ($d in Get-ChildItem -ErrorAction SilentlyContinue (Join-Path $Src "unicomm_core.dll")) { Copy-Item $d.FullName $BinDir -Force }
Remove-Item -Force -ErrorAction SilentlyContinue "$Exe.old"
"installed: $Exe ($(& $Exe --version))"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $BinDir) { [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $BinDir), "User"); "added $BinDir to your user PATH (open a new terminal)" }
$env:Path = "$env:Path;$BinDir"

if ($Setup) { & $Exe cert setup; & $Exe doctor }
