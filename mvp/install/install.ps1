# unicomm installer for Windows (PowerShell 5+).
#   .\install.ps1                 install the unicomm CLI
#   .\install.ps1 -Setup          install, create the local CA, trust it (UAC/confirmation), issue a localhost cert
#   .\install.ps1 -Uninstall [-Purge]
# Prebuilt binaries: $env:UNICOMM_DOWNLOAD_BASE (expects unicomm-windows-<arch>.exe). Otherwise builds with cargo.
param([switch]$Setup, [switch]$Uninstall, [switch]$Purge)
$ErrorActionPreference = "Stop"
$BinDir = if ($env:UNICOMM_BIN_DIR) { $env:UNICOMM_BIN_DIR } else { Join-Path $HOME ".unicomm\bin" }
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }

if ($Uninstall) {
  $u = Join-Path $BinDir "unicomm.exe"
  if (Test-Path $u) { & $u trust uninstall }
  Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $BinDir "unicomm.exe"), (Join-Path $BinDir "pqcurl.exe")
  if ($Purge) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $HOME ".unicomm"); "removed ~/.unicomm" }
  "uninstalled"; exit 0
}

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
# Release signatures (ML-DSA-87): verified with an ALREADY-INSTALLED unicomm against $env:UNICOMM_SIGN_PUBKEY
# (base64 or a file). Bootstrap: on a first install there is no trusted verifier yet, so only sha256 is checked.
$Verifier = $null
if ($env:UNICOMM_DOWNLOAD_BASE) {
  $old = (Get-Command unicomm -ErrorAction SilentlyContinue).Source
  if (-not $old -and (Test-Path (Join-Path $BinDir "unicomm.exe"))) { $old = Join-Path $BinDir "unicomm.exe" }
  if ($old) { $Verifier = Join-Path ([IO.Path]::GetTempPath()) "unicomm-verify-$PID.exe"; Copy-Item $old $Verifier -Force }
}
if ($env:UNICOMM_DOWNLOAD_BASE) {
  foreach ($b in "unicomm","pqcurl") {
    $url = "$($env:UNICOMM_DOWNLOAD_BASE)/$b-windows-$arch.exe"; $dst = Join-Path $BinDir "$b.exe"
    "downloading $url"; Invoke-WebRequest -UseBasicParsing $url -OutFile $dst
    try { $exp = (Invoke-WebRequest -UseBasicParsing "$url.sha256").Content.Split(" ")[0].Trim()
          $act = (Get-FileHash -Algorithm SHA256 $dst).Hash.ToLower()
          if ($exp.ToLower() -ne $act) { throw "checksum mismatch for $b" } } catch [System.Net.WebException] { }
    $sig = "$dst.sig"
    try { Invoke-WebRequest -UseBasicParsing "$url.sig" -OutFile $sig } catch [System.Net.WebException] { $sig = $null }
    if ($sig) {
      if ($Verifier -and $env:UNICOMM_SIGN_PUBKEY) {
        & $Verifier sign verify $dst --sig $sig --pubkey $env:UNICOMM_SIGN_PUBKEY
        if ($LASTEXITCODE -ne 0) { Remove-Item -Force $dst, $sig; throw "ML-DSA-87 signature check FAILED for $b: refusing to install" }
      } else { Write-Warning "$b.sig found but not verified (first install has no trusted unicomm, or UNICOMM_SIGN_PUBKEY unset): sha256 only. Re-run with UNICOMM_SIGN_PUBKEY set to verify." }
      Remove-Item -Force -ErrorAction SilentlyContinue $sig
    }
  }
  if ($Verifier) { Remove-Item -Force -ErrorAction SilentlyContinue $Verifier }
} else {
  if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw "cargo not found: install Rust (https://rustup.rs) or set UNICOMM_DOWNLOAD_BASE" }
  Push-Location (Join-Path $Here ".."); cargo build --release --bin unicomm --bin pqcurl; Pop-Location
  Copy-Item (Join-Path $Here "..\target\release\unicomm.exe"), (Join-Path $Here "..\target\release\pqcurl.exe") $BinDir -Force
}
"installed: $BinDir\unicomm.exe, $BinDir\pqcurl.exe"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$BinDir*") { [Environment]::SetEnvironmentVariable("Path", "$userPath;$BinDir", "User"); "added $BinDir to your user PATH (open a new terminal)" }

if ($Setup) {
  $u = Join-Path $BinDir "unicomm.exe"
  & $u ca init; & $u trust install; & $u cert issue localhost 127.0.0.1 ::1; & $u doctor
}
