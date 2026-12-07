@echo off
setlocal EnableExtensions
rem unicomm installer for Windows: one file, cmd.exe only (uses the curl.exe, tar.exe and certutil.exe that ship with Windows 10+).
rem Installs the single "unicomm" binary from GitHub Releases (SHA256-verified) and puts it on your user PATH.
rem   install.cmd                  install the latest release
rem   install.cmd --setup          ... then run: unicomm cert setup  (local CA, localhost cert, trust; UAC/confirmation)
rem   install.cmd --version 0.1.3  install a specific version
rem   install.cmd --uninstall [--purge]
rem Also accepted: /setup, -Setup, -Version X, -Uninstall, -Purge.
rem Env: UNICOMM_BIN_DIR (default %USERPROFILE%\.unicomm\bin), UNICOMM_DOWNLOAD_BASE (URL or folder holding the zip + SHA256SUMS).
rem From a release archive (unicomm.exe next to this file) or a repo checkout (cargo) it installs without downloading.
set "REPO=muthuishere/unicomm"
set "BIN=%UNICOMM_BIN_DIR%"
if "%BIN%"=="" set "BIN=%USERPROFILE%\.unicomm\bin"
set "VER=%UNICOMM_VERSION%"
set "DOSETUP=0" & set "DOUN=0" & set "PURGE=0"

:args
if "%~1"=="" goto :argsdone
set "A=%~1"
if /i "%A%"=="--setup" set "DOSETUP=1"
if /i "%A%"=="/setup" set "DOSETUP=1"
if /i "%A%"=="-setup" set "DOSETUP=1"
if /i "%A%"=="--uninstall" set "DOUN=1"
if /i "%A%"=="-uninstall" set "DOUN=1"
if /i "%A%"=="--purge" set "PURGE=1"
if /i "%A%"=="-purge" set "PURGE=1"
if /i "%A%"=="--version" ( set "VER=%~2" & shift )
if /i "%A%"=="-version" ( set "VER=%~2" & shift )
shift
goto :args
:argsdone

if "%DOUN%"=="1" goto :uninstall

if not exist "%BIN%" mkdir "%BIN%"
set "SRC="
if exist "%~dp0unicomm.exe" ( set "SRC=%~dp0" & echo installing from this release archive & goto :copy )
if not "%UNICOMM_DOWNLOAD_BASE%%VER%"=="" goto :download
if not exist "%~dp0..\Cargo.toml" goto :download

:build
where cargo >nul 2>nul || ( echo cargo not found: install Rust ^(https://rustup.rs^) or use a release 1>&2 & exit /b 1 )
pushd "%~dp0.." && cargo build --release --bin unicomm
if errorlevel 1 ( popd & exit /b 1 )
popd
set "SRC=%~dp0..\target\release\"
goto :copy

:download
if /i not "%PROCESSOR_ARCHITECTURE%"=="AMD64" ( echo no release build for %PROCESSOR_ARCHITECTURE%; build from source with cargo 1>&2 & exit /b 1 )
if not "%VER%"=="" goto :havever
for /f "delims=" %%u in ('curl -fsSLI -o NUL -w "%%{url_effective}" https://github.com/%REPO%/releases/latest') do set "URL=%%u"
set "VER=%URL:*/tag/=%"
:havever
if /i "%VER:~0,1%"=="v" set "VER=%VER:~1%"
if "%VER%"=="" ( echo could not find the latest release of %REPO% 1>&2 & exit /b 1 )
set "BASE=%UNICOMM_DOWNLOAD_BASE%"
if "%BASE%"=="" set "BASE=https://github.com/%REPO%/releases/download/v%VER%"
set "N=unicomm-v%VER%-windows-x64"
set "T=%TEMP%\unicomm-install-%RANDOM%"
mkdir "%T%"
echo downloading %BASE%/%N%.zip
if /i "%BASE:~0,4%"=="http" goto :fetchhttp
copy /y "%BASE%\%N%.zip" "%T%\" >nul && copy /y "%BASE%\SHA256SUMS" "%T%\" >nul || ( echo copy from %BASE% failed 1>&2 & exit /b 1 )
goto :verify
:fetchhttp
curl -fsSL "%BASE%/%N%.zip" -o "%T%\%N%.zip" || ( echo download failed 1>&2 & exit /b 1 )
curl -fsSL "%BASE%/SHA256SUMS" -o "%T%\SHA256SUMS" || ( echo SHA256SUMS download failed 1>&2 & exit /b 1 )

:verify
set "WANT="
for /f "tokens=1,2" %%a in ('findstr /c:"%N%.zip" "%T%\SHA256SUMS"') do set "WANT=%%a"
if "%WANT%"=="" ( echo %N%.zip is not listed in SHA256SUMS 1>&2 & exit /b 1 )
set "GOT="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%T%\%N%.zip" SHA256') do if not defined GOT set "GOT=%%h"
set "GOT=%GOT: =%"
if /i not "%GOT%"=="%WANT%" ( echo SHA256 mismatch for %N%.zip: refusing to install 1>&2 & exit /b 1 )
echo sha256 ok
tar -xf "%T%\%N%.zip" -C "%T%" || ( echo could not extract the archive 1>&2 & exit /b 1 )
set "SRC=%T%\%N%\"

:copy
if exist "%BIN%\unicomm.exe" move /y "%BIN%\unicomm.exe" "%BIN%\unicomm.exe.old" >nul 2>nul
copy /y "%SRC%unicomm.exe" "%BIN%\unicomm.exe" >nul || ( echo could not copy unicomm.exe to %BIN% 1>&2 & exit /b 1 )
if exist "%SRC%unicomm_core.dll" copy /y "%SRC%unicomm_core.dll" "%BIN%\" >nul
del /q "%BIN%\unicomm.exe.old" >nul 2>nul
if defined T rmdir /s /q "%T%" >nul 2>nul
for /f "delims=" %%v in ('"%BIN%\unicomm.exe" --version') do echo installed: %BIN%\unicomm.exe ^(%%v^)

rem PATH: user environment, via reg (setx would truncate long PATHs)
set "UPATH="
for /f "skip=2 tokens=2,*" %%a in ('reg query HKCU\Environment /v Path 2^>nul') do set "UPATH=%%b"
echo ;%UPATH%; | find /i ";%BIN%;" >nul && goto :pathdone
if defined UPATH ( set "NEWP=%UPATH%;%BIN%" ) else ( set "NEWP=%BIN%" )
reg add HKCU\Environment /v Path /t REG_EXPAND_SZ /d "%NEWP%" /f >nul && echo added %BIN% to your user PATH ^(open a new terminal^)
:pathdone
set "PATH=%PATH%;%BIN%"

if "%DOSETUP%"=="1" ( "%BIN%\unicomm.exe" cert setup && "%BIN%\unicomm.exe" doctor )
exit /b 0

:uninstall
if exist "%BIN%\unicomm.exe" "%BIN%\unicomm.exe" cert remove
del /q "%BIN%\unicomm.exe" "%BIN%\unicomm_core.dll" >nul 2>nul
set "UPATH="
for /f "skip=2 tokens=2,*" %%a in ('reg query HKCU\Environment /v Path 2^>nul') do set "UPATH=%%b"
if defined UPATH (
  set "NEWP=;%UPATH%;"
  call set "NEWP=%%NEWP:;%BIN%;=;%%"
  if "%NEWP:~0,1%"==";" set "NEWP=%NEWP:~1%"
  if "%NEWP:~-1%"==";" set "NEWP=%NEWP:~0,-1%"
  reg add HKCU\Environment /v Path /t REG_EXPAND_SZ /d "%NEWP%" /f >nul
)
if "%PURGE%"=="1" ( rmdir /s /q "%USERPROFILE%\.unicomm" >nul 2>nul & echo removed %USERPROFILE%\.unicomm ^(CA and certs^) )
echo uninstalled
exit /b 0
