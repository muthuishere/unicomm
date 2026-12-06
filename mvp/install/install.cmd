@echo off
rem unicomm installer for Windows cmd.exe: forwards to install.ps1 (installs the single "unicomm" binary and puts it on PATH)
rem   install.cmd                 install
rem   install.cmd -Setup          install + unicomm cert setup (CA, localhost cert, trust)
rem   install.cmd -Version 0.1.2  specific version
rem   install.cmd -Uninstall [-Purge]
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
