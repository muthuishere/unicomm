@echo off
rem unicomm installer for Windows cmd.exe: forwards to install.ps1
rem   install.cmd            install
rem   install.cmd -Setup     install + CA + trust + localhost cert
rem   install.cmd -Uninstall [-Purge]
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
