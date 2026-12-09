@echo off
title Palo Alto CVE Checker Server
cd /d "%~dp0"
echo Starting Palo Alto CVE Checker Server...
powershell -ExecutionPolicy Bypass -File server.ps1
pause
