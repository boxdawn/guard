@echo off
rem Factory Droid on Windows runs the SessionStart command in hooks\hooks.json with cmd, which
rem gets here when sh is not found (see droid-place).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0place.ps1" droid
