@echo off
rem Factory Droid on Windows runs the SessionStart command in hooks\hooks.json with cmd, which
rem gets here when /bin/sh is not found (see droid-place). PowerShell is named by its full path: cmd
rem looks a bare name up in the current folder first, so the full path keeps it to the system one.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0place.ps1" droid
