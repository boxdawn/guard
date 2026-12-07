@echo off
rem Antigravity CLI on Windows runs `sh scripts/agy-hook || "scripts/agy-hook.cmd"` with cmd, which
rem gets here when sh is not found (see agy-hook). agy lets a command through when its hook
rem fails, so a guard that does not answer is a deny here.
"%~dp0..\dist\windows-x64\bdxguard.exe" agy-hook
if errorlevel 1 echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
exit /b 0
