@echo off
rem Antigravity CLI on Windows runs `sh scripts/agy-hook || "scripts/agy-hook.cmd"` with cmd, which
rem gets here when sh is not found (see agy-hook). agy lets a command through when its hook
rem fails, so a guard that does not answer is a deny here: any exit code but 0 (a crash is a
rem negative one), and then only the deny is printed, not what the program left half-written.
set "bdxout=%TEMP%\bdx-agy-%RANDOM%%RANDOM%.json"
"%~dp0..\dist\windows-x64\bdxguard.exe" agy-hook > "%bdxout%"
if not "%errorlevel%"=="0" (
  echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
) else (
  type "%bdxout%"
)
del "%bdxout%" 2>nul
exit /b 0
