@echo off
rem Gemini CLI on Windows runs the command in hooks\hooks.json with PowerShell, which runs this file:
rem node runs gemini-hook.js, which runs the guard program and keeps the time. Gemini CLI lets a call
rem run when its hook fails, so node not found, or any exit code but 0 (a crash is a negative one), is
rem a deny here; then only the deny is printed, not what was left half-written. With gemini-start
rem (SessionStart) there is nothing to refuse, and nothing is printed.
set "bdxout=%TEMP%\bdx-gemini-%RANDOM%%RANDOM%.json"
node "%~dp0gemini-hook.js" %1 > "%bdxout%"
if not "%errorlevel%"=="0" (
  if not "%~1"=="gemini-start" echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
) else (
  type "%bdxout%"
)
del "%bdxout%" 2>nul
exit /b 0
