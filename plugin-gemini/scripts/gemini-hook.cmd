@echo off
rem Gemini CLI on Windows runs the command in hooks\hooks.json with PowerShell, which runs this file:
rem node runs gemini-hook.js, which runs the guard program and keeps the time. Gemini CLI lets a call
rem run when its hook fails, so node not found, or any exit code but 0 (a crash is a negative one), is
rem a deny here; then only the deny is printed, not what was left half-written. With gemini-start
rem (SessionStart) there is nothing to refuse, and nothing is printed.
rem The answer goes through a folder of this run's own. Gemini CLI starts the hooks of the calls in
rem one answer together, and %RANDOM% is seeded per cmd, so hooks started in the same second draw the
rem same numbers: mkdir fails when the folder is there, and the next draw is tried. `||` also counts
rem a redirect that fails, which leaves errorlevel at 0 and node not started.
setlocal
set "bdxtry=0"
:bdxdir
set /a bdxtry+=1
if %bdxtry% gtr 50 goto bdxfailed
set "bdxdir=%TEMP%\bdx-gemini-%RANDOM%-%RANDOM%-%RANDOM%"
mkdir "%bdxdir%" >nul 2>nul || goto bdxdir
set "bdxfail="
node "%~dp0gemini-hook.js" %1 > "%bdxdir%\out.json" || set "bdxfail=1"
if defined bdxfail (
  if not "%~1"=="gemini-start" echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
) else (
  type "%bdxdir%\out.json"
)
rmdir /s /q "%bdxdir%" >nul 2>nul
exit /b 0
:bdxfailed
if not "%~1"=="gemini-start" echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
exit /b 0
