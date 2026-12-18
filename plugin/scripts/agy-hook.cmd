@echo off
rem Antigravity CLI on Windows runs `sh scripts/agy-hook || "scripts/agy-hook.cmd"` with cmd, which
rem gets here when sh is not found (see agy-hook). agy lets a command through when its hook
rem fails, so a guard that does not answer is a deny here: any exit code but 0 (a crash is a
rem negative one), and then only the deny is printed, not what the program left half-written.
rem The session start and prompt hooks (agy-start, agy-prompt) have nothing to refuse: a failure
rem there prints nothing.
rem The answer goes through a folder of this run's own. %RANDOM% is seeded per cmd, so hooks
rem started in the same second draw the same numbers (the prompt hook runs before every model
rem call): mkdir fails when the folder is there, and the next draw is tried. `||` also counts a
rem redirect that fails, which leaves errorlevel at 0 and the program not started.
setlocal
set "bdxsub=agy-hook"
if "%~1"=="agy-start" set "bdxsub=agy-start"
if "%~1"=="agy-prompt" set "bdxsub=agy-prompt"
set "bdxtry=0"
:bdxdir
set /a bdxtry+=1
if %bdxtry% gtr 50 goto bdxfailed
set "bdxdir=%TEMP%\bdx-agy-%RANDOM%-%RANDOM%-%RANDOM%"
mkdir "%bdxdir%" >nul 2>nul || goto bdxdir
set "bdxfail="
"%~dp0..\dist\windows-x64\bdxguard.exe" %bdxsub% > "%bdxdir%\out.json" || set "bdxfail=1"
if defined bdxfail (
  if "%bdxsub%"=="agy-hook" echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
) else (
  type "%bdxdir%\out.json"
)
rmdir /s /q "%bdxdir%" >nul 2>nul
exit /b 0
:bdxfailed
if "%bdxsub%"=="agy-hook" echo {"decision": "deny", "reason": "Boxdawn guard: the guard program did not answer; refusing"}
exit /b 0
