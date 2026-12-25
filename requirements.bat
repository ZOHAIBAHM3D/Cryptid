@echo off
setlocal
rem A python.exe left next to this script must never run: without this, cmd looks in the current folder
rem first. For the same reason every "-m" below uses -I, which keeps Python from importing from here.
set "NoDefaultCurrentDirectoryInExePath=1"
cd /d "%~dp0" 2>nul || goto :badfolder

rem Private Python environment in a SHORT path (long folder names break the PySide6 install on Windows).
set "VENV=%USERPROFILE%\.cryptid\venv"
if exist "%VENV%\Scripts\python.exe" goto :haveenv
echo === Creating a private Python environment ===
python -I -m venv "%VENV%"
if errorlevel 1 goto :fail
:haveenv
rem Exact versions. pip checks everything it downloads against the hashes in the file, but a package that
rem is already installed at that version is kept as it is, without checking it again. To have all of them
rem checked, delete the environment folder and run this file again.
"%VENV%\Scripts\python.exe" -I -m pip install --disable-pip-version-check --require-hashes -r requirements.txt
if errorlevel 1 goto :fail

echo.
echo Done. Start the app by double-clicking run_cryptid.bat
pause
exit /b 0

:badfolder
echo Cannot work in "%~dp0"
echo Windows scripts cannot run from a network path like \\server\share. Copy the Cryptid folder to this
echo computer, or give the network folder a drive letter, and run this file again from there.
pause
exit /b 1

:fail
echo.
echo Installation failed - see the messages above.
echo If it says that no matching version was found, use a 64-bit Python from 3.10 to 3.14.
echo If it mentions a path that is too long, enable Windows long paths once (as administrator):
echo   reg add HKLM\SYSTEM\CurrentControlSet\Control\FileSystem /v LongPathsEnabled /t REG_DWORD /d 1 /f
echo then restart the computer and run this file again.
pause
exit /b 1
