@echo off
cd /d "%~dp0" 2>nul || goto :badfolder
set "PYW=%USERPROFILE%\.cryptid\venv\Scripts\pythonw.exe"
if not exist "%PYW%" (
    echo Run requirements.bat first.
    pause
    exit 1
)
start "" "%PYW%" cryptid_gui.py
rem Files dropped on this script are not passed on: drop them on the window. Windows does not quote a name
rem like a&b.txt, so cmd would run "b.txt" after this script. "exit" without /b ends cmd before that.
exit 0

:badfolder
echo Cannot work in "%~dp0"
echo Windows scripts cannot run from a network path like \\server\share. Copy the Cryptid folder to this
echo computer, or give the network folder a drive letter, and run this file again from there.
pause
exit 1
