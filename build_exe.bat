@echo off
setlocal
rem build_exe.bat [--no-pause [ENVIRONMENT]]: build_installer.bat gives it an environment of its own.
rem A python.exe left next to this script must never run: without this, cmd looks in the current folder
rem first. For the same reason every "-m" below uses -I, which keeps Python from importing from here.
set "NoDefaultCurrentDirectoryInExePath=1"
rem -I does not reach the processes PyInstaller starts, and those would obey PYTHONPATH and the like.
for /f "delims==" %%V in ('set PYTHON 2^>nul') do set "%%V="
rem pip --isolated ignores the PIP_ variables and the pip.ini of the person, and this the ones of the computer.
set "PIP_CONFIG_FILE=nul"
set "BUILD="
cd /d "%~dp0" 2>nul || goto :badfolder

rem Private Python environment in a SHORT path. Windows (and the Microsoft Store Python in
rem particular) fails to install PySide6 into very long folder names.
set "VENV=%USERPROFILE%\.cryptid\venv"
if not "%~2"=="" set "VENV=%~2"
if exist "%VENV%\Scripts\python.exe" goto :haveenv
echo === Creating a private Python environment ===
rem Always "||": "if errorlevel 1" does not see the negative codes of a program that crashes.
python -I -m venv "%VENV%" || goto :fail
:haveenv
set "PY=%VENV%\Scripts\python.exe"

echo === Installing build dependencies ===
rem Exact versions. pip checks everything it downloads against the hashes in the file, but a package that
rem is already installed at that version is kept as it is, without checking it again. To have all of them
rem checked, delete the environment folder and run this file again.
"%PY%" -I -m pip install --isolated --disable-pip-version-check --require-hashes -r requirements-build.txt || goto :fail

echo.
echo === Building Cryptid ===
rem PyInstaller looks for modules next to the program first, also with -I: a base64.py left in this folder
rem would run during the build and end up inside the program. So it builds from a new folder that only has
rem a copy of Cryptid's own files. mkdir fails if the name is taken, so nobody can prepare that folder.
set "NEW=%TEMP%\cryptid-build-%RANDOM%%RANDOM%%RANDOM%"
mkdir "%NEW%" || goto :fail
set "BUILD=%NEW%"
mkdir "%BUILD%\src" || goto :fail
copy "%~dp0cryptid_*.py" "%BUILD%\src\" >nul || goto :fail
copy "%~dp0cryptid.ico" "%BUILD%\src\" >nul || goto :fail
cd /d "%BUILD%\src" || goto :fail
rem send2trash is only used on Linux, but an older environment can still have it.
"%PY%" -I -m PyInstaller --noconfirm --clean --windowed --name Cryptid ^
    --distpath "%~dp0dist" --workpath "%BUILD%\work" --specpath "%BUILD%" ^
    --collect-all argon2 --collect-all _argon2_cffi_bindings ^
    --exclude-module send2trash ^
    --icon "%BUILD%\src\cryptid.ico" --add-data "%BUILD%\src\cryptid.ico;." ^
    cryptid_gui.py || goto :fail

echo.
echo Done. Run:  dist\Cryptid\Cryptid.exe
echo To share it, copy the whole dist\Cryptid folder.
echo The build used this temporary folder, which you can delete now:
echo   "%BUILD%"
if not "%~1"=="--no-pause" pause
exit /b 0

:badfolder
echo Cannot work in "%~dp0"
echo Windows scripts cannot run from a network path like \\server\share. Copy the Cryptid folder to this
echo computer, or give the network folder a drive letter, and run this file again from there.
if not "%~1"=="--no-pause" pause
exit /b 1

:fail
echo.
echo Build failed - see the messages above.
echo If it says that no matching version was found, use a 64-bit Python from 3.10 to 3.14.
echo If it mentions a path that is too long, enable Windows long paths once (as administrator):
echo   reg add HKLM\SYSTEM\CurrentControlSet\Control\FileSystem /v LongPathsEnabled /t REG_DWORD /d 1 /f
echo then restart the computer and run this file again.
if defined BUILD echo The build used this temporary folder, which you can delete: "%BUILD%"
if not "%~1"=="--no-pause" pause
exit /b 1
