@echo off
setlocal
rem Builds the program and then its installer, dist\Cryptid-Setup-VERSION.exe. It needs Inno Setup 7 and Python 3.14.
rem For this line, the next one, every -I and every "||", see build_exe.bat.
set "NoDefaultCurrentDirectoryInExePath=1"
for /f "delims==" %%V in ('set PYTHON 2^>nul') do set "%%V="
set "WORK="
cd /d "%~dp0" 2>nul || goto :badfolder

rem First, because the rest takes minutes. It installs for one account or for all of them.
set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 7\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 7\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles(x86)%\Inno Setup 7\ISCC.exe"
if not exist "%ISCC%" goto :noinno

rem The version is a literal on a line of its own, so it can be read without running anything.
for /f "delims==" %%V in ('set VERSION 2^>nul') do set "%%V="
for /f tokens^=2^ delims^=^" %%V in ('findstr /b /c:"APP_VERSION = " cryptid_core.py') do set "VERSION=%%V"
if not defined VERSION goto :noversion
set VERSION | findstr /r /x /c:"VERSION=[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*" >nul || goto :noversion

rem Python goes inside the program, so only the version that still gets installers with security fixes.
set "LAUNCHER="
for %%P in (py.exe) do set "LAUNCHER=%%~$PATH:P"
rem With this folder or a dot in the PATH, it could be one that somebody left here.
if /i "%LAUNCHER%"=="%~dp0py.exe" set "LAUNCHER="
if not defined LAUNCHER set "LAUNCHER=%LOCALAPPDATA%\Programs\Python\Launcher\py.exe"
set "PYVER=3.14"
"%LAUNCHER%" -%PYVER% -I -c "pass" >nul 2>nul || goto :nopython
"%LAUNCHER%" -%PYVER% -I -c "import os, sys; sys.exit(not os.path.isfile(os.path.join(sys.base_prefix, r'Doc\html\license.html')))" || goto :nopythondoc

rem If something fails below, what is there from before must not pass for the new one.
set "OUT=%~dp0dist\Cryptid-Setup-%VERSION%.exe"
set "EXE=%~dp0dist\Cryptid\Cryptid.exe"
if exist "%OUT%" del "%OUT%"
if exist "%OUT%" goto :fail
if exist "%EXE%" del "%EXE%"
if exist "%EXE%" goto :fail

rem PyInstaller also copies libraries that it finds through the PATH. Those of other programs (the ones of Java, for
rem example) would end up in the installer, and without their licences. So here the PATH only has Windows.
set "PATH=%SystemRoot%\System32;%SystemRoot%"

echo === Creating a new Python environment ===
rem New each time: the everyday one can have things left in it that nobody checked.
set "VENV=%USERPROFILE%\.cryptid\setup-venv"
if exist "%VENV%" rmdir /s /q "%VENV%"
if exist "%VENV%" goto :fail
"%LAUNCHER%" -%PYVER% -I -m venv "%VENV%" || goto :fail
rem "call" reads its line twice. This way the folders are only put in the second time, and a % in a name is not lost.
set "HERE=%~dp0"
call "%%HERE%%build_exe.bat" --no-pause "%%VENV%%" || goto :fail

echo.
echo === Gathering the licences ===
rem The texts are the ones of the packages in the environment, so they always match what was built. Only the two of Qt
rem are in this folder, because its packages do not bring them. The rest of SKIP only works during the build, and is not
rem in the program.
set "SKIP= pyside6-essentials shiboken6 altgraph packaging pefile pip pywin32-ctypes setuptools "
set "PY=%VENV%\Scripts\python.exe"
set "SITE=%VENV%\Lib\site-packages"
set "NEW=%TEMP%\cryptid-setup-%RANDOM%%RANDOM%%RANDOM%"
mkdir "%NEW%" || goto :fail
set "WORK=%NEW%"
for /d %%D in ("%SITE%\*.dist-info") do call :take %%~nD || goto :missing
rem Python has two: its own, and a page of its documentation with the ones of the code of others that it contains.
set "MISSING=the licences of Python"
mkdir "%WORK%\licenses\Python" || goto :fail
"%PY%" -I -c "import os, shutil, sys; [shutil.copy(os.path.join(sys.base_prefix, f), sys.argv[1]) for f in ('LICENSE.txt', r'Doc\html\license.html')]" "%WORK%\licenses\Python" || goto :missing
set "MISSING=the licence of Qt"
mkdir "%WORK%\licenses\Qt and PySide6" || goto :fail
copy "%~dp0licenses\lgpl-3.0.txt" "%WORK%\licenses\Qt and PySide6\" >nul || goto :missing
copy "%~dp0licenses\gpl-3.0.txt" "%WORK%\licenses\Qt and PySide6\" >nul || goto :missing
rem The notices say where the source of this very version of Qt is.
set "QT="
for /d %%D in ("%SITE%\pyside6_essentials-*.dist-info") do set "QT=%%~nD"
for /f "tokens=2 delims=-" %%V in ("%QT%") do set "QT=%%V"
findstr /l /c:"Qt %QT% " THIRD-PARTY-NOTICES.txt >nul || goto :oldnotices

echo.
echo === Building the installer ===
"%ISCC%" /Qp "/DVersion=%VERSION%" "/DLicenses=%WORK%\licenses" "%~dp0installer.iss" || goto :fail
if not exist "%OUT%" goto :fail

echo.
echo Done, version %VERSION%:
echo   "%OUT%"
"%PY%" -I -c "import hashlib, sys; print('  SHA-256:', hashlib.sha256(open(sys.argv[1], 'rb').read()).hexdigest()); print('  Python inside:', sys.version.split()[0])" "%OUT%" || goto :fail
echo Every release needs a version of its own: if %VERSION% is already published, change APP_VERSION in cryptid_core.py
echo and run this file again.
echo The licences were gathered in this temporary folder, which you can delete now:
echo   "%WORK%"
pause
exit /b 0

:take
rem %1: a package of the environment and its version, as in argon2_cffi-25.1.0. The notices have to name the folder of
rem its texts: looking only for "cffi" would also find argon2-cffi.
for /f "delims=-" %%N in ("%~1") do set "NAME=%%N"
set "NAME=%NAME:_=-%"
echo %SKIP%| findstr /i /l /c:" %NAME% " >nul && exit /b 0
set "MISSING=the licence of %NAME%"
xcopy "%SITE%\%~1.dist-info\licenses\*" "%WORK%\licenses\%NAME%" /s /i /q >nul || exit /b 1
if not exist "%WORK%\licenses\%NAME%" exit /b 1
set "MISSING=licenses\%NAME% in THIRD-PARTY-NOTICES.txt"
findstr /i /r /c:"licenses\\%NAME%[^-a-z0-9]" THIRD-PARTY-NOTICES.txt >nul || exit /b 1
exit /b 0

:badfolder
echo Cannot work in "%~dp0"
echo Windows scripts cannot run from a network path like \\server\share. Copy the Cryptid folder to this
echo computer, or give the network folder a drive letter, and run this file again from there.
goto :fail

:noinno
echo Inno Setup 7 is needed to make the installer, and it is not on this computer. To install it:
echo   winget install --id JRSoftware.InnoSetup.7 -e
echo Then run this file again.
goto :fail

:nopython
echo Python %PYVER% is needed to make the installer, and it is not on this computer. This installs it, and does not
echo change any other Python that you have:
echo   winget install --id Python.Python.3.14 -e --override "/quiet InstallAllUsers=0 PrependPath=0 Include_launcher=0"
if not exist "%LAUNCHER%" echo But leave out Include_launcher=0: the Python launcher, py.exe, is needed too, and it was not found.
echo Then run this file again.
goto :fail

:nopythondoc
echo Not found: Doc\html\license.html, in the folder of Python %PYVER%. It has the licences of the code of others that
echo Python contains, and the installer must have them. It comes with the documentation: run the installer of Python
echo again, choose Modify and turn on Documentation. Then run this file again.
goto :fail

:noversion
echo There is no line like  APP_VERSION = "1.0.0"  in cryptid_core.py, so the installer cannot have a version.
goto :fail

:missing
echo.
echo Not found: %MISSING%
echo The installer must have the licence of everything that it contains, and THIRD-PARTY-NOTICES.txt must say where it is.
echo If something is only used to build, and is not in the program, add it to SKIP in build_installer.bat.
goto :fail

:oldnotices
echo.
echo THIRD-PARTY-NOTICES.txt does not mention Qt %QT%, the version that was built. Change the version and the
echo links to its source there, and check that they work.
goto :fail

:fail
echo.
echo There is no new installer - see the messages above. An installer that is in the dist folder is from before.
if defined WORK echo The licences were being gathered in this temporary folder, which you can delete: "%WORK%"
pause
exit /b 1
