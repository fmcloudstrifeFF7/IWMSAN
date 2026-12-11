@echo off
setlocal enabledelayedexpansion
title Build IWMSAN.exe
echo(
echo   Building IWMSAN.exe (single file, ExifTool + icon bundled)
echo   Requires: Windows, Python 3.10+ and an internet connection.
echo(

where python >nul 2>&1 || ( echo   ERROR: Python not found. Install Python 3.10+ from python.org and re-run. & pause & exit /b 1 )

echo   [1/4] Creating build environment...
python -m venv build_venv || ( echo   ERROR: could not create venv & pause & exit /b 1 )
call build_venv\Scripts\activate.bat
python -m pip install --upgrade pip wheel --disable-pip-version-check >nul
python -m pip install pyinstaller pillow pillow-heif --disable-pip-version-check || ( echo   ERROR: pip install failed & pause & exit /b 1 )

echo   [2/4] Getting ExifTool (bundled so the .exe is ready to go)...
if not exist exiftool\exiftool.exe (
    mkdir exiftool 2>nul
    set "EXURL=https://exiftool.org/exiftool-13.11_64.zip"
    echo       downloading !EXURL!
    powershell -NoProfile -Command "try{Invoke-WebRequest -Uri '!EXURL!' -OutFile '%TEMP%\et.zip' -UseBasicParsing}catch{exit 1}"
    if exist "%TEMP%\et.zip" (
        powershell -NoProfile -Command "Expand-Archive -Force '%TEMP%\et.zip' '%TEMP%\et'"
        for /r "%TEMP%\et" %%F in (exiftool*.exe) do copy /y "%%F" "exiftool\exiftool.exe" >nul
        for /d %%D in ("%TEMP%\et\exiftool*") do if exist "%%D\exiftool_files" xcopy /e /i /y "%%D\exiftool_files" "exiftool\exiftool_files" >nul
        if not exist exiftool\exiftool_files if exist "%TEMP%\et\exiftool_files" xcopy /e /i /y "%TEMP%\et\exiftool_files" "exiftool\exiftool_files" >nul
    )
)
set "ETADD="
if exist exiftool\exiftool.exe (
    set "ETADD=--add-binary exiftool\exiftool.exe;."
    if exist exiftool\exiftool_files set "ETADD=!ETADD! --add-data exiftool\exiftool_files;exiftool_files"
    echo       ExifTool bundled.
) else (
    echo       WARNING: ExifTool not downloaded. The .exe will still run but media Make/Model/GPS
    echo                will be blank until you drop exiftool.exe next to IWMSAN.exe. See README.
)

echo   [3/4] Building IWMSAN.exe ...
rem Optional startup sound: bundled only if you drop a real intro.wav next to this script.
set "INTROADD="
if exist intro.wav set "INTROADD=--add-data intro.wav;."
pyinstaller --onefile --windowed --clean --name IWMSAN --icon iwmsan.ico ^
  --add-data "iwmsan.png;." --add-data "iwmsan.ico;." --add-data "About IWMSAN.txt;." ^
  !INTROADD! !ETADD! iwmsan.py || ( echo   ERROR: PyInstaller build failed & pause & exit /b 1 )

echo   [4/4] Done.
echo(
echo   Your distributable is:  dist\IWMSAN.exe
echo   Give that single file to anyone - it has the icon, GUI and ExifTool built in.
echo(
pause
