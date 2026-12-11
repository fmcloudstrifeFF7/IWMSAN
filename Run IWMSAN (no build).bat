@echo off
setlocal
title IWMSAN
where python >nul 2>&1 || ( echo Python 3.10+ is required (python.org). & pause & exit /b 1 )
if not exist run_venv\Scripts\python.exe (
    echo First run: setting up (Pillow for thumbnails)...
    python -m venv run_venv
    call run_venv\Scripts\activate.bat
    python -m pip install --upgrade pip --disable-pip-version-check >nul
    python -m pip install pillow pillow-heif --disable-pip-version-check
) else (
    call run_venv\Scripts\activate.bat
)
python iwmsan.py %*
