@echo off
REM Builds TableMaker.exe with PyInstaller (requires Python 3.9+ on Windows)
cd /d "%~dp0"

python -m pip install -r requirements.txt || goto :error

python -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name TableMaker ^
    --collect-submodules tablemaker ^
    ad_group_add_parser.py || goto :error

REM Ship config.ini next to the EXE (do not overwrite existing keys)
if not exist "dist\config.ini" (
    if exist "config.ini" (
        copy /Y "config.ini" "dist\config.ini" >nul
    ) else (
        copy /Y "config.ini.example" "dist\config.ini" >nul
    )
)

echo.
echo Build complete: %~dp0dist\TableMaker.exe
echo Config file:    %~dp0dist\config.ini
pause
exit /b 0

:error
echo.
echo Build FAILED.
pause
exit /b 1
