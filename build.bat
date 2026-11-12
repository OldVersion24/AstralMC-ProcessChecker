@echo off
rem Compila AstralChecks.exe desde AstralChecks.py (necesita Python 3 instalado).
cd /d "%~dp0"
python -m pip install --upgrade pyinstaller
python -m PyInstaller --onefile --uac-admin --clean --name AstralChecks AstralChecks.py
echo.
echo Listo: dist\AstralChecks.exe
certutil -hashfile dist\AstralChecks.exe SHA256
pause
