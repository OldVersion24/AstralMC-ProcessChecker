@echo off
rem Compila AstralChecks.exe y staff.exe (necesita Rust: https://rustup.rs).
cd /d "%~dp0"
cargo build --release --locked
echo.
echo Listo: target\release\AstralChecks.exe y target\release\staff.exe
certutil -hashfile target\release\AstralChecks.exe SHA256
certutil -hashfile target\release\staff.exe SHA256
pause
