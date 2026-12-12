@echo off
setlocal
title PC Guardian - Release-Build
cd /d "%~dp0"

where cargo >nul 2>nul
if errorlevel 1 (
    echo [FEHLER] cargo wurde nicht gefunden. Rust installieren: https://rustup.rs
    echo          ^(Toolchain stable-x86_64-pc-windows-msvc inkl. "Desktop development with C++" Build Tools^)
    exit /b 1
)

echo [1/2] Baue PC Guardian im Release-Modus ...
cargo build --release
if errorlevel 1 (
    echo.
    echo [FEHLER] Build fehlgeschlagen.
    exit /b 1
)

if not exist dist mkdir dist
copy /y "target\release\PCGuardian.exe" "dist\PCGuardian.exe" >nul
if errorlevel 1 (
    echo [FEHLER] Kopieren nach dist\ fehlgeschlagen.
    exit /b 1
)

for %%F in ("dist\PCGuardian.exe") do set SIZE=%%~zF
echo [2/2] Fertig: dist\PCGuardian.exe  (%SIZE% Bytes)
echo.
echo Start: Doppelklick auf dist\PCGuardian.exe (UAC-Abfrage bestaetigen)
echo        dist\PCGuardian.exe --tray       startet direkt im Tray
echo        dist\PCGuardian.exe --selftest   prueft Oplock-Gate, ETW und Einfrieren
endlocal
