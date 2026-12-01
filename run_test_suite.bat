@echo off
setlocal
echo ========================================================
echo    Ejecutando NexusLAN QA Test Suite Automatizado
echo ========================================================

:: Agregar Go al PATH de esta sesion
set "PATH=%ProgramFiles%\Go\bin;%USERPROFILE%\go\bin;%PATH%"

echo.
echo [INFO] Ejecutando las 5 pruebas de red (incluyendo simulación P2P de 2 usuarios)...
echo.

go run . --test

echo.
pause
