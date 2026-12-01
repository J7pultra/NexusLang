@echo off
setlocal
pushd "%~dp0"
title Publicador Automatico de Actualizaciones - NexusLAN

echo ========================================================
echo   NexusLAN - Publicador Automatico de GitHub Releases
echo ========================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\publish_release.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if not "%RC%"=="0" (
    echo [ERROR] El proceso termino con errores ^(codigo %RC%^). Revisa el mensaje arriba.
) else (
    echo [LISTO] Proceso finalizado correctamente.
)
echo.
pause
popd
exit /b %RC%
