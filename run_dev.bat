@echo off
setlocal
echo ========================================================
echo    Iniciando NexusLAN en Modo Desarrollo (Wails Dev)
echo ========================================================

:: Agregar Go y Wails al PATH de esta sesion
set "PATH=%ProgramFiles%\Go\bin;%USERPROFILE%\go\bin;%PATH%"

:: Verificar Go
go version >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] No se encontro Go en el sistema.
    pause
    exit /b 1
)

:: Verificar Wails
wails version >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [INFO] Instalando Wails CLI...
    go install github.com/wailsapp/wails/v2/cmd/wails@latest
)

echo [OK] Entorno verificado. Ejecutando wails dev...
wails dev

pause
