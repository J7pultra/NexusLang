@echo off
setlocal
echo ========================================================
echo    Compilando NexusLAN v2.0.0 (Servicio + GUI asInvoker)
echo ========================================================

:: Agregar Go, Wails y go-winres al PATH de esta sesion
set "PATH=%ProgramFiles%\Go\bin;%USERPROFILE%\go\bin;%PATH%"

echo [1/4] Generando metadatos PE e icono para NexusLAN.exe y NexusLANService.exe...
where go-winres >nul 2>&1
if %ERRORLEVEL% equ 0 (
    go-winres make --arch amd64
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Fallo go-winres en raiz.
        exit /b 1
    )
    pushd cmd\nexuslan-service
    go-winres make --arch amd64
    if %ERRORLEVEL% neq 0 (
        popd
        echo [ERROR] Fallo go-winres en cmd\nexuslan-service.
        exit /b 1
    )
    popd
) else (
    echo [WARN] go-winres no encontrado en PATH; usando rsrc_windows_amd64.syso existente si aplica.
)

echo [2/4] Compilando NexusLAN.exe (asInvoker - sin UAC)...
wails build -clean -nopackage
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo la compilacion de NexusLAN.exe con Wails.
    exit /b 1
)

echo [3/4] Copiando driver wintun.dll...
copy /y "wintun.dll" "build\bin\wintun.dll" >nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] No se pudo copiar wintun.dll a build\bin\.
    exit /b 1
)

echo [4/4] Compilando NexusLANService.exe (Windows Service - LocalSystem)...
go build -ldflags="-s -w -H=windowsgui" -o build\bin\NexusLANService.exe .\cmd\nexuslan-service
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo la compilacion de NexusLANService.exe.
    exit /b 1
)

echo.
echo ========================================================
echo  [EXITO] Binarios generados en build\bin\:
echo   * build\bin\NexusLAN.exe
echo   * build\bin\NexusLANService.exe
echo   * build\bin\wintun.dll
echo ========================================================
if /I not "%NEXUS_NO_PAUSE%"=="1" pause
