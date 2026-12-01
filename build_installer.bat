@echo off
setlocal
echo ========================================================
echo    Compilando Instalador Oficial NexusLAN v2.0.0 (Inno Setup)
echo ========================================================

:: Agregar Go, Wails y go-winres al PATH
set "PATH=%ProgramFiles%\Go\bin;%USERPROFILE%\go\bin;%PATH%"

echo.
echo [1/4] Generando recursos PE (VersionInfo + Icono) de NexusLAN y NexusLANService...
where go-winres >nul 2>&1
if %ERRORLEVEL% equ 0 (
    go-winres make --arch amd64
    if %ERRORLEVEL% neq 0 (
        echo [ERROR] Fallo go-winres para NexusLAN.exe.
        if /I not "%NEXUS_NO_PAUSE%"=="1" pause
        exit /b 1
    )
    pushd cmd\nexuslan-service
    go-winres make --arch amd64
    if %ERRORLEVEL% neq 0 (
        popd
        echo [ERROR] Fallo go-winres para NexusLANService.
        if /I not "%NEXUS_NO_PAUSE%"=="1" pause
        exit /b 1
    )
    popd
)

echo.
echo [2/4] Compilando NexusLAN.exe (asInvoker, -tags noembedwintun) con Wails...
wails build -clean -nopackage -tags noembedwintun
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo la compilacion de Wails.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

echo.
echo [3/4] Copiando wintun.dll y compilando NexusLANService.exe (-tags noembedwintun)...
copy /y "wintun.dll" "build\bin\wintun.dll" >nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo al copiar wintun.dll.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

go build -tags noembedwintun -ldflags="-s -w -H=windowsgui" -o build\bin\NexusLANService.exe .\cmd\nexuslan-service
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Fallo la compilacion de NexusLANService.exe.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

echo.
echo [4/4] Buscando Inno Setup Compiler (ISCC.exe) y generando instalador...
set "ISCC_PATH="
where ISCC.exe >nul 2>&1
if %ERRORLEVEL% equ 0 (
    for /f "delims=" %%I in ('where ISCC.exe') do set "ISCC_PATH=%%I"
)
if not defined ISCC_PATH if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC_PATH if exist "%ProgramFiles%\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%ProgramFiles%\Inno Setup 6\ISCC.exe"
if not defined ISCC_PATH if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC_PATH=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC_PATH if exist "%ProgramFiles(x86)%\Inno Setup 5\ISCC.exe" set "ISCC_PATH=%ProgramFiles(x86)%\Inno Setup 5\ISCC.exe"

if not defined ISCC_PATH (
    echo.
    echo [AVISO] No se encontro Inno Setup Compiler ^(ISCC.exe^) en el sistema.
    echo         Los binarios NexusLAN.exe, NexusLANService.exe y wintun.dll
    echo         ya fueron compilados correctamente en build\bin\.
    echo.
    echo         Para generar NexusLAN_Instalador.exe:
    echo         1. Instala Inno Setup 6: winget install JRSoftware.InnoSetup
    echo            ^(o descargalo de https://jrsoftware.org/isdl.php^)
    echo         2. Vuelve a ejecutar build_installer.bat o corre:
    echo            "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\NexusLAN.iss
    echo.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

"%ISCC_PATH%" "installer\NexusLAN.iss"
if %ERRORLEVEL% neq 0 (
    echo [ERROR] ISCC.exe fallo al compilar installer\NexusLAN.iss.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

copy /y "build\bin\NexusLAN_Instalador.exe" "NexusLAN_Instalador.exe" >nul

echo [+] Generando SHA256SUMS.txt para GitHub Releases...
powershell -NoProfile -Command "$h = (Get-FileHash -Algorithm SHA256 'NexusLAN_Instalador.exe').Hash.ToLower(); Set-Content -Encoding ASCII -Path 'SHA256SUMS.txt' -Value ($h + '  NexusLAN_Instalador.exe'); Copy-Item -Force 'SHA256SUMS.txt' 'build\bin\SHA256SUMS.txt'"
if %errorlevel% neq 0 (
    echo [ERROR] No se pudo generar SHA256SUMS.txt.
    if /I not "%NEXUS_NO_PAUSE%"=="1" pause
    exit /b 1
)

echo.
echo ========================================================
echo  [EXITO] Instalador Inno Setup creado con exito:
echo   * NexusLAN_Instalador.exe ^(En la carpeta raiz^)
echo   * SHA256SUMS.txt ^(En la carpeta raiz^)
echo   * build\bin\NexusLAN_Instalador.exe
echo   * build\bin\SHA256SUMS.txt
echo ========================================================
echo.
if /I not "%NEXUS_NO_PAUSE%"=="1" pause
