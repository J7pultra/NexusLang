# Setup script to automatically download and verify official Wintun driver (wintun.dll)
$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "   NexusLAN - Descarga de wintun.dll   " -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

$zipUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$expectedDllSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE"
$zipPath = "$PSScriptRoot\wintun.zip"
$extractPath = "$PSScriptRoot\wintun_temp"
$destinationDll = "$PSScriptRoot\wintun.dll"
$embeddedDll = "$PSScriptRoot\backend\vpn\wintun.dll"

if (Test-Path $destinationDll) {
    $existingHash = (Get-FileHash -Algorithm SHA256 -Path $destinationDll).Hash.ToUpperInvariant()
    if ($existingHash -eq $expectedDllSha256) {
        Write-Host "[OK] wintun.dll ya existe y su SHA-256 es válido." -ForegroundColor Green
        Exit 0
    }
    Write-Host "[WARN] wintun.dll existente no coincide con SHA-256 esperado. Re-descargando..." -ForegroundColor Yellow
}

Write-Host "[INFO] Descargando wintun-0.14.1.zip desde wintun.net..." -ForegroundColor Yellow
Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath

Write-Host "[INFO] Extrayendo arquitectura x64 (amd64)..." -ForegroundColor Yellow
Expand-Archive -Path $zipPath -DestinationPath $extractPath -Force

$dllSource = "$extractPath\wintun\bin\amd64\wintun.dll"
if (Test-Path $dllSource) {
    $actualHash = (Get-FileHash -Algorithm SHA256 -Path $dllSource).Hash.ToUpperInvariant()
    if ($actualHash -ne $expectedDllSha256) {
        Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $extractPath -Recurse -Force -ErrorAction SilentlyContinue
        throw "Error de integridad: SHA-256 de wintun.dll ($actualHash) no coincide con $expectedDllSha256"
    }
    Copy-Item -Path $dllSource -Destination $destinationDll -Force
    Copy-Item -Path $dllSource -Destination $embeddedDll -Force
    Write-Host "[EXITO] wintun.dll verificado (SHA-256) y copiado correctamente." -ForegroundColor Green
} else {
    Write-Host "[ERROR] No se encontro wintun.dll en el archivo descargado." -ForegroundColor Red
}

# Cleanup temporary files
Remove-Item -Path $zipPath -Force -ErrorAction SilentlyContinue
Remove-Item -Path $extractPath -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "========================================" -ForegroundColor Cyan
Write-Host " Listo para compilar con: wails build" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
