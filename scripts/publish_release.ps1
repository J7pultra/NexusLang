param(
    [switch]$Auto,
    [string]$Version = "",
    [string]$Notes = ""
)

$ErrorActionPreference = "Stop"

function Read-CurrentVersion {
    $updaterPath = "backend\updater\updater.go"
    $content = Get-Content -Raw -Encoding UTF8 $updaterPath
    if ($content -match 'CurrentVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"') {
        return $Matches[1]
    }
    throw "No se pudo leer CurrentVersion desde $updaterPath"
}

function Read-GitHubRepoInfo {
    $updaterPath = "backend\updater\updater.go"
    $content = Get-Content -Raw -Encoding UTF8 $updaterPath
    $owner = if ($content -match 'GitHubOwner\s*=\s*"([^"]+)"') { $Matches[1] } else { "J7pultra" }
    $repo  = if ($content -match 'GitHubRepo\s*=\s*"([^"]+)"') { $Matches[1] } else { "NexusLang" }
    return @{ Owner = $owner; Repo = $repo }
}

function Compare-SemVer([string]$a, [string]$b) {
    $pa = $a.TrimStart('v', 'V').Split('.') | ForEach-Object { [int]$_ }
    $pb = $b.TrimStart('v', 'V').Split('.') | ForEach-Object { [int]$_ }
    for ($i = 0; $i -lt 3; $i++) {
        $va = if ($i -lt $pa.Count) { $pa[$i] } else { 0 }
        $vb = if ($i -lt $pb.Count) { $pb[$i] } else { 0 }
        if ($va -gt $vb) { return 1 }
        if ($va -lt $vb) { return -1 }
    }
    return 0
}

function Get-NextPatchVersion([string]$ver) {
    $parts = $ver.TrimStart('v', 'V').Split('.')
    if ($parts.Count -ne 3) {
        throw "Version invalida '$ver'. Usa formato X.Y.Z (ejemplo: 2.0.1)."
    }
    return "{0}.{1}.{2}" -f ([int]$parts[0]), ([int]$parts[1]), ([int]$parts[2] + 1)
}

function Get-GitHubToken {
    $credOut = "protocol=https`nhost=github.com`n`n" | git credential fill 2>$null
    $pwLine = ($credOut | Where-Object { $_ -like "password=*" }) | Select-Object -First 1
    if (-not $pwLine) {
        throw "No hay credenciales de GitHub guardadas en Git Credential Manager. Haz 'git push' manual una vez para iniciar sesion."
    }
    return $pwLine.Substring("password=".Length).Trim()
}

function Update-VersionInFile([string]$Path, [scriptblock]$Transform) {
    if (-not (Test-Path $Path)) { return }
    $orig = Get-Content -Raw -Encoding UTF8 $Path
    $updated = & $Transform $orig
    if ($updated -ne $orig) {
        [System.IO.File]::WriteAllText((Resolve-Path $Path), $updated, (New-Object System.Text.UTF8Encoding($false)))
    }
}

function Set-AllProjectVersions([string]$NewVer) {
    $winVer = "$NewVer.0"

    Update-VersionInFile "backend\updater\updater.go" {
        param($c)
        return [regex]::Replace($c, '(CurrentVersion\s*=\s*")([0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$NewVer`$3", 1)
    }

    Update-VersionInFile "installer\NexusLAN.iss" {
        param($c)
        return [regex]::Replace($c, '(#define\s+MyAppVersion\s+")([0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$NewVer`$3", 1)
    }

    Update-VersionInFile "wails.json" {
        param($c)
        return [regex]::Replace($c, '("productVersion"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$NewVer`$3", 1)
    }

    foreach ($wr in @("winres\winres.json", "cmd\nexuslan-service\winres\winres.json")) {
        Update-VersionInFile $wr {
            param($c)
            $r = [regex]::Replace($c, '("version"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$winVer`$3")
            $r = [regex]::Replace($r, '("file_version"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$winVer`$3")
            $r = [regex]::Replace($r, '("product_version"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$winVer`$3")
            $r = [regex]::Replace($r, '("FileVersion"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$winVer`$3")
            $r = [regex]::Replace($r, '("ProductVersion"\s*:\s*")([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)(")', "`${1}$winVer`$3")
            return $r
        }
    }

    if (Test-Path "build\windows\info.json") {
        $p = $NewVer.Split('.')
        $infoObj = Get-Content -Raw -Encoding UTF8 "build\windows\info.json" | ConvertFrom-Json
        $infoObj.FixedFileInfo.FileVersion.Major = [int]$p[0]
        $infoObj.FixedFileInfo.FileVersion.Minor = [int]$p[1]
        $infoObj.FixedFileInfo.FileVersion.Patch = [int]$p[2]
        $infoObj.FixedFileInfo.ProductVersion.Major = [int]$p[0]
        $infoObj.FixedFileInfo.ProductVersion.Minor = [int]$p[1]
        $infoObj.FixedFileInfo.ProductVersion.Patch = [int]$p[2]
        $infoObj.StringFileInfo.FileVersion = $winVer
        $infoObj.StringFileInfo.ProductVersion = $winVer
        $jsonOut = $infoObj | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText((Resolve-Path "build\windows\info.json"), $jsonOut, (New-Object System.Text.UTF8Encoding($false)))
    }
}

$repoInfo = Read-GitHubRepoInfo
$owner = $repoInfo.Owner
$repo = $repoInfo.Repo
$localVer = Read-CurrentVersion

Write-Host "[i] Repositorio destino: https://github.com/$owner/$repo" -ForegroundColor Cyan
Write-Host "[i] Version local actual: v$localVer" -ForegroundColor Cyan

$latestRemoteVer = $localVer
try {
    $latestRel = Invoke-RestMethod -Uri "https://api.github.com/repos/$owner/$repo/releases/latest" -Headers @{ "User-Agent" = "NexusLAN-Publisher" } -TimeoutSec 10
    if ($latestRel.tag_name) {
        $remoteClean = $latestRel.tag_name.TrimStart('v', 'V')
        Write-Host "[i] Ultimo release en GitHub: v$remoteClean" -ForegroundColor Cyan
        if ((Compare-SemVer $remoteClean $latestRemoteVer) -gt 0) {
            $latestRemoteVer = $remoteClean
        }
    }
} catch {
    Write-Host "[i] No se detecto release previo en GitHub o sin consulta previa; usando version local." -ForegroundColor DarkGray
}

$suggestedVer = Get-NextPatchVersion $latestRemoteVer

if ($Version -ne "") {
    $targetVer = $Version.TrimStart('v', 'V').Trim()
} elseif ($Auto) {
    $targetVer = $suggestedVer
} else {
    $inputVer = Read-Host "Nueva version a publicar [$suggestedVer] (ENTER para aceptar)"
    if ([string]::IsNullOrWhiteSpace($inputVer)) {
        $targetVer = $suggestedVer
    } else {
        $targetVer = $inputVer.TrimStart('v', 'V').Trim()
    }
}

if ($targetVer -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
    throw "Formato de version invalido: '$targetVer'. Debe ser X.Y.Z (ejemplo: 2.0.1)."
}
if ((Compare-SemVer $targetVer $latestRemoteVer) -le 0) {
    throw "La nueva version ($targetVer) debe ser mayor que el ultimo release en GitHub ($latestRemoteVer) para que el auto-updater la detecte."
}

$tagName = "v$targetVer"
$existingLocalTag = git tag -l $tagName
if ($existingLocalTag) {
    throw "El tag git '$tagName' ya existe localmente. Usa una version mayor."
}

if ($Notes -eq "" -and -not $Auto) {
    $inputNotes = Read-Host "Notas del lanzamiento (ENTER para generar automatico)"
    $Notes = $inputNotes.Trim()
}

if ([string]::IsNullOrWhiteSpace($Notes)) {
    $lastTag = ""
    try { $lastTag = (git describe --tags --abbrev=0 2>$null).Trim() } catch {}
    $commitLines = @()
    if ($lastTag) {
        $commitLines = git log "$lastTag..HEAD" --pretty=format:"- %s" 2>$null
    }
    if ($commitLines -and $commitLines.Count -gt 0) {
        $Notes = "### Novedades en NexusLAN $tagName`n" + ($commitLines -join "`n")
    } else {
        $Notes = "### Novedades en NexusLAN $tagName`n- Mejoras de rendimiento, estabilidad y correcciones en NexusLAN."
    }
} else {
    $Notes = "### Novedades en NexusLAN $tagName`n- $Notes"
}

Write-Host ""
Write-Host "[1/6] Actualizando version a $targetVer en codigo, manifiestos e instalador..." -ForegroundColor Yellow
Set-AllProjectVersions $targetVer

Write-Host "[2/6] Ejecutando pruebas unitarias e integracion (go test -count=1 ./...)..." -ForegroundColor Yellow
& go test -count=1 ./...
if ($LASTEXITCODE -ne 0) {
    throw "Los tests fallaron. Publicacion cancelada para no enviar una version rota."
}

Write-Host "[3/6] Compilando NexusLAN.exe, NexusLANService.exe, NexusLAN_Instalador.exe y SHA256SUMS.txt..." -ForegroundColor Yellow
$env:NEXUS_NO_PAUSE = "1"
cmd /c "echo. | build_installer.bat"
if ($LASTEXITCODE -ne 0) {
    throw "Fallo build_installer.bat."
}
if (-not (Test-Path "NexusLAN_Instalador.exe") -or -not (Test-Path "SHA256SUMS.txt")) {
    throw "Faltan NexusLAN_Instalador.exe o SHA256SUMS.txt tras la compilacion."
}

Write-Host "[4/6] Guardando cambios en Git y subiendo a GitHub (main + $tagName)..." -ForegroundColor Yellow
git add -A
$pending = git status --porcelain
if ($pending) {
    git commit -m "Release $tagName"
    if ($LASTEXITCODE -ne 0) { throw "Fallo git commit." }
}
git tag -a $tagName -m "NexusLAN $tagName"
if ($LASTEXITCODE -ne 0) { throw "Fallo git tag." }

$branch = (git rev-parse --abbrev-ref HEAD).Trim()
git push origin $branch
if ($LASTEXITCODE -ne 0) { throw "Fallo git push origin $branch." }
git push origin $tagName
if ($LASTEXITCODE -ne 0) { throw "Fallo git push origin $tagName." }

Write-Host "[5/6] Publicando Release $tagName y subiendo instalador a GitHub..." -ForegroundColor Yellow
$token = Get-GitHubToken
$headers = @{
    "Authorization" = "Bearer $token"
    "Accept"        = "application/vnd.github+json"
    "User-Agent"    = "NexusLAN-Publisher"
}

$relBody = @{
    tag_name         = $tagName
    target_commitish = $branch
    name             = "NexusLAN $tagName"
    body             = $Notes
    draft            = $false
    prerelease       = $false
} | ConvertTo-Json -Depth 4

$release = Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/$owner/$repo/releases" -Headers $headers -Body ([System.Text.Encoding]::UTF8.GetBytes($relBody)) -ContentType "application/json; charset=utf-8"
$uploadBase = ($release.upload_url -replace '\{\?.*\}$', '')

foreach ($assetName in @("NexusLAN_Instalador.exe", "SHA256SUMS.txt")) {
    $contentType = if ($assetName -like "*.txt") { "text/plain" } else { "application/octet-stream" }
    $uploadUri = "${uploadBase}?name=$([uri]::EscapeDataString($assetName))"
    $uploaded = Invoke-RestMethod -Method Post -Uri $uploadUri -Headers $headers -InFile $assetName -ContentType $contentType
    Write-Host "  [+] Subido: $($uploaded.name) ($($uploaded.size) bytes)" -ForegroundColor Green
}
$token = $null
$headers = $null

Write-Host "[6/6] Verificando endpoint publico /releases/latest..." -ForegroundColor Yellow
$verify = Invoke-RestMethod -Uri "https://api.github.com/repos/$owner/$repo/releases/latest" -Headers @{ "User-Agent" = "NexusLAN-Publisher" }
Write-Host ""
Write-Host "========================================================" -ForegroundColor Green
Write-Host " [EXITO] Actualizacion $($verify.tag_name) publicada!" -ForegroundColor Green
Write-Host " URL: $($verify.html_url)" -ForegroundColor Green
Write-Host " Los usuarios con NexusLAN abierto recibiran el aviso," -ForegroundColor Green
Write-Host " descargaran y actualizaran automaticamente." -ForegroundColor Green
Write-Host "========================================================" -ForegroundColor Green
