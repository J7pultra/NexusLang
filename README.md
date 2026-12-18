<div align="center">

<img src="./docs/assets/hero-banner.svg" alt="NexusLAN v2.0 — Virtual Gaming LAN & Exit-Node VPN" width="100%" />

<br />

[![Version](https://img.shields.io/badge/Versión-v2.0.0-059669?style=for-the-badge&logo=github&logoColor=white)](https://github.com/J7pultra/NexusLang)
[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![Wails](https://img.shields.io/badge/Wails-v2-DF0000?style=for-the-badge&logo=windows&logoColor=white)](https://wails.io/)
[![Crypto](https://img.shields.io/badge/Crypto-ChaCha20--Poly1305-10B981?style=for-the-badge&logo=wireguard&logoColor=white)](#capacidades-principales)
[![Platform](https://img.shields.io/badge/Windows-10%2F11_x64-0078D4?style=for-the-badge&logo=windows&logoColor=white)](#guía-de-compilación-e-instalación)

<br />

**Solución de red punto a punto de ultra baja latencia para Windows construida con Go, Wails v2, Wintun (WireGuard), ChaCha20-Poly1305 y Argon2id.**

</div>

<img src="./docs/assets/section-divider.svg" alt="" width="100%" />

## 🎯 Capacidades Principales

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ Arquitectura Dual sin UAC Diario</h3>
      <ul>
        <li><b>GUI <code>asInvoker</code> (<code>NexusLAN.exe</code>):</b> sin prompts UAC al iniciar.</li>
        <li><b>Servicio <code>NexusLANService.exe</code>:</b> corre como <code>LocalSystem</code> para Wintun, ruteo, NAT y Firewall.</li>
        <li><b>IPC seguro:</b> Named Pipe local <code>\\.\pipe\NexusLAN_IPC_v1</code> con SDDL estricto y HTTP + SSE.</li>
        <li><b>Persistencia DPAPI</b> cifrada en <code>%APPDATA%\NexusLAN\session.json</code>.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🎮 LAN Gaming Zero-Config</h3>
      <ul>
        <li>Subred <code>10.8.0.0/24</code>, MTU <code>1360</code>, buffers UDP 4 MiB y ventana anti-replay RFC 6479.</li>
        <li><b>LAN Discovery Relay:</b> Minecraft Java (<code>4445</code>), Bedrock (<code>19132</code>) y Source/L4D2 (<code>27015</code>).</li>
        <li>Anti-Hairpinning y telemetría en vivo: <b>Ping</b>, <b>Jitter</b> y <b>Packet Loss %</b>.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🌐 NAT Traversal &amp; Códigos <code>NX-...</code></h3>
      <ul>
        <li>Descubrimiento automático vía <b>UPnP IGD</b> y <b>STUN (RFC 5389)</b>.</li>
        <li>Señalización AEAD cifrada sobre <b>MQTT 3.1.1 + TLS 1.2+ (:8883)</b>.</li>
        <li>Invitación rápida mediante código <code>NX-SALA</code> sin exponer la clave.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🔒 Exit Node Residencial</h3>
      <ul>
        <li>Rutas divididas (<code>0.0.0.0/1</code>, <code>128.0.0.0/1</code>) vía <code>iphlpapi.dll</code>.</li>
        <li>Protección contra fugas DNS/IPv6 y aislamiento RFC1918 del Host.</li>
        <li><b>Kill-Switch</b> automático y recuperación ante caídas de red.</li>
      </ul>
    </td>
  </tr>
</table>

<img src="./docs/assets/section-divider.svg" alt="" width="100%" />

## 🏗️ Arquitectura IPC y Túnel Cifrado

```mermaid
flowchart LR
    GUI["NexusLAN.exe<br/>(asInvoker · Wails v2)"] -- "Named Pipe IPC (HTTP + SSE)<br/>SDDL estricto" --> SVC["NexusLANService.exe<br/>(LocalSystem)"]
    SVC --> WINTUN["Wintun Kernel Driver<br/>(10.8.0.0/24 · MTU 1360)"]
    WINTUN -- "ChaCha20-Poly1305<br/>Argon2id · Anti-Replay" --> PEER["Peer / Host Remoto<br/>(STUN · UPnP · MQTT TLS)"]
```

<img src="./docs/assets/section-divider.svg" alt="" width="100%" />

## 🚀 Guía de Compilación e Instalación

### Requisitos
- **Windows 10 / 11 (64-bit)**, **Go 1.22+**
- **Wails CLI v2:** `go install github.com/wailsapp/wails/v2/cmd/wails@latest`
- **go-winres:** `go install github.com/tc-hib/go-winres@latest`
- **Inno Setup 6** *(opcional, para instalador)*: `winget install JRSoftware.InnoSetup`

```powershell
# 1. Descargar controlador Wintun 0.14.1 x64 y verificar SHA-256
powershell -ExecutionPolicy Bypass -File .\setup_wintun.ps1

# 2. Compilar binarios (GUI + Servicio Windows)
.\build_exe.bat

# 3. Generar instalador oficial Inno Setup (-tags noembedwintun)
.\build_installer.bat

# 4. Ejecutar suite de pruebas
go test ./...
.\run_test_suite.bat
```

## 🎮 Uso Rápido

1. Ejecuta **`NexusLAN_Instalador.exe`** una sola vez (instala servicio, Firewall y accesos directos).
2. Abre **NexusLAN** (sin aviso UAC).
3. **Host:** *CREAR UNA SALA*, define apodo, sala y contraseña (`≥8` caracteres) y comparte el código `NX-...`.
4. **Cliente:** *UNIRSE A UNA SALA*, ingresa el código y la clave; activa **Exit Node** solo si deseas enrutar todo el tráfico.

<div align="center">
<br />
<img src="./docs/assets/section-divider.svg" alt="" width="100%" />
<sub>Redes P2P de baja latencia · <b>NexusLAN v2.0.0</b> · <b>@J7pultra</b></sub>
</div>
