# ⚡ NexusLAN v2.0.0 - Virtual Gaming LAN & Residential Exit-Node VPN

**NexusLAN** es una solución de red punto a punto de ultra baja latencia diseñada para Windows, construida con **Go**, **Wails v2**, el controlador de kernel **Wintun** (WireGuard) y cifrado autenticado **ChaCha20-Poly1305** con derivación de clave **Argon2id**.

---

## 🎯 Capacidades Principales

1. **Arquitectura Dual sin UAC Diario (`asInvoker` + `NexusLANService`)**
   - **GUI sin privilegios (`NexusLAN.exe`)**: Corre con manifiesto `asInvoker` bajo la sesión del usuario, sin pedir elevación UAC al abrirse ni al iniciar con Windows.
   - **Servicio Windows privilegiado (`NexusLANService.exe`)**: Corre en segundo plano bajo `LocalSystem` para gestionar el adaptador Wintun, tablas de ruteo, NAT y Firewall.
   - **IPC Seguro**: Comunicación local por Windows Named Pipe (`\\.\pipe\NexusLAN_IPC_v1`) usando HTTP + Server-Sent Events (SSE) con descriptor SDDL estricto (`LocalSystem`, `Administrators`, `Interactive Users`) que bloquea acceso remoto.
   - **Persistencia DPAPI**: La sesión activa se guarda cifrada con Windows DPAPI en `%APPDATA%\NexusLAN\session.json` para reconexión automática.

2. **Modo LAN Gaming Zero-Config (Minecraft Java/Bedrock, Left 4 Dead 2 / Source)**
   - Subred virtual `10.8.0.0/24` con MTU optimizado (`1360`), buffers UDP de 4 MiB, ventana anti-replay RFC 6479 de 2048 paquetes y filtrado de ruido de Windows (SSDP, NetBIOS, LLMNR, mDNS, IGMP, IPv6).
   - **LAN Discovery Relay Universal**: Intercepta anuncios UDP/Multicast/Broadcast de Minecraft Java (`224.0.2.60:4445`), Minecraft Bedrock (`19132` + RakNet) y Source Engine (`27015`), los retransmite cifrados por el túnel e inicia puentes TCP de baja latencia (`TCP_NODELAY`, buffers 256 KiB, `io.CopyBuffer` con `sync.Pool`).
   - **Anti-Hairpinning y Roaming Inteligente**: Sondeo paralelo de candidatos LAN y públicos (STUN/UPnP) eligiendo automáticamente la ruta de menor RTT (`LAN Directa` vs `P2P Directo`), con telemetría en vivo de **Ping**, **Jitter** y **Packet Loss (%)**.

3. **NAT Traversal Automático y Códigos `NX-...`**
   - Descubrimiento automático vía **UPnP IGD**, **STUN** (RFC 5389) y señalización cifrada AEAD (`SealOpaque`/`OpenOpaque`) sobre **MQTT 3.1.1 + TLS 1.2+ (puerto 8883)**.
   - Invitación mediante nombre de sala, código corto (`NX-SALA`) o enlace codificado `NX-...` (sin incluir contraseña por defecto).

4. **Modo Exit Node Residencial (Modo Netflix / Bypass de Ubicación)**
   - Enrutamiento IPv4 mediante rutas divididas (`0.0.0.0/1` y `128.0.0.0/1`) hacia `10.8.0.1` sin alterar el gateway físico, usando consultas nativas `iphlpapi.dll`.
   - Protección contra fugas DNS (`1.1.1.1` / `8.8.8.8`) e IPv6 (`2000::/3` bloqueado mientras está activo), más aislamiento de la LAN privada RFC1918 del Host (`NexusNAT` + Firewall).
   - Kill-Switch automático y pausa temporal de rutas ante caídas de red para permitir la recuperación.

---

## 🚀 Guía de Compilación e Instalación

### Requisitos Previos
- **Windows 10 / 11 (64-bit)**
- **Go 1.22+**: [go.dev/dl](https://go.dev/dl/) o `winget install GoLang.Go`
- **Wails CLI v2**:
  ```powershell
  go install github.com/wailsapp/wails/v2/cmd/wails@latest
  ```
- **go-winres** (metadatos PE e icono del servicio):
  ```powershell
  go install github.com/tc-hib/go-winres@latest
  ```
- **Inno Setup 6** (solo para generar el instalador `.exe`): `winget install JRSoftware.InnoSetup`

### 1. Descarga del controlador Wintun
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_wintun.ps1
```
Descarga `wintun.dll` (0.14.1 x64), valida su SHA-256 y lo copia a la raíz y a `backend\vpn\wintun.dll`.

### 2. Compilar Binarios (GUI + Servicio)
```bat
build_exe.bat
```
Genera en `build\bin\`:
- `NexusLAN.exe` (cliente GUI `asInvoker`)
- `NexusLANService.exe` (servicio Windows con metadatos PE e icono)
- `wintun.dll`

### 3. Compilar Instalador Oficial (Inno Setup)
```bat
build_installer.bat
```
Compila ambos binarios con `-tags noembedwintun` (sin DLL incrustada dentro del `.exe` para evitar falsos positivos heurísticos AV) y ejecuta `ISCC.exe` sobre `installer\NexusLAN.iss` para generar `NexusLAN_Instalador.exe` (en la raíz y en `build\bin\`).

### 4. Pruebas Automatizadas
```powershell
go test ./...
.\run_test_suite.bat
```

---

## 🎮 Instrucciones de Uso

1. Ejecuta `NexusLAN_Instalador.exe` una sola vez (instala en `C:\Program Files\NexusLAN`, registra `NexusLANService` en `LocalSystem`, configura Firewall y crea accesos directos).
2. Abre **NexusLAN** normalmente (sin aviso UAC).
3. **Host**: Selecciona **CREAR UNA SALA**, introduce tu apodo, nombre de sala y contraseña (mínimo 8 caracteres), y comparte el nombre/código `NX-...` y la clave por separado con tus amigos.
4. **Cliente**: Selecciona **UNIRSE A UNA SALA**, ingresa el nombre de sala o código `NX-...`, la contraseña y decide si activar el **Exit Node** (déjalo desactivado para menor latencia en juegos LAN).
5. Al abrir un mundo LAN en Minecraft o partida en L4D2, aparecerá automáticamente en el **Radar LAN** y en la lista multijugador del juego.
