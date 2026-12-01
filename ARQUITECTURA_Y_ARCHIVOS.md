# Documentación Completa de NexusLAN — Arquitectura, Funcionamiento y Análisis de Archivos

Este documento reúne la explicación completa de cómo funciona **NexusLAN**, el propósito de cada componente y el análisis detallado de todos los archivos del repositorio (incluyendo su contenido, estructuras, funciones y métodos), junto con el contenido original de [README.md](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/README.md).

---

## Tabla de Contenidos

1. [Contenido Original de README.md](#1-contenido-original-de-readmemd)
2. [Cómo Funciona Todo (Arquitectura General)](#2-cómo-funciona-todo-arquitectura-general)
3. [Análisis Archivo por Archivo](#3-análisis-archivo-por-archivo)
   - [Raíz del Proyecto (Go, Wails, Scripts y Config)](#31-raíz-del-proyecto)
   - [Servicio Windows (`cmd/nexuslan-service/`)](#32-servicio-windows-cmdnexuslan-service)
   - [IPC por Named Pipe (`backend/ipc/`)](#33-ipc-por-named-pipe-backendipc)
   - [Telemetría (`backend/telemetry/`)](#34-telemetría-backendtelemetry)
   - [Motor VPN, Red, Criptografía y Relay (`backend/vpn/`)](#35-motor-vpn-red-criptografía-y-relay-backendvpn)
   - [Interfaz Gráfica (`frontend/`)](#36-interfaz-gráfica-frontend)
   - [Instalador Autónomo (`installer/`)](#37-instalador-autónomo-installer)

---

## 1. Contenido Original de README.md

> A continuación se incluye el contenido íntegro de `README.md`:

# ⚡ NexusLAN - Virtual Gaming LAN & Residential Exit-Node VPN

**NexusLAN** es una solución de red punto a punto de alto rendimiento diseñada para Windows, construida con **Golang**, **Wails v2**, el controlador de kernel **Wintun** (WireGuard) y cifrado **ChaCha20-Poly1305**.

---

## 🎯 Capacidades Principales

1. **Modo Exit Node Residencial (Modo Netflix / Bypass de Ubicación)**
   - Secuestro inverso de la tabla de ruteo (`0.0.0.0/1` y `128.0.0.0/1`) sin alterar la puerta de enlace física.
   - Todo el tráfico (TCP/UDP/DNS) sale por la conexión residencial de la PC Host.
   - Protección contra DNS Leaks forzando Cloudflare (`1.1.1.1`) en la interfaz virtual.
   - Activación automatizada de **Windows NAT** (`New-NetNat`) e IP Forwarding en el Host.

2. **Modo LAN Gaming Zero-Config (Minecraft / L4D2 / Steam)**
   - Subred virtual `10.8.0.0/24`.
   - **LAN Discovery Relay**: Sniffer UDP que intercepta anuncios Multicast (`224.0.2.60:4445`) y Broadcast (`255.255.255.255:4445`) de Minecraft y los retransmite al instante al amigo a través del túnel.
   - Puente TCP transparente automático para los puertos de mundos LAN de Minecraft.

3. **Arquitectura One-Click & Privilegios**
   - Manifiesto UAC embebido (`wails.exe.manifest`) que solicita elevación de Administrador automáticamente. *(Nota de evolución en el código actual: la GUI se compila con `asInvoker` sin UAC y delega las operaciones de red al servicio `NexusLANService` en `LocalSystem`, manteniendo `--standalone` como fallback si se ejecuta elevado).*
   - Kill-Switch con restauración instantánea de rutas al desconectar o cerrar la aplicación.

---

## 🚀 Guía de Instalación y Compilación

### Requisitos Previos
- **Windows 10 / 11 (64-bit)**
- **Go 1.22+**: [go.dev/dl](https://go.dev/dl/) o `winget install GoLang.Go`
- **Wails CLI v2**:
  ```powershell
  go install github.com/wailsapp/wails/v2/cmd/wails@latest
  ```

### 1. Descarga del controlador Wintun
Ejecuta el script automatizado incluido en la raíz del proyecto:
```powershell
powershell -ExecutionPolicy Bypass -File .\setup_wintun.ps1
```
Este script descarga la versión oficial de `wintun.dll` (x64) desde `wintun.net` y la ubica en el directorio raíz y en `build\bin\`.

### 2. Compilar el Ejecutable Final (.exe)
Dentro del directorio del proyecto, ejecuta:
```powershell
wails build -clean
```
El ejecutable final se generará en:
`build\bin\NexusLAN.exe`

> **🔥 100% Portable - Un Solo Archivo (.exe):**
> `wintun.dll` se encuentra incrustado dentro del ejecutable Go (`//go:embed`). Al abrir `NexusLAN.exe`, el programa extrae y registra automáticamente el driver Wintun en segundo plano.
> **Solo tienes que enviarle el archivo `NexusLAN.exe` a tu amigo.** No necesitas carpetas, instaladores ni archivos DLL adicionales.

---

## 🎮 Instrucciones de Uso

### PC Servidor / Host (La Casa de tu Amigo)
1. Abre `NexusLAN.exe` como Administrador.
2. Selecciona la pestaña superior: **MODO HOST (COMPARTIR RED / CASA)**.
3. El puerto por defecto es `51820` (asegúrate de que en el router del Host esté abierto el puerto UDP 51820 redirigido a su IP local si está detrás de NAT/CGNAT, o usa UPnP/Port Forwarding).
4. Haz clic en el gran botón central **CONECTAR**.
5. NexusLAN configurará automáticamente la interfaz Wintun en `10.8.0.1`, creará la regla `New-NetNat` en Windows y abrirá el Firewall.

### PC Cliente (Tu PC)
1. Abre `NexusLAN.exe` como Administrador.
2. Mantén la pestaña **MODO CLIENTE (CONECTARSE)**.
3. Introduce la IP Pública y Puerto de tu amigo (ejemplo: `186.28.12.45:51820`).
4. Selecciona el interruptor **MODO EXIT NODE (NETFLIX)** para enrutar el 100% del tráfico o desactívalo si solo deseas jugar en LAN.
5. Haz clic en **CONECTAR**.
6. Una vez en línea, la IP pública cambiará automáticamente para coincidir con la de tu amigo y cualquier mundo en LAN abierto en Minecraft aparecerá en la lista de servidores multijugador.

---

## 2. Cómo Funciona Todo (Arquitectura General)

NexusLAN funciona como una **VPN P2P de Capa 3 (IP) + Relay de Descubrimiento LAN** dividida en dos procesos desacoplados en Windows para eliminar avisos UAC diarios:

1. **GUI sin privilegios (`NexusLAN.exe`, `asInvoker`)**:
   - Construida con Wails v2 (`main.go`, `app.go`) y frontend web (`frontend/`).
   - Se comunica con el servicio privilegiado mediante **HTTP + SSE (Server-Sent Events)** sobre un **Windows Named Pipe** (`\\.\pipe\NexusLAN_IPC_v1`).
   - Guarda la sesión activa cifrada con **Windows DPAPI** en `%APPDATA%\NexusLAN\session.json` para reconexión automática estilo Tailscale.
   - Gestiona el icono en la bandeja del sistema (`tray_windows.go`) y el autoinicio en `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
   - Si se lanza con `--standalone` o elevado sin servicio activo, usa un `VPNEngine` local como fallback.

2. **Servicio Windows Privilegiado (`NexusLANService.exe`, `LocalSystem`)**:
   - Corre en segundo plano (`cmd/nexuslan-service/main.go`) con permisos de sistema para crear el adaptador **Wintun**, modificar rutas de Windows, configurar **NetNat** y reglas de Firewall.
   - Expone la API IPC (`backend/ipc/server.go`) restringida por SDDL (`PipeSDDL`) solo a `LocalSystem`, `Administrators` e `Interactive Users` (bloqueando acceso remoto).
   - Mantiene vivo el túnel aunque el usuario cierre o minimice la ventana GUI.

3. **Flujo del Motor VPN (`VPNEngine`)**:
   - **Cifrado y Autenticación (`crypto.go`)**: Deriva una clave de 32 bytes con **Argon2id** (`t=2, m=64 MiB, p=4`) usando la contraseña (mín. 8 caracteres) y la sala normalizada (`NexusLAN-v2:<room>`). Cada paquete usa **ChaCha20-Poly1305** con nonce de 12 bytes (`4B senderSalt + 8B seq`) y una ventana deslizante anti-replay de 64 paquetes por `senderSalt`.
   - **Adaptador Virtual (`wintun_adapter.go` + `embedded_wintun.go`)**: Extrae `wintun.dll` embebido (verificado por SHA-256), crea/abre el adaptador `"NexusLAN Tunnel"` con un ring buffer de 8 MiB y MTU 1420, asigna IP en `10.8.0.0/24`, perfil de red `Private`, métrica `1` y rutas auxiliares de multicast (`224.0.0.0/4`) y broadcast (`10.8.0.255`, `255.255.255.255`).
   - **NAT Traversal y Señalización (`nat_traversal.go`)**:
     - Descubre IPs LAN locales.
     - En Host, intenta abrir el puerto UDP vía **UPnP IGD**.
     - Envía peticiones **STUN** (RFC 5389) por el mismo socket UDP para descubrir la IP:puerto reflexiva pública.
     - Se conecta por **TLS 1.2+ (puerto 8883, `tcp4`)** a brokers MQTT (`broker.emqx.io`, `broker.hivemq.com`, `test.mosquitto.org`) sobre un tópico derivado por SHA-256 de `sala:contraseña`. Todos los mensajes MQTT (`announce`, `disconnect`) van cifrados con `SealOpaque`/`OpenOpaque` y validados por timestamp y `SenderID`.
   - **Switch Virtual L3 y Anti-Spoofing (`vpn_engine.go`)**:
     - El **Host** (`10.8.0.1`) asigna IPs (`10.8.0.2`..`10.8.0.254`) por `ClientID` único (evitando secuestro por nickname), valida que la IP origen de cada paquete entrante coincida con la IP asignada a ese peer, reenvía unicast/broadcast/multicast entre clientes y, si `FullExitNode` está activo, inyecta tráfico saliente a Wintun para salir por Internet vía `NexusNAT`.
     - El **Cliente** envía su tráfico de Wintun al Host. Si `FullExitNode` está activo, `routing_windows.go` añade ruta estática `/32` al Host por el gateway físico, inyecta `0.0.0.0/1` y `128.0.0.0/1` hacia `10.8.0.1`, fuerza DNS `1.1.1.1`/`8.8.8.8` y bloquea tráfico IPv6 global (`2000::/3`) para evitar fugas. Si se pierde Internet o el Host no responde, pausa temporalmente las rutas Exit Node para permitir la recuperación y aplica Kill-Switch al desconectar.
   - **LAN Discovery Relay (`minecraft_relay.go`)**:
     - Escucha anuncios de **Minecraft Java** (UDP 4445 / `224.0.2.60`), **Minecraft Bedrock** (UDP 19132 + sondeo RakNet + exención UWP `CheckNetIsolation` + detección de puerto por PID) y **Source Engine / L4D2** (UDP 27015).
     - Retransmite los mundos por el túnel (`PacketTypeDiscovery`), los re-emite localmente cada 1.5s, inyecta paquetes IPv4/UDP sintéticos en Wintun y crea puentes TCP locales en `127.0.0.1` (con puertos efímeros anti-colisión si dos amigos usan el mismo puerto) y forwarders loopback en el Host si el juego solo escucha en `127.0.0.1`.

4. **Instalador (`installer/main.go`)**:
   - Embebe `NexusLAN.exe`, `NexusLANService.exe`, `wintun.dll` e `icon.ico`.
   - Se eleva con UAC, detiene instancias previas, instala archivos en `C:\Program Files\NexusLAN`, configura reglas limpias de Firewall, registra e inicia `NexusLANService` en `LocalSystem` con acciones de recuperación automática, verifica `/v1/health` por Named Pipe, crea accesos directos, registra desinstalador (`Desinstalar.exe --uninstall`) y autoinicio `asInvoker`, y lanza `NexusLAN.exe` des-elevado vía `explorer.exe`.

---

## 3. Análisis Archivo por Archivo

### 3.1 Raíz del Proyecto

#### [README.md](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/README.md)
- **Para qué sirve**: Documentación introductoria del proyecto, capacidades, requisitos y guía de compilación/uso.
- **Qué contiene**: Secciones en Markdown sobre Exit Node, LAN Gaming, compilación con Wails y uso Host/Cliente (incluido íntegramente en la Sección 1).

#### [go.mod](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/go.mod) y [go.sum](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/go.sum)
- **Para qué sirven**: Definen el módulo Go (`nexuslan`, Go `1.26.0`) y fijan las versiones y checksums de dependencias.
- **Dependencias principales**:
  - `github.com/Microsoft/go-winio` (Named Pipes de Windows)
  - `github.com/wailsapp/wails/v2` (Framework GUI escritorio)
  - `gitlab.com/NebulousLabs/go-upnp` (Port forwarding UPnP IGD)
  - `golang.org/x/crypto` (Argon2id y ChaCha20-Poly1305)
  - `golang.org/x/sys` (Win32 APIs, Registry, Windows Services)
  - `golang.zx2c4.com/wintun` (Wrapper de `wintun.dll`)

#### [wails.json](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/wails.json)
- **Para qué sirve**: Configuración del proyecto Wails v2 (`name: "NexusLAN"`, `outputfilename: "NexusLAN"`, `frontend:dir: "frontend"`, metadatos de versión `1.0.0`).

#### [main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/main.go)
- **Para qué sirve**: Punto de entrada de `NexusLAN.exe`.
- **Qué contiene**:
  - `var assets embed.FS`: Embebe todo `frontend/`.
  - `func main()`:
    - Procesa flags CLI: `--test` / `-test` / `test`, `--test-system` / `-test-system`, `--standalone` / `-standalone`, `--autostart` / `-autostart` / `--minimized` / `--tray`.
    - Extrae `wintun.dll` (`vpn.EnsureWintunDLL()`) si es test, standalone o proceso elevado.
    - En modo `--test`, adjunta consola (`AttachConsole`) y ejecuta `vpn.RunTestSuiteWithOptions`.
    - En modo normal, crea `NewAppWithMode(isStandalone)` y arranca `wails.Run` con ventana frameless de `960x640`, `SingleInstanceLock` (`nexuslan-vpn-single-instance-lock-51820`), y bindings a `app`.

#### [app.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/app.go)
- **Para qué sirve**: Controlador principal de la GUI Wails (`App`), puente entre el frontend JS y `NexusLANService` (vía IPC) o `VPNEngine` local (en modo `--standalone`/fallback elevado).
- **Estructuras**: `LogEntry`, `ServiceStatus`, `App`.
- **Funciones y métodos**:
  - `NewApp()`, `NewAppWithMode(standalone bool)`: Inicializa cliente IPC, logs, HTTP client y escucha señales OS.
  - `isProcessElevated()`: Verifica si el token actual tiene elevación UAC.
  - `ensureFallbackEngine()`, `useFallbackEngine()`: Crea/consulta `vpn.VPNEngine` local cuando aplica.
  - `dispatchEngineEvent(eventName, data)`: Reenvía eventos a Wails (`runtime.EventsEmit`) y dispara notificaciones globo en bandeja.
  - `setServiceStatus(online, msg)`, `GetServiceStatus()`: Gestiona y expone estado de conexión con `NexusLANService`.
  - `startup(ctx)`, `shutdown(ctx)`, `listenForOSShutdown()`: Ciclo de vida de la app, `TrayManager` y autoinicio.
  - `ipcEventLoop(ctx)`, `syncLogsFromService(ctx)`, `getStatusFromService(ctx)`, `handleServiceSSEEvent(eventName, rawData)`: Mantiene conexión de salud y stream SSE con el servicio.
  - `restoreSessionIfActive()`, `NotifyFrontendReady()`: Sincroniza túnel activo en el servicio o restaura `SavedSession` cifrada con DPAPI.
  - `addLog(level, message)`, `GetLogs()`: Buffer circular de hasta 250 logs.
  - `CreateRoom(roomName, password, nickname, port)`, `JoinRoom(inviteCode, password, nickname, fullExitNode)`, `Disconnect()`: Acciones principales de sala (con validación de contraseña >= 8 caracteres y persistencia DPAPI).
  - `StartHost(...)`, `StartClient(...)`: Bindings heredados que delegan a `CreateRoom`/`JoinRoom`.
  - `GetRoomShortCode()`, `GetRoomInviteCode(port)`, `GetRoomInviteCodeWithOptions(port, includePassword)`: Obtención de códigos `NX-...`.
  - `GetStatus()`, `GetConnectedPeers()`, `GetPublicIP()`, `GetLocalHardwareInfo()`, `RunTestSuite()`: Consultas de telemetría, red, hardware y QA.
  - `MinimizeWindow()`, `MinimizeToTray()`, `ShowFromTray()`, `ToggleMaximizeWindow()`, `CloseWindow()`: Control de ventana frameless y bandeja.
  - `LaunchGameURL(uri)`: Abre URIs `minecraft://` o `steam://` con `windows.ShellExecute`.

#### [session.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/session.go)
- **Para qué sirve**: Persistencia segura de la última sesión activa (modo Tailscale) y registro de autoinicio en Windows.
- **Estructuras**: `SavedSession`, `dpapiSessionEnvelope`.
- **Funciones**:
  - `getSessionFilePath()`: Retorna `%APPDATA%\NexusLAN\session.json`.
  - `dpapiProtect(plaintext)`, `dpapiUnprotect(ciphertext)`: Cifrado/descifrado mediante `windows.CryptProtectData` / `CryptUnprotectData`.
  - `SaveSession(s)`, `saveSessionLocked(s)`: Serializa y cifra la sesión con DPAPI.
  - `LoadSession()`: Lee y descifra la sesión; migra sesiones heredadas en texto plano a DPAPI y descarta sesiones corruptas o con contraseña < 8 caracteres.
  - `ClearSession()`: Elimina `session.json` al desconectarse manualmente.
  - `SetWindowsAutostart(enable)`, `removeLegacyRunKey()`, `cleanupLegacyScheduledAutostart()`: Configura `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` con `--minimized` y limpia tareas programadas heredadas (`NexusLAN_AutoStart`).

#### [tray_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/tray_windows.go)
- **Para qué sirve**: Implementa el icono en la Bandeja del Sistema (System Tray) de Windows usando llamadas directas a `user32.dll`, `shell32.dll` y `kernel32.dll`.
- **Estructuras**: `notifyIconData`, `wndClassExW`, `point`, `msg`, `TrayManager`.
- **Funciones y métodos**:
  - `NewTrayManager(ctx, onRestore, onQuit)`: Inicia el hilo dedicado de mensajes Win32 (`messageLoopWorker`).
  - `messageLoopWorker()`: Extrae el icono del ejecutable, registra clase de ventana oculta, añade `Shell_NotifyIconW` (`NIM_ADD`) y ejecuta el bucle `GetMessageW`/`DispatchMessageW`.
  - `showContextMenu(hWnd)`: Muestra menú contextual con `"🌐 Abrir NexusLAN"` y `"🚪 Salir de NexusLAN"`.
  - `HideToTray()`, `ShowFromTray()`: Oculta/restaura la ventana Wails y muestra globo informativo la primera vez.
  - `showBalloonLocked(title, message, flags)`, `ShowNotification(title, message, level)`: Muestra notificaciones globo cuando la ventana está oculta.
  - `Destroy()`: Elimina el icono (`NIM_DELETE`) y cierra la ventana de mensajes (`WM_CLOSE`).

#### [manifest_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/manifest_test.go)
- **Para qué sirve**: Test unitario que verifica que `build/windows/wails.exe.manifest` use `level="asInvoker"` y no `requireAdministrator`.
- **Función**: `TestGUIManifestIsAsInvoker`.

#### [session_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/session_test.go)
- **Para qué sirve**: Test unitario de `SaveSession`, `LoadSession` y `ClearSession`.
- **Función**: `TestDPAPISessionRoundTripAndLegacyMigration` (prueba cifrado DPAPI, migración de texto plano, borrado y limpieza silenciosa de contraseñas débiles).

#### Scripts de Construcción y Utilidades en Raíz
- **[build_exe.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/build_exe.bat)**: Compila `NexusLAN.exe` (`wails build -clean`), copia `wintun.dll` a `build\bin\` y compila `NexusLANService.exe` (`.\cmd\nexuslan-service`).
- **[build_installer.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/build_installer.bat)**: Compila GUI + `NexusLANService.exe`, copia binarios e icono a `installer\embedded\`, genera recursos UAC/icono con `go-winres` y compila `NexusLAN_Instalador.exe`.
- **[run_dev.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/run_dev.bat)**: Verifica Go/Wails y ejecuta `wails dev`.
- **[run_test_suite.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/run_test_suite.bat)**: Ejecuta la suite QA (`go run . --test`).
- **[setup_wintun.ps1](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/setup_wintun.ps1)**: Descarga `wintun-0.14.1.zip`, valida SHA-256 (`E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE`) y copia `wintun.dll` a la raíz y a `backend\vpn\wintun.dll`.
- **Binarios en raíz y `backend/vpn/`**: `wintun.dll` y `backend/vpn/wintun.dll` son copias de la DLL oficial x64 de Wintun (la segunda se embebe vía `//go:embed`).

---

### 3.2 Servicio Windows (`cmd/nexuslan-service/`)

#### [main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/cmd/nexuslan-service/main.go)
- **Para qué sirve**: Binario `NexusLANService.exe` que corre como Servicio de Windows (`LocalSystem`) o en modo consola (`--console`), alojando el `VPNEngine` y el servidor IPC.
- **Estructuras**: `rotatingLogger` (log rotativo de hasta 5 MiB en `%ProgramData%\NexusLAN\service.log`), `nexusService`.
- **Funciones y métodos**:
  - `newRotatingLogger()`, `openFile()`, `WriteLine(level, msg)`, `Close()`: Gestión de logs en disco.
  - `newNexusService(logger)`: Instancia `VPNEngine` conectando sus callbacks de log y eventos al servidor IPC.
  - `addLog(level, message)`, `GetLogs()`: Almacena últimos 250 logs y los emite por SSE (`log_entry`).
  - `waitFirewallReady()`: Espera hasta 10s a que termine la limpieza asíncrona de reglas de firewall al arrancar.
  - `GetStatus()`, `CreateRoom(req)`, `JoinRoom(req)`, `Disconnect()`, `GetConnectedPeers()`, `GetLocalHardwareInfo()`, `GetPublicIP()`, `GetInviteCodes(port, includePassword)`: Implementan la interfaz `ipc.Backend`.
  - `initRuntime()`, `shutdownRuntime()`: Prepara `wintun.dll`, limpia reglas de firewall con `vpn.EnsureCleanFirewallState`, inicia `ipc.Server` y detiene limpiamente el motor al cerrar.
  - `Execute(args, r, changes)`: Implementa `svc.Handler` para el Service Control Manager (SCM) de Windows.
  - `isProcessElevated()`, `main()`: Detecta si corre como servicio SCM o consola y arranca el ciclo correspondiente.

---

### 3.3 IPC por Named Pipe (`backend/ipc/`)

#### [types.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/types.go)
- **Para qué sirve**: Constantes y DTOs JSON compartidos entre cliente y servidor IPC.
- **Constantes**: `PipePath` (`\\.\pipe\NexusLAN_IPC_v1`), `PipeSDDL` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`), `ServiceVersion` (`"2.0.0"`).
- **Tipos**: `LogEntry`, `HealthResponse`, `StatusResponse`, `CreateRoomRequest`, `JoinRoomRequest`, `RoomActionResponse`, `InviteResponse`, `PublicIPResponse`, `SSEEvent`.

#### [client.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/client.go)
- **Para qué sirve**: Cliente HTTP + SSE que transporta peticiones sobre el Named Pipe usando `winio.DialPipeContext`.
- **Métodos de `Client`**:
  - `NewClient()`, `NewClientWithPipe(pipePath)`
  - `Health(ctx)` (`GET /v1/health`)
  - `GetStatus(ctx)` (`GET /v1/status`)
  - `CreateRoom(ctx, req)` (`POST /v1/room/create`)
  - `JoinRoom(ctx, req)` (`POST /v1/room/join`)
  - `Disconnect(ctx)` (`POST /v1/disconnect`)
  - `GetConnectedPeers(ctx)` (`GET /v1/peers`)
  - `GetLogs(ctx)` (`GET /v1/logs`)
  - `GetLocalHardwareInfo(ctx)` (`GET /v1/hardware`)
  - `GetPublicIP(ctx)` (`GET /v1/public-ip`)
  - `GetInviteCodes(ctx, port, includePassword)` (`GET /v1/invite`)
  - `StreamEvents(ctx, onEvent)` (`GET /v1/events`, lector SSE con soporte de keepalive)
  - `doJSON(ctx, method, path, reqBody, out)`: Helper interno HTTP/JSON.

#### [server.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/server.go)
- **Para qué sirve**: Servidor HTTP + SSE sobre Named Pipe con SDDL restringido.
- **Interfaz**: `Backend` (superficie estricta de operaciones VPN/LAN sin ejecución arbitraria de comandos ni I/O).
- **Métodos de `Server`**:
  - `NewServer(backend, elevated)`, `NewServerWithPipe(pipePath, sddl, backend, elevated)`
  - `Start()`, `Close()`
  - `EmitEvent(eventName, payload)`: Envía eventos JSON no bloqueantes a todos los clientes SSE suscritos.
  - Handlers HTTP: `handleHealth`, `handleStatus`, `handleCreateRoom`, `handleJoinRoom` (re-parsea `InviteCode` y valida contraseña), `handleDisconnect`, `handlePeers`, `handleLogs`, `handleHardware`, `handlePublicIP`, `handleInvite`, `handleEvents` (con ticker keepalive de 15s).
  - `writeJSON(w, statusCode, v)`.

#### [ipc_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/ipc_test.go)
- **Para qué sirve**: Pruebas de integración del Named Pipe IPC y streaming SSE con un `stubBackend`.
- **Función**: `TestNamedPipeRoundTripAndSSE`.

---

### 3.4 Telemetría (`backend/telemetry/`)

#### [bandwidth.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/telemetry/bandwidth.go)
- **Para qué sirve**: Mide en tiempo real el tráfico de entrada y salida en Bytes/s, KB/s y MB/s usando contadores atómicos.
- **Estructuras**: `BandwidthTracker`, `BandwidthStats`.
- **Métodos**: `NewBandwidthTracker()`, `AddBytesIn(n)`, `AddBytesOut(n)`, `UpdateTick()`, `GetStats()`, `Reset()`.

#### [bandwidth_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/telemetry/bandwidth_test.go)
- **Para qué sirve**: Prueba concurrencia y ausencia de condiciones de carrera/valores negativos en `BandwidthTracker`.
- **Función**: `TestBandwidthTrackerConcurrency`.

---

### 3.5 Motor VPN, Red, Criptografía y Relay (`backend/vpn/`)

#### [crypto.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/crypto.go)
- **Para qué sirve**: Cifrado autenticado del túnel UDP y de la señalización MQTT, derivación de clave y protección anti-replay.
- **Constantes**: Tipos de paquete (`PacketTypeData` `0x01`, `PacketTypePing` `0x02`, `PacketTypePong` `0x03`, `PacketTypeDiscovery` `0x04`, `PacketTypeHandshake` `0x05`, `PacketTypeHandshakeAck` `0x06`, `PacketTypePeerList` `0x07`, `PacketTypeDisconnect` `0x08`), `MinPasswordLength = 8`, `HeaderSize = 13`, `maxTrackedReplayPeers = 1024`.
- **Estructuras y métodos**:
  - `ReplayWindow`: `CheckAndAccept(seq)`, `Reset()` (ventana deslizante de 64 paquetes por bitmap).
  - `CryptoEngine`:
    - `NewCryptoEngine(roomName, password)`: Deriva clave con `argon2.IDKey` y genera `senderSalt` aleatorio de 4 bytes.
    - `SenderSalt()`, `ResetReplayWindow(senderSalt)`, `getOrCreateWindow(senderSalt)` (con evicción LRU).
    - `EncryptPacket(packetType, plaintext)`, `DecryptPacket(wirePacket)`, `DecryptPacketWithSalt(wirePacket)`.
    - `SealOpaque(plaintext)`, `OpenOpaque(sealed)`: Cifrado con nonce aleatorio de 96 bits y AAD `"NexusLAN-Signaling-v2"` para MQTT.

#### [crypto_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/crypto_test.go)
- **Para qué sirve**: Tests unitarios de validación de contraseña, salt por sala, ventana anti-replay, aislamiento por peer y `SealOpaque`/`OpenOpaque`.
- **Funciones**: `TestNewCryptoEnginePasswordValidation`, `TestCryptoEngineRoomSaltAndWrongPassword`, `TestReplayWindowSlidingBehavior`, `TestCryptoEnginePerPeerReplayIsolation`, `TestSealAndOpenOpaque`.

#### [embedded_wintun.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/embedded_wintun.go)
- **Para qué sirve**: Embebe `wintun.dll` (`//go:embed wintun.dll`) y lo extrae verificando su SHA-256 en el directorio del ejecutable, `%ProgramData%\NexusLAN\` o `%LOCALAPPDATA%\NexusLAN\`, configurando `SetDllDirectoryW`.
- **Funciones**: `SetDllDirectory(dir)`, `EnsureWintunDLL()`, `writeDLLIfMissingOrMismatch(path, data, expectedHash)`.

#### [wintun_adapter.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/wintun_adapter.go)
- **Para qué sirve**: Administra la interfaz de red virtual Wintun en Windows (`"NexusLAN Tunnel"`).
- **Constantes**: `AdapterName`, `TunnelType`, `RingCapacity = 8 MiB`, `DefaultMTU = 1420`.
- **Estructura**: `WintunDevice`.
- **Funciones y métodos**:
  - `CreateOrOpenWintunAdapter()`: Abre o crea el adaptador con GUID determinístico e inicia la sesión Wintun.
  - `ConfigureIP(ipAddress, subnetMask)`: Configura IP estática con `netsh`, MTU 1420, perfil privado y rutas multicast/broadcast (`224.0.0.0/4`, `10.8.0.255`, `255.255.255.255`).
  - `deleteTunnelAuxRoutes(ipAddress)`: Elimina rutas auxiliares.
  - `SetNetworkCategoryPrivate()`: Cambia categoría a `Private`, métrica `1` y crea reglas `NexusLAN_Allow_Inbound` / `NexusLAN_Allow_Outbound`.
  - `SetDNSConfig()`: Configura DNS `1.1.1.1` y `8.8.8.8` en la interfaz virtual.
  - `Close()`: Limpia rutas auxiliares, reglas de firewall y cierra sesión/adaptador.

#### [routing_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/routing_windows.go)
- **Para qué sirve**: Gestiona tablas de ruteo de Windows, NAT en Host, IP forwarding, bloqueo de fugas IPv6 y limpieza de firewall.
- **Estructuras**: `WindowsRoutingManager`, `PhysicalRouteDetails`.
- **Métodos y funciones**:
  - `NewWindowsRoutingManager()`
  - `GetPhysicalRouteDetails()`, `DetectPhysicalGateway()`: Detecta el gateway físico con menor métrica ignorando adaptadores virtuales (PowerShell `Get-NetRoute` + fallback `route print`).
  - `SetupClientRouting(remoteServerIP, fullExitNode)`: Añade ruta `/32` al Host y, si `fullExitNode` es true, inyecta `0.0.0.0/1` y `128.0.0.0/1` hacia `10.8.0.1` con rollback atómico y bloqueo de salida IPv6 `2000::/3` (`NexusLAN_Block_IPv6_Leak`).
  - `RestoreOriginalRoutes()`: Elimina rutas inyectadas y regla IPv6 (Kill-Switch).
  - `SetupHostNAT(listenPort)`, `CleanupHostNAT()`: Habilita IPv4 forwarding en Wintun y la interfaz física, crea `NexusNAT` (`New-NetNat` para `10.8.0.0/24`), abre UDP `listenPort` y bloquea acceso de clientes VPN a redes privadas RFC1918 del Host (`NexusLAN_Isolate_Host_LAN`).
  - `EnsureCleanFirewallState(serviceExePath, guiExePath)`: Elimina reglas `NexusLAN*` duplicadas/huérfanas y recrea las reglas base limpias.

#### [invite.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/invite.go)
- **Para qué sirve**: Parsea códigos de invitación (`NX-...` Base64 JSON o IP), códigos cortos (`NX-SALA#clave`), IPs crudas o nombres de sala.
- **Estructura**: `DecodedInviteInfo`.
- **Funciones**: `ParseInviteCode(code)`, `LooksLikeIP(s)`.

#### [hardware_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/hardware_windows.go)
- **Para qué sirve**: Recopila especificaciones locales de hardware (CPU, núcleos/hilos, RAM, GPU, OS, Laptop/Desktop) vía Registro de Windows y `kernel32.dll` (sin procesos externos), más IP pública y GeoIP (`ipwho.is` / `ipapi.co` / `ipify`).
- **Estructura**: `HardwareInfo` (y structs Win32 internos `memoryStatusEx`, `systemPowerStatus`, `systemLogicalProcessorInfo`).
- **Funciones**: `GetLocalHardwareInfo()`, `ResolveIPLocation(ip)`, `fetchLocalGeoIP()`, `getCPUCoresInfo()`, `countryCodeToFlag(code)`.

#### [nat_traversal.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/nat_traversal.go)
- **Para qué sirve**: Coordina UPnP, STUN y señalización MQTT sobre TLS para descubrir endpoints y perforar NAT (Hole Punching).
- **Constantes**: `StunServer1/2`, `MqttBroker1/2/3`, `maxMqttPacketSize`, `signalingMaxSkewSec = 120`, `hostRetainedMaxSkewSec = 600`.
- **Estructuras**: `EndpointCandidate`, `SignalingMessage`, `NATCoordinator`.
- **Métodos y funciones**:
  - `NewNATCoordinator(...)`, `SetCrypto`, `SetOnHostClosed`, `SetOnSignalingStatus`, `Start(udpConn)`, `Stop()`, `ForceRecover()`.
  - `setupUPnP()`: Descubre router IGD y reenvía `localUDPPort`.
  - `TriggerSTUNQuery()`, `HandleSTUNResponse(buf)`, `parseSTUNResponse(buf)`: Cliente/parser STUN RFC 5389 con validación de Transaction ID y padding de 4 bytes.
  - `GetCandidates()`, `detectLANAddresses(port)`, `fetchHTTPPublicIP()`.
  - `connectAndListenSignaling()`, `publishPresence()`, `processSignalingPayload(payload)`, `readMqttLoop(conn, reader)`: Implementación propia de cliente MQTT 3.1.1 sobre TLS (`tcp4:8883`) con mensajes cifrados con `CryptoEngine.SealOpaque`/`OpenOpaque`, protección contra mensajes viejos/propios y pinneado de `SenderID` del Host.
  - Helpers de wire MQTT: `readMqttPacket`, `decodeRemainingLength`, `parseMqttPublishBody`, `sendMqttConnect`, `sendMqttSubscribe`, `sendMqttPublish`, `sendMqttPing`, `encodeRemainingLength`.

#### [nat_traversal_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/nat_traversal_test.go)
- **Para qué sirve**: Tests unitarios de framing MQTT fragmentado/coalescido, cifrado/autenticación de señalización y parser STUN.
- **Funciones**: `TestMqttFraming_CoalescedAndFragmentedPackets`, `TestNATSignalingEncryptionAndAuth`, `TestSTUNParserPaddingAndTransactionID`.

#### [minecraft_relay.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/minecraft_relay.go)
- **Para qué sirve**: Sniffer, relay y proxy TCP universal para descubrimiento de partidas LAN (Minecraft Java, Minecraft Bedrock y Source Engine / L4D2).
- **Estructuras**: `LANGameEvent`, `LANDiscoveryMessage`, `LANDiscoveryRelay`, `localGameSession`, `tcpBridgeSession`, `remoteGameSession`.
- **Métodos y funciones clave**:
  - `NewLANDiscoveryRelay(...)`, setters (`SetLocalIP`, `SetLocalNickname`, `SetPeerIP`, `SetWintunInjector`, `SetOnGameExpired`, `SetLogFunc`), `Start()`, `Stop()`.
  - **Sniffers**: `sniffMinecraftJava()` / `readMinecraftJavaLoop()`, `sniffMinecraftBedrock()` / `readMinecraftBedrockLoop()` / `probeBedrockTarget()` / `findBedrockProcessPort()` / `findBedrockPIDs()` (Toolhelp32), `sniffSourceGames()`.
  - **Gestión de juegos locales**: `handleLocalGameDetected(...)`, `monitorLocalGames()`, `expireLocalGame(sess)` (notifica `"closed"` al túnel cuando un mundo se cierra).
  - **Recepción y re-emisión remota**: `HandleInboundDiscovery(payload)` (con validación estricta de subred `10.8.0.1..254` y puerto `1..65535` anti-SSRF), `runGameBroadcastLoop`, `dispatchSingleBroadcast`, `broadcastLocallyJava`, `broadcastLocallyBedrock`, `broadcastLocallySource`, `buildIPv4UDPPacket`.
  - **Puentes TCP**: `ensureHostLoopbackForwarder` (expone juegos que solo escuchan en `127.0.0.1`), `ensureRemoteTCPBridge` (proxy en `127.0.0.1` con fallback a puerto efímero para evitar colisiones entre peers), `ensureTCPBridge`, `serveTCPBridge`, `closeTCPBridge`, `closeRemoteTCPBridge`.

#### [minecraft_relay_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/minecraft_relay_test.go)
- **Para qué sirve**: Tests unitarios de seguridad (anti-SSRF), colisión de puertos entre dos hosts y expiración TTL de payloads recientes.
- **Funciones**: `TestRelayRejectsInvalidSubnetAndPorts`, `TestRelaySamePortCollisionAcrossTwoHosts`, `TestRelayRecentPayloadsTTLExpiration`.

#### [vpn_engine.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/vpn_engine.go)
- **Para qué sirve**: Núcleo central del túnel VPN (`VPNEngine`) que orquesta Wintun, criptografía, ruteo, NAT, relay LAN, multi-peer switching, heartbeats y recuperación automática ante cortes de red.
- **Estructuras**: `EngineRole`, `HandshakeMessage`, `ConnectedPeer`, `NetworkStatusEvent`, `DisconnectEvent`, `PeerSession`, `Config`, `RoomInvitePayload`, `VPNEngine`, `TelemetryData`.
- **Métodos principales**:
  - `NewVPNEngine(logFunc, eventFunc)`
  - `Start(cfg)`: Inicializa crypto, Wintun, socket UDP, NAT/rutas según rol, `NATCoordinator`, `LANDiscoveryRelay` y lanza los workers.
  - `Stop()`: Envía `PacketTypeDisconnect`, detiene señalización y relay, restaura rutas/NAT, cierra UDP y Wintun, y resetea telemetría.
  - **Workers**: `wintunToUDPWorker()`, `udpToWintunWorker()`, `hostMaintenanceWorker()`, `clientPingWorker()`, `telemetryTickWorker()`.
  - **Gestión de Peers y Seguridad**: `assignOrUpdateClient(...)`, `validatePeerSourceIP(...)` (anti-spoofing), `trackPeerSenderSalt(...)`, `updatePeerLastSeen(...)`, `GetConnectedPeers()`, `broadcastPeerList()`, `notifyPeersUpdate()`, `notifyClientPeers(...)`.
  - **Envío y Descubrimiento**: `handlePeerEndpointsDiscovered(...)`, `sendClientHandshake()`, `broadcastRaw(...)`, `broadcastRawExcept(...)`, `broadcastTunnelPacket(...)`, `sendDirect(...)`, `writePacketToWintun(...)`.
  - **Salud de Red y Telemetría**: `hasLocalInternet()`, `recordUDPWrite(err)`, `emitNetworkStatus(...)`, `markHostConnectionHealthy()`, `GetStats()`, `GetState()`, `GetInviteCode(...)`, `GetShortInviteCode()`.

#### [vpn_engine_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/vpn_engine_test.go) y [resilience_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/resilience_test.go)
- **Para qué sirven**: Pruebas unitarias de asignación de IPs sin hijacking por nickname, pool lleno/wrap-around, anti-spoofing, reseteo de ventana replay en reconexión, errores de socket, puentes de relay, transiciones de señalización y cierre instantáneo de mundos.

#### [test_suite.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/test_suite.go)
- **Para qué sirve**: Suite de auditoría y QA ejecutable desde la app o CLI (`--test` modo seguro, `--test-system` modo real con mutación de sistema).
- **Estructuras**: `TestResult`, `TestSuiteSummary`.
- **Funciones**:
  - `RunTestSuite(log)`, `RunTestSuiteWithOptions(log, includeSystem)`
  - 5 pruebas integradas: `testWintunInterfaceCreation`, `testMinecraftMockUDPAnnouncement`, `testWindowsRoutingAudit`, `testKillSwitchRestoration`, `testTwoUserEndToEndConnectivity` (simulación de 1 Host + 3 Clientes).

---

### 3.6 Interfaz Gráfica (`frontend/`)

#### [index.html](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/index.html)
- **Para qué sirve**: Estructura DOM de la aplicación de escritorio (960x640, tema oscuro cyberpunk).
- **Qué contiene**:
  - Barra de título personalizada arrastrable con botones de consola, bandeja, minimizar y cerrar.
  - Banner de estado del servicio (`serviceStatusBanner`).
  - **Vista 1 (`viewWelcome`)**: Selección entre *Crear una Sala* (`HOST`) o *Unirse a una Sala* (`CLIENT`).
  - **Vista 2 (`viewConfig`)**: Formulario de apodo, sala/código, contraseña (mín. 8 chars) e interruptor de Exit Node.
  - **Vista 3 (`viewActiveRoom`)**: Dashboard con estado de sala, overlay de progreso de conexión, banner de invitación (`hostInviteBanner`), radar multi-mundo LAN (`lanGamesContainer`), lista de amigos (`playersListContainer`) y panel de telemetría (Ping, IP virtual, descarga, subida, IP pública).
  - Modales: Advertencia de Exit Node (`modalExitNodeBackdrop`), Desconexión/Error (`modalDisconnectBackdrop`) y Especificaciones de Hardware (`hwModalBackdrop`).
  - Consola técnica deslizable (`cyberTerminalDrawer`).

#### [app.js](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/app.js)
- **Para qué sirve**: Controlador de estado de la UI, comunicación con bindings Go de Wails (`window.go.main.App.*`) y suscripción a eventos en tiempo real (`window.runtime.EventsOn`).
- **Funciones principales**:
  - Inicialización y sincronización: `pullInitialSessionState()`, `onServiceStatus()`, `onSessionRestored()`, `disableZoomControls()`, `setupNavigationEvents()`.
  - Flujo de conexión: `selectRole()`, `showScreen()`, `showFormError()`, `clearFormErrors()`, `handleStartConnection()`, `handleDisconnect()`, `startConnectingProgress()`, `finishConnectingProgress()`, `hideConnectingProgress()`.
  - Estado de red y modales: `onStateChange()`, `onNetworkStatus()`, `resetNetworkBanner()`, `onHostDisconnected()`, `onEngineError()`, `openDisconnectModal()`, `closeDisconnectModal()`.
  - Peers y telemetría: `onPeersUpdate()`, `createPlayerCardElement()`, `onTelemetryUpdate()`, `fetchInitialPublicIP()`, `openHardwareModal()`, `closeHardwareModal()`.
  - Radar LAN: `onLANGameFound()`, `onLANGameExpired()`, `renderLanGames()`, `handleJoinLanGameDirectly()`, `resolveLanHostName()`, `buildLanHelpText()`, `clearAllLanGames()`, `ensureLanSweepInterval()`.
  - Consola técnica y utilidades: `toggleTerminal()`, `setTerminalOpen()`, `toggleMaximizeTerminal()`, `copyTerminalLogs()`, `clearTerminalLogs()`, `appendLogEntry()`, `loadInitialLogs()`, `copyTextToClipboard()`.

#### [style.css](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/style.css)
- **Para qué sirve**: Hoja de estilos completa (2,231 líneas) con variables de tema neón (`--neon-cyan`, `--neon-green`, `--neon-crimson`, `--neon-amber`), tipografías `Chakra Petch` y `JetBrains Mono`, cuadrícula animada, tarjetas, switches, modales, radar LAN y consola técnica.

#### [package-lock.json](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/package-lock.json) y [package.json.md5](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/package.json.md5)
- **Para qué sirven**: Metadatos mínimos del directorio `frontend` para tooling/Wails (el frontend usa HTML/CSS/JS vanilla sin dependencias npm externas).

---

### 3.7 Instalador Autónomo (`installer/`)

#### [main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/installer/main.go)
- **Para qué sirve**: Instalador y desinstalador gráfico todo-en-uno (`NexusLAN_Instalador.exe`) construido con Wails v2.
- **Qué contiene**:
  - Embebe (`//go:embed`) `NexusLAN.exe`, `NexusLANService.exe`, `wintun.dll`, `icon.ico` y `ui/`.
  - Estructura `InstallerApp`.
- **Funciones y métodos**:
  - `isRunningAsAdmin()`, `elevateSelf()`: Auto-elevación UAC al iniciar.
  - `main()`: Detecta `--uninstall` y lanza la ventana Wails de `560x440`.
  - `startup(ctx)`: Conecta eventos `request_init`, `start_install`, `start_uninstall`, `launch_and_exit`.
  - `doInstall()`: Cierra procesos previos, detiene servicio previo, limpia tareas/firewall heredados, escribe binarios en `C:\Program Files\NexusLAN` (verificando SHA-256 de `wintun.dll`), copia `Desinstalar.exe`, configura reglas de Firewall, registra e inicia `NexusLANService` en `LocalSystem` con recuperación automática, verifica `/v1/health` por Named Pipe, crea accesos directos, registra entrada en Agregar o quitar programas y autoinicio en `HKCU\...\Run`.
  - `doUninstall()`: Cierra app, detiene y elimina `NexusLANService`, borra reglas de firewall, accesos directos, registro, carpetas de datos (`APPDATA`, `LOCALAPPDATA`, `ProgramData`, `TEMP`) y programa la eliminación de la carpeta de instalación.
  - Helpers: `writeVerifiedFile`, `waitForFilesUnlocked`, `stopExistingService`, `installAndStartService`, `waitForServiceHealth`, `uninstallService`, `cleanupAppDirectories`, `killExisting`, `configureFirewall`, `removeFirewallRules`, `createShortcuts`, `removeShortcuts`, `registerUninstall`, `registerAutostart`, `unregisterAutostart`, `unregisterUninstall`, `launchAppDeElevated` (lanza `NexusLAN.exe` vía `explorer.exe` sin token elevado).

#### [ui/index.html](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/installer/ui/index.html)
- **Para qué sirve**: Interfaz HTML/CSS/JS embebida del asistente de instalación/desinstalación (pasos: Bienvenida, Progreso, Completado y Desinstalación) comunicada con `installer/main.go` mediante `window.runtime.EventsOn`/`EventsEmit`.

#### Recursos binarios en `installer/`
- `installer/embedded/`: `NexusLAN.exe`, `NexusLANService.exe`, `wintun.dll`, `icon.ico` (binarios empaquetados dentro del instalador).
- `installer/rsrc_windows_amd64.syso` y `installer/rsrc_windows_386.syso`: Recursos Win32 generados por `go-winres` (icono y manifiesto UAC de Administrador para el instalador).
- `installer/NexusLAN_Instalador.exe`: Ejecutable compilado del instalador.
