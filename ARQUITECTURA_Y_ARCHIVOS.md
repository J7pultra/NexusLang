# NexusLAN — Auditoría de Arquitectura y Mapa Completo del Proyecto

> **Documento de referencia técnica optimizado para lectura rápida por humanos e IA.**
> - **Repositorio oficial:** `https://github.com/J7pultra/NexusLang`
> - **Stack:** Go 1.24 + Wails v2 (WebView2) + HTML/CSS/Vanilla JS + Wintun (Layer 3 NDIS) + Inno Setup 6
> - **Plataforma objetivo:** Windows 10/11 x64 (`windows/amd64`)
> - **Versión base auditada:** `2.0.0`

---

## 1. Resumen Arquitectónico e Invariantes Críticas

NexusLAN es una VPN P2P Layer 3 sin servidores centrales de datos diseñada para partidas LAN multijugador (Minecraft Java, Minecraft Bedrock, Valve Source/L4D2) y modo *Exit Node* residencial (túnel completo).

### Invariantes que NO deben romperse
1. **Separación de privilegios (Dual-Process):**
   - `NexusLAN.exe` (GUI Wails): manifiesto `asInvoker` (sin UAC). Nunca manipula Wintun, firewall ni rutas del sistema salvo en fallback explícito `--standalone`.
   - `NexusLANService.exe` (Windows Service `LocalSystem`): posee los privilegios para crear `NexusLAN Tunnel` (Wintun), configurar rutas/NAT/firewall y ejecutar `VPNEngine`.
   - La comunicación entre ambos ocurre **exclusivamente** por Named Pipe local `\\.\pipe\NexusLAN-IPC-v1` protegido con SDDL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)` — solo `SYSTEM`, `Administrators` e `Interactive Users`).
2. **Seguridad del túnel y persistencia:**
   - Cifrado autenticado **ChaCha20-Poly1305** con derivación **Argon2id** (`MinPasswordLength = 8`, salt por sala) y ventana deslizante anti-replay **RFC 6479 de 2048 paquetes** (`[32]uint64`) aislada por `senderSalt`.
   - Credenciales de sesión guardadas localmente en `%APPDATA%\NexusLAN\session.json` cifradas con **Windows DPAPI** (`CryptProtectData` por usuario).
   - El servicio `NexusLANService` **nunca** descarga ni ejecuta binarios remotos; el auto-updater vive en `app.go` (proceso GUI), restringe URLs y redirecciones a dominios oficiales de GitHub, exige verificación **SHA-256** contra `SHA256SUMS.txt` y lanza el instalador con `ShellExecuteW("runas")`.
3. **Aislamiento del Relay LAN (cero broadcast storms):**
   - El sniffer de Minecraft Java **nunca** enlaza `0.0.0.0:4445`, `127.0.0.1:4445` ni `[::1]:4445`; solo escucha en IPs IPv4 no-loopback activas (`SO_REUSEADDR`) y en tráfico saliente Wintun (`InspectOutboundWintunPacket`).
   - Los mundos remotos **nunca** se re-emiten a interfaces físicas Wi-Fi/Ethernet ni a `255.255.255.255`: se entregan solo a loopback (`127.0.0.1` / `[::1]`) e inyección sintética en Wintun (`SrcIP = IP virtual real del peer remoto`, `DstIP = 224.0.2.60`, `TTL = 1`).
   - Todo puerto TCP anunciado localmente se valida con `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_LISTENER`, IPv4+IPv6) descartando puertos sin listener real o cuyo dueño sea `os.Getpid()`.
   - El Host tiene autoridad absoluta sobre `PacketTypeDiscovery` (sobrescribe `HostIP` y `HostNickname` con la sesión autenticada) y aplica *circuit breaker* de máximo **4 mundos activos por peer**.

---

## 2. Diagrama de Arquitectura

```mermaid
flowchart TB
  subgraph UserSession["Sesión de Usuario (asInvoker - sin UAC)"]
    UI["frontend/ (index.html, app.js, style.css)\nWebView2 + Wails Runtime"]
    App["NexusLAN.exe (main.go, app.go, session.go, tray_windows.go)"]
    Updater["backend/updater/updater.go\nGitHub Releases + SHA256SUMS.txt"]
    IPCClient["backend/ipc/client.go\nHTTP + SSE sobre Named Pipe"]
    UI <-->|"Wails Bindings / Events"| App
    App --> Updater
    App --> IPCClient
  end

  subgraph SystemSession["Servicio Windows (LocalSystem)"]
    Svc["NexusLANService.exe (cmd/nexuslan-service/main.go)"]
    IPCServer["backend/ipc/server.go\n\\\\.\\pipe\\NexusLAN-IPC-v1 (SDDL)"]
    Engine["backend/vpn/vpn_engine.go\nHub Host / Cliente P2P + Telemetría"]
    Crypto["backend/vpn/crypto.go\nArgon2id + ChaCha20-Poly1305 + Replay 2048"]
    NAT["backend/vpn/nat_traversal.go\nSTUN + UPnP + MQTT TLS"]
    Relay["backend/vpn/minecraft_relay.go + tcp_table_windows.go\nJava / Bedrock / Source Relay + TCP Bridges"]
    Wintun["backend/vpn/wintun_adapter.go + routing_windows.go\nNexusLAN Tunnel (10.8.0.0/24, MTU 1360)"]

    IPCServer <--> Svc
    Svc <--> Engine
    Engine --> Crypto
    Engine --> NAT
    Engine --> Relay
    Engine --> Wintun
  end

  IPCClient <-->|"HTTP JSON + SSE Stream"| IPCServer
  Engine <-->|"UDP cifrado (4 MiB buf)"| Peers(("Otros nodos NexusLAN"))
  NAT <-->|"STUN / MQTT TLS"| Brokers(("STUN / Brokers MQTT"))
  Updater -->|"HTTPS (GitHub allowlist)"| GH(("GitHub Releases\nJ7pultra/NexusLang"))
```

---

## 3. Estructura de Directorios

```text
NEXUSLANG/
├── main.go                          # Punto de entrada GUI Wails + flags (--test, --test-system, --standalone)
├── app.go                           # Controlador Wails (bindings JS<->Go, cliente IPC, auto-updater, bandeja)
├── session.go / session_test.go     # Persistencia DPAPI de sesión y autostart HKCU
├── tray_windows.go                  # Icono de bandeja Win32 nativo y notificaciones balloon
├── manifest_test.go                 # Test de regresión: verifica manifiesto asInvoker en GUI
├── wails.json                       # Configuración de proyecto Wails v2
├── go.mod / go.sum                  # Dependencias Go
├── wintun.dll                       # Driver Wintun x64 (verificado por SHA-256)
├── .gitignore                       # Exclusión de binarios compilados, instaladores y temporales
├── README.md                        # Documentación general de usuario
├── ARQUITECTURA_Y_ARCHIVOS.md       # Este documento de auditoría
│
├── backend/
│   ├── ipc/                         # Transporte HTTP+SSE sobre Named Pipe con SDDL
│   │   ├── types.go                 # Contratos JSON compartidos GUI <-> Servicio
│   │   ├── server.go                # Servidor HTTP/SSE sobre winio Named Pipe
│   │   ├── client.go                # Cliente HTTP/SSE sobre Named Pipe
│   │   └── ipc_test.go              # Pruebas de integración round-trip + SSE
│   ├── telemetry/                   # Medición atómica de ancho de banda
│   │   ├── bandwidth.go             # BandwidthTracker (bytes in/out, KB/s, MB/s)
│   │   └── bandwidth_test.go        # Prueba de concurrencia
│   ├── updater/                     # Auto-actualizador estilo Discord desde GitHub Releases
│   │   ├── updater.go               # SemVer, GitHub API, allowlist, SHA-256, ShellExecute runas
│   │   └── updater_test.go          # Pruebas unitarias + httptest round-trip y rechazo de hash inválido
│   └── vpn/                         # Núcleo VPN Layer 3, NAT traversal y LAN Relay
│       ├── vpn_engine.go            # Motor central Host/Client, workers zero-alloc, telemetría y peer sync
│       ├── crypto.go                # Argon2id + ChaCha20-Poly1305 + ventana anti-replay RFC 6479 (2048)
│       ├── minecraft_relay.go       # Descubrimiento LAN multi-juego, puentes TCP y paquetes sintéticos Wintun
│       ├── tcp_table_windows.go     # Consulta nativa iphlpapi.dll GetExtendedTcpTable (PID por puerto TCP)
│       ├── nat_traversal.go         # STUN, UPnP IGD y señalización MQTT sobre TLS cifrada
│       ├── wintun_adapter.go        # Gestión del adaptador NDIS 'NexusLAN Tunnel' (MTU 1360)
│       ├── routing_windows.go       # Rutas Windows, Gateway físico, Host NAT, IPv6 leak block y Firewall
│       ├── embedded_wintun*.go      # Carga y verificación SHA-256 de wintun.dll (embed / noembedwintun)
│       ├── hardware_windows.go      # Diagnóstico de hardware (CPU/RAM/GPU/OS) y GeoIP
│       ├── invite.go                # Codificador/decodificador de códigos NX-...
│       ├── timer_windows.go         # Resolución de timer Windows 1 ms (winmm timeBeginPeriod)
│       ├── test_suite.go            # Suite QA interactiva (--test / --test-system)
│       └── *_test.go                # Suites unitarias y de integración (incluye test real de 4 nodos)
│
├── cmd/nexuslan-service/
│   ├── main.go                      # Servicio Windows SCM (LocalSystem) + rotatingLogger + IPC Server
│   └── winres/                      # Recursos PE (VersionInfo + icono) del servicio
│
├── frontend/
│   ├── index.html                   # UI SPA: Welcome, Config, ActiveRoom, Drawer consola, Modales (incl. Updater)
│   ├── app.js                       # Lógica cliente, bindings Wails, radar LAN, telemetría y modal de updates
│   ├── style.css                    # Estilos Cyberpunk Dark + animaciones y modales
│   └── wailsjs/                     # Bindings TypeScript/JS autogenerados por Wails
│
├── installer/
│   ├── NexusLAN.iss                 # Script oficial Inno Setup 6 (GUI asInvoker + Servicio + /VERYSILENT)
│   ├── main.go / ui/ / embedded/    # Instalador Go legado (reemplazado por Inno Setup para evitar falsos AV)
│
├── build/                           # Recursos de compilación Wails (iconos, info.json, wails.exe.manifest)
├── winres/                          # Recursos PE de NexusLAN.exe (go-winres)
├── scripts/
│   └── publish_release.ps1          # Automatización de bump de versión, tests, build, git tag y GitHub Release
├── build_exe.bat                    # Compila NexusLAN.exe + NexusLANService.exe en build\bin\
├── build_installer.bat              # Compila binarios + Inno Setup + genera SHA256SUMS.txt
├── publicar_actualizacion.bat       # Lanzador 1-clic de scripts\publish_release.ps1
├── run_dev.bat                      # Modo desarrollo (wails dev)
├── run_test_suite.bat               # Ejecuta go run . --test
└── setup_wintun.ps1                 # Descarga oficial de wintun.dll
```

---

## 4. Protocolo de Red, Criptografía y Telemetría

### 4.1 Formato de Paquete UDP Cifrado (`backend/vpn/crypto.go`)
- **Overhead total:** `HeaderSize (13 B)` + `Poly1305 Tag (16 B)` = `29 B` de cifrado (+ `28 B` IPv4/UDP = `57 B` totales; con `DefaultMTU = 1360` se evita fragmentación en enlaces PPPoE/internacionales).
- **Layout del frame:**
  `[PacketType (1 B)] [SenderSalt (4 B)] [SeqCounter (8 B)] [Ciphertext + Tag 16 B]`
- **Nonce ChaCha20-Poly1305 (12 B):** `[SenderSalt (4 B)] [SeqCounter (8 B)]`.
- **AAD:** los 13 bytes de cabecera (`PacketType || SenderSalt || SeqCounter`).
- **Anti-replay:** `ReplayWindow` por `SenderSalt` con mapa de bits `[32]uint64` (**2048 paquetes**, O(1) sin asignaciones).
- **Hot-path:** `EncryptPacketTo` y `DecryptPacketWithSaltTo` operan *in-place* sobre buffers preasignados por worker; sockets UDP configurados con `4 MiB` de buffer RX/TX (`tuneUDPSocket`).

### 4.2 Tipos de Paquetes (`PacketType*`)
| Código | Constante | Dirección | Propósito |
|---|---|---|---|
| `0x01` | `PacketTypeData` | Bidireccional | Paquete IPv4 Layer 3 crudo entre interfaces Wintun (`10.8.0.0/24`). El Host valida anti-spoofing de IP origen y conmuta L3 hacia destino o broadcast. |
| `0x02` | `PacketTypePing` | Cliente → Host / Probes | Heartbeat secuenciado de 12 B (`[sentNano:8][seq:4]`) o probe de candidato (`seq == 0` / `"PUNCH"`). |
| `0x03` | `PacketTypePong` | Host → Cliente | Eco exacto del payload de `PacketTypePing` para calcular RTT, Jitter, pérdida y selección anti-hairpinning. |
| `0x04` | `PacketTypeDiscovery` | Bidireccional | JSON `LANDiscoveryMessage` de mundos LAN detectados (Java, Bedrock, Source). |
| `0x05` | `PacketTypeHandshake` | Cliente → Host | JSON `HandshakeMessage` (`ClientID`, `Nickname`, `Hardware`). |
| `0x06` | `PacketTypeHandshakeAck` | Host → Cliente | Texto plano con la IP virtual asignada (`10.8.0.2`..`10.8.0.254`). |
| `0x07` | `PacketTypePeerList` | Host → Clientes | JSON `[]ConnectedPeer` ordenado por IPv4 (enviado en cada handshake, cambio y resync cada 4 s). |
| `0x08` | `PacketTypeDisconnect` | Bidireccional | Notificación de cierre limpio (`HOST_CLOSED` / `CLIENT_LEFT`). |

### 4.3 Telemetría de Pérdida de Paquetes y Selección de Ruta (`backend/vpn/vpn_engine.go`)
- **Pérdida de paquetes:** ventana deslizante de 20 pings secuenciados (`pingSeq > 0`). Solo se contabilizan pings confirmados (`acked=true`) o vencidos (`now - sentAt > 2s`); los pings en vuelo (`<= 2s`) y los probes de candidatos (`pingSeq == 0`) **nunca** suman como pérdida. Si hay pocas muestras asentadas (`total < 4` y `< 2` expiradas) y llegó un pong en los últimos `3s`, reporta `0.0%`.
- **Anti-hairpinning:** `recordCandidatePong` bonifica `-3 ms` a candidatos LAN privados frente a IPs públicas y aplica histéresis para evitar flapping.

---

## 5. Contrato IPC (Named Pipe) y Bindings Wails

### 5.1 Endpoints HTTP/SSE en `\\.\pipe\NexusLAN-IPC-v1` (`backend/ipc/server.go`)
| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/v1/health` | Estado del servicio, versión, PID, uptime y `elevated`. |
| `GET` | `/v1/status` | `StatusResponse` (`active`, `role`, `telemetry`, `roomName`, `shortCode`). |
| `POST` | `/v1/room/create` | Valida contraseña (`>= 8` chars) e inicia sala Host. |
| `POST` | `/v1/room/join` | Parsea código `NX-...`, valida contraseña y une como Cliente. |
| `POST` | `/v1/room/disconnect` | Detiene `VPNEngine` y limpia túnel/rutas. |
| `GET` | `/v1/peers` | Retorna `[]vpn.ConnectedPeer` completo. |
| `GET` | `/v1/logs` | Buffer circular de logs del servicio. |
| `GET` | `/v1/hardware` | `vpn.HardwareInfo` del host local. |
| `GET` | `/v1/public-ip` | IP pública detectada. |
| `GET` | `/v1/invite?port=&includePassword=` | Códigos `shortCode` y `inviteCode`. |
| `GET` | `/v1/events` | Stream **SSE** (`state_change`, `telemetry_update`, `peers_update`, `lan_game_found`, `lan_game_expired`, `network_status`, `host_disconnected`, `engine_error`, `log_entry`). |

### 5.2 Bindings Go → JS (`app.go` / `frontend/wailsjs/go/main/App.d.ts`)
- **Sala y túnel:** `CreateRoom`, `JoinRoom`, `StartHost`, `StartClient`, `Disconnect`, `GetStatus`, `GetConnectedPeers`, `GetRoomShortCode`, `GetRoomInviteCode`, `GetRoomInviteCodeWithOptions`, `GetPublicIP`, `GetLocalHardwareInfo`.
- **Servicio, logs y diagnóstico:** `GetServiceStatus`, `GetLogs`, `RunTestSuite`, `NotifyFrontendReady`.
- **Ventana y sistema:** `MinimizeWindow`, `MinimizeToTray`, `ShowFromTray`, `ToggleMaximizeWindow`, `CloseWindow`, `LaunchGameURL`.
- **Auto-Updater:** `GetAppVersion`, `CheckForUpdates`, `StartAutoUpdate`, `OpenReleaseURL`.
- **Eventos Wails emitidos al frontend:** todos los eventos SSE anteriores más `service_status`, `session_restored`, `update_available`, `update_progress`.

---

## 6. Auditoría Archivo por Archivo

### 6.1 Raíz del Proyecto (GUI Wails `package main`)

- **[main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/main.go)** *(99 líneas)*
  - **Propósito:** Punto de entrada de `NexusLAN.exe`. Soporta flags `--test` (auditoría segura), `--test-system` (pruebas reales de red/Wintun) y `--standalone` (ejecuta `VPNEngine` local sin servicio). Inicializa Wails v2 (`Frameless: true`, `HideWindowOnClose: true`, 1080×740) y enlaza `App`.
  - **Función:** `main()`.

- **[app.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/app.go)** *(1187 líneas)*
  - **Propósito:** Capa de control de la GUI. Gestiona la conexión IPC con `NexusLANService`, el fallback `--standalone`, la restauración automática de sesiones DPAPI, notificaciones de bandeja y el ciclo de vida completo del auto-updater.
  - **Tipos:** `LogEntry`, `ServiceStatus`, `App`, `UpdateProgressEvent`.
  - **Métodos principales:**
    - Ciclo de vida e IPC: `NewApp`, `NewAppWithMode`, `startup`, `shutdown`, `ipcEventLoop`, `syncLogsFromService`, `getStatusFromService`, `handleServiceSSEEvent`, `dispatchEngineEvent`, `setServiceStatus`, `GetServiceStatus`, `restoreSessionIfActive`, `NotifyFrontendReady`, `listenForOSShutdown`.
    - Operaciones VPN: `CreateRoom`, `JoinRoom`, `StartHost`, `StartClient`, `Disconnect`, `GetStatus`, `GetConnectedPeers`, `GetRoomShortCode`, `GetRoomInviteCode`, `GetRoomInviteCodeWithOptions`, `GetLogs`, `GetPublicIP`, `GetLocalHardwareInfo`, `RunTestSuite`, `addLog`.
    - Ventana/OS: `MinimizeWindow`, `MinimizeToTray`, `ShowFromTray`, `ToggleMaximizeWindow`, `CloseWindow`, `LaunchGameURL`, `isProcessElevated`.
    - Auto-updater: `GetAppVersion`, `autoUpdateLoop` (4 s al inicio + ticker cada 6 h), `checkAndNotifyUpdate`, `CheckForUpdates`, `StartAutoUpdate`, `emitUpdateProgress`, `OpenReleaseURL`.

- **[session.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/session.go)** *(207 líneas)* y **[session_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/session_test.go)** *(93 líneas)*
  - **Propósito:** Persistencia cifrada de última sesión activa con Windows DPAPI y gestión de autostart nativo en `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
  - **Tipos:** `SavedSession`, `dpapiSessionEnvelope`.
  - **Funciones:** `getSessionFilePath`, `dpapiProtect`, `dpapiUnprotect`, `SaveSession`, `saveSessionLocked`, `LoadSession`, `ClearSession`, `SetWindowsAutostart`, `removeLegacyRunKey`, `cleanupLegacyScheduledAutostart`.

- **[tray_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/tray_windows.go)** *(395 líneas)*
  - **Propósito:** Implementación Win32 directa (`user32.dll` / `shell32.dll`) del icono en bandeja del sistema, menú contextual (`Abrir NexusLAN`, `Salir`) y notificaciones *balloon* cuando la ventana está minimizada.
  - **Tipos:** `notifyIconData`, `wndClassExW`, `point`, `msg`, `TrayManager`.
  - **Métodos:** `NewTrayManager`, `messageLoopWorker`, `showContextMenu`, `HideToTray`, `showBalloonLocked`, `ShowNotification`, `ShowFromTray`, `Destroy`.

- **[manifest_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/manifest_test.go)** *(23 líneas)*
  - **Propósito:** Verifica en `go test` que [build/windows/wails.exe.manifest](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/build/windows/wails.exe.manifest) mantenga `level="asInvoker"` y nunca solicite UAC.

---

### 6.2 Servicio Windows (`cmd/nexuslan-service`)

- **[cmd/nexuslan-service/main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/cmd/nexuslan-service/main.go)** *(475 líneas)*
  - **Propósito:** Binario `NexusLANService.exe` ejecutado por Windows Service Control Manager bajo `LocalSystem` (o en consola interactiva con `--console` para debug). Implementa `ipc.Backend`, hospeda `VPNEngine`, aplica limpieza de firewall y mantiene logs rotativos en `%ProgramData%\NexusLAN\logs\service.log`.
  - **Tipos:** `rotatingLogger`, `nexusService`.
  - **Métodos:** `newRotatingLogger`, `openFile`, `WriteLine`, `Close`; `newNexusService`, `addLog`, `waitFirewallReady`, `GetStatus`, `CreateRoom`, `JoinRoom`, `Disconnect`, `GetConnectedPeers`, `GetLogs`, `GetLocalHardwareInfo`, `GetPublicIP`, `GetInviteCodes`, `initRuntime`, `shutdownRuntime`, `Execute`, `isProcessElevated`, `main`.

---

### 6.3 Paquete `backend/ipc`

- **[backend/ipc/types.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/types.go)** *(85 líneas)*
  - **Propósito:** Constantes del pipe (`PipePath`, `PipeSDDL`, `ServiceVersion`) y DTOs JSON (`LogEntry`, `HealthResponse`, `StatusResponse`, `CreateRoomRequest`, `JoinRoomRequest`, `RoomActionResponse`, `InviteResponse`, `PublicIPResponse`, `SSEEvent`).

- **[backend/ipc/server.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/server.go)** *(432 líneas)*
  - **Propósito:** Servidor HTTP + SSE sobre Named Pipe con ACL SDDL (`github.com/Microsoft/go-winio`).
  - **Tipos:** `Backend` (interface), `sseFrame`, `Server`.
  - **Métodos:** `NewServer`, `NewServerWithPipe`, `Start`, `Close`, `EmitEvent`, `handleHealth`, `handleStatus`, `handleCreateRoom`, `handleJoinRoom`, `handleDisconnect`, `handlePeers`, `handleLogs`, `handleHardware`, `handlePublicIP`, `handleInvite`, `handleEvents`, `writeJSON`.

- **[backend/ipc/client.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/client.go)** *(256 líneas)*
  - **Propósito:** Cliente HTTP/SSE para la GUI sobre `winio.DialPipeContext`.
  - **Tipos:** `Client`.
  - **Métodos:** `NewClient`, `NewClientWithPipe`, `Health`, `GetStatus`, `CreateRoom`, `JoinRoom`, `Disconnect`, `GetConnectedPeers`, `GetLogs`, `GetLocalHardwareInfo`, `GetPublicIP`, `GetInviteCodes`, `StreamEvents`, `doJSON`.

- **[backend/ipc/ipc_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/ipc/ipc_test.go)** *(278 líneas)*
  - **Propósito:** Prueba `TestNamedPipeRoundTripAndSSE` con `stubBackend` sobre Named Pipe real en Windows.

---

### 6.4 Paquete `backend/telemetry`

- **[backend/telemetry/bandwidth.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/telemetry/bandwidth.go)** *(116 líneas)* y **[bandwidth_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/telemetry/bandwidth_test.go)** *(63 líneas)*
  - **Propósito:** Contadores atómicos de tráfico entrante/saliente y cálculo de velocidad por segundo (`KB/s`, `MB/s`).
  - **Tipos:** `BandwidthTracker`, `BandwidthStats`.
  - **Métodos:** `NewBandwidthTracker`, `AddBytesIn`, `AddBytesOut`, `UpdateTick`, `GetStats`, `Reset`.

---

### 6.5 Paquete `backend/updater`

- **[backend/updater/updater.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/updater/updater.go)** *(550 líneas)*
  - **Propósito:** Auto-actualizador estilo Discord conectado a GitHub Releases (`GitHubOwner = "J7pultra"`, `GitHubRepo = "NexusLang"`, `CurrentVersion = "2.0.0"`).
  - **Tipos:** `UpdateInfo`, `ProgressCallback`, `githubReleaseAsset`, `githubReleaseResponse`.
  - **Funciones:**
    - `DefaultLatestReleaseAPIURL`, `IsAllowedGitHubDownloadURL` (solo HTTPS en `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`; también aplicado en `CheckRedirect`).
    - `CompareSemVer`, `IsNewerVersion`, `normalizeVersion`, `parseSemVer`.
    - `ParseSHA256Sums`, `isValidSHA256Hex`.
    - `CheckForUpdates`, `CheckForUpdatesFromURL`, `checkForUpdatesWithClient`, `fetchText`, `newGitHubSafeHTTPClient`.
    - `DownloadAndVerify`, `downloadAndVerifyToDir` (descarga con progreso a `%TEMP%\NexusLAN-Update`, verifica SHA-256 y borra temporal si falla).
    - `LaunchSilentInstaller` (`windows.ShellExecute` con verbo `"runas"` y flags `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /SP-`).

- **[backend/updater/updater_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/updater/updater_test.go)** *(188 líneas)*
  - **Pruebas:** `TestCompareSemVerAndIsNewerVersion`, `TestParseSHA256Sums`, `TestIsAllowedGitHubDownloadURL`, `TestCheckForUpdatesAndDownloadVerifyRoundTrip`.

---

### 6.6 Paquete `backend/vpn` (Núcleo de Red)

- **[backend/vpn/vpn_engine.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/vpn_engine.go)** *(2644 líneas)*
  - **Propósito:** Coordinador central del túnel Layer 3 en modo `HOST` (hub multi-cliente `10.8.0.1`) o `CLIENT` (`10.8.0.2..254`). Conecta Wintun, `CryptoEngine`, `NATCoordinator`, `LANDiscoveryRelay`, `WindowsRoutingManager` y `BandwidthTracker`.
  - **Tipos:** `EngineRole`, `LogCallback`, `EventCallback`, `HandshakeMessage`, `ConnectedPeer`, `NetworkStatusEvent`, `DisconnectEvent`, `PeerSession`, `Config`, `RoomInvitePayload`, `endpointCandidate`, `pingSample`, `hostDiscoverySlot`, `VPNEngine`, `TelemetryData`.
  - **Métodos clave:**
    - Ciclo de vida: `NewVPNEngine`, `Start`, `Stop`, `fail`, `GetState`, `GetStats`.
    - Hot-path de datos: `wintunToUDPWorker`, `udpToWintunWorker`, `writePacketToWintun`, `shouldDropNoisePacket`, `tuneUDPSocket`, `fastValidatePeerSourceIP`, `validatePeerSourceIP`.
    - Control y sesiones: `handleHostHandshake`, `handleClientHandshakeAck`, `assignOrUpdateClient`, `trackPeerSenderSalt`, `updatePeerLastSeen`, `setPeerOctetAddr`, `sendClientHandshake`, `broadcastRaw`, `broadcastRawExcept`, `broadcastTunnelPacket`, `sendDirect`.
    - Autoridad Discovery: `handleInboundDiscoveryPacket`, `acceptHostPeerDiscovery`.
    - Peers y rutas: `GetConnectedPeers` (ordenado por IPv4), `broadcastPeerList`, `notifyPeersUpdate`, `notifyClientPeers`, `resolveNicknameByVPNIP`, `registerCandidate`, `recordCandidatePong`, `handlePeerEndpointsDiscovered`, `GetInviteCode`, `GetShortInviteCode`.
    - Heartbeat, pérdida y resiliencia: `clientPingWorker`, `handleInboundPong`, `recordPongTelemetry`, `computePacketLossLocked`, `probeAllCandidates`, `probeAlternateCandidates`, `hostMaintenanceWorker` (resync `broadcastPeerList` cada 4 s), `telemetryTickWorker`, `hasLocalInternet`, `emitNetworkStatus`, `markHostConnectionHealthy`, `recordUDPWrite`, `isNetworkSocketError`.

- **[backend/vpn/crypto.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/crypto.go)** *(298 líneas)*
  - **Propósito:** Cifrado de paquetes y señalización con ChaCha20-Poly1305, Argon2id y anti-replay RFC 6479 de 2048 paquetes por peer.
  - **Tipos:** `ReplayWindow`, `CryptoEngine`.
  - **Métodos:** `NewCryptoEngine`, `SenderSalt`, `ResetReplayWindow`, `EncryptPacket`, `EncryptPacketTo`, `DecryptPacket`, `DecryptPacketWithSalt`, `DecryptPacketWithSaltTo`, `getOrCreateWindow`, `SealOpaque`, `OpenOpaque`, `ReplayWindow.CheckAndAccept`, `ReplayWindow.Reset`.

- **[backend/vpn/minecraft_relay.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/minecraft_relay.go)** *(1975 líneas)*
  - **Propósito:** Relay universal de descubrimiento LAN para Minecraft Java (`224.0.2.60:4445`), Minecraft Bedrock (`UDP 19132`) y Source/L4D2 (`UDP 27015`), más puentes TCP optimizados (`SetNoDelay(true)`, buffers 256 KiB, `sync.Pool` de 32 KiB) e inyección de paquetes IPv4/UDP sintéticos en Wintun.
  - **Tipos:** `LANGameEvent`, `LANDiscoveryMessage`, `LANDiscoveryRelay`, `localGameSession`, `tcpBridgeSession`, `remoteGameSession`, `activeMulticastIface`, `javaIfaceListener`.
  - **Métodos clave:**
    - Configuración y ciclo de vida: `NewLANDiscoveryRelay`, `SetLocalIP`, `SetAllowLocalPublish`, `SetLocalNickname`, `SetPeerIP`, `SetWintunInjector`, `SetOnGameExpired`, `SetLogFunc`, `Start`, `Stop`.
    - Sniffing y anti-eco: `listActiveIPv4MulticastInterfaces`, `localMachineIPv4Set`, `isIPv4InSet`, `listenUDPSharedOnIP`, `syncJavaInterfaceListeners`, `sniffMinecraftJava`, `readMinecraftJavaLoop`, `InspectOutboundWintunPacket`, `processCapturedJavaPacket`, `isEchoedRemoteJavaPacket`, `isRemoteRelayBridgePort`, `handleLocalGameDetected`, `monitorLocalGames`, `expireLocalGame`, `sniffMinecraftBedrock`, `readMinecraftBedrockLoop`, `probeBedrockTarget`, `findBedrockProcessPort`, `sniffSourceGames`.
    - Recepción y entrega local: `HandleInboundDiscovery`, `runGameBroadcastLoop`, `dispatchSingleBroadcast`, `broadcastLocallyJava`, `broadcastLocallyJavaToTargets`, `broadcastLocallyBedrock`, `broadcastLocallySource`, `buildIPv4UDPPacket`.
    - Puentes TCP: `ensureHostLoopbackForwarder`, `ensureRemoteTCPBridge`, `ensureTCPBridge`, `serveTCPBridge`, `tuneTCPSocket`, `closeTCPBridge`, `closeRemoteTCPBridge`, `closeBridgeSession`.

- **[backend/vpn/tcp_table_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/tcp_table_windows.go)** *(131 líneas)*
  - **Propósito:** Consulta nativa a `iphlpapi.dll` (`GetExtendedTcpTable`, `TCP_TABLE_OWNER_PID_LISTENER`) en IPv4 (`AF_INET`) e IPv6 (`AF_INET6`) para verificar que un puerto TCP anunciado pertenezca a un proceso real distinto de `os.Getpid()`.
  - **Tipos:** `mibTCPRowOwnerPID`, `mibTCP6RowOwnerPID`.
  - **Funciones:** `decodeNetworkPort`, `queryTCPListenerPIDsForFamily`, `lookupTCPListenerPIDs`, `defaultVerifyLocalTCPListener`.

- **[backend/vpn/nat_traversal.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/nat_traversal.go)** *(986 líneas)*
  - **Propósito:** Descubrimiento de endpoints públicos/LAN y señalización P2P (STUN RFC 5389, UPnP IGD, brokers MQTT sobre TLS con payloads cifrados mediante `CryptoEngine.SealOpaque`/`OpenOpaque`). Silencia logs STUN repetidos cuando el mapeo `IP:Port` no cambia.
  - **Tipos:** `EndpointCandidate`, `SignalingMessage`, `NATCoordinator`.
  - **Métodos:** `NewNATCoordinator`, `SetCrypto`, `SetOnHostClosed`, `SetOnSignalingStatus`, `ForceRecover`, `Start`, `Stop`, `setupUPnP`, `GetCandidates`, `TriggerSTUNQuery`, `HandleSTUNResponse`, `parseSTUNResponse`, `fetchHTTPPublicIP`, `detectLANAddresses`, `connectAndListenSignaling`, `publishPresence`, `processSignalingPayload`, `readMqttLoop`, `readMqttPacket`, `sendMqttConnect`, `sendMqttSubscribe`, `sendMqttPublish`, `sendMqttPing`.

- **[backend/vpn/wintun_adapter.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/wintun_adapter.go)** *(203 líneas)*
  - **Propósito:** Creación/apertura del adaptador virtual `NexusLAN Tunnel` con `DefaultMTU = 1360`, configuración de IP/máscara/métrica, categoría de red privada y DNS en modo Exit Node.
  - **Tipos:** `WintunDevice`.
  - **Métodos:** `CreateOrOpenWintunAdapter`, `ConfigureIP`, `deleteTunnelAuxRoutes`, `SetNetworkCategoryPrivate`, `SetDNSConfig`, `Close`.

- **[backend/vpn/routing_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/routing_windows.go)** *(489 líneas)*
  - **Propósito:** Tabla de rutas Windows vía `iphlpapi.dll` (`GetIpForwardTable`), detección de gateway físico, rutas `/1` de Exit Node + Kill-Switch + bloqueo de fugas IPv6, NAT del Host (`New-NetNat`) y reglas de Firewall Windows.
  - **Tipos:** `mibIPForwardRow`, `WindowsRoutingManager`, `PhysicalRouteDetails`, `physicalAdapterCandidate`.
  - **Métodos:** `NewWindowsRoutingManager`, `GetPhysicalRouteDetails`, `DetectPhysicalGateway`, `SetupClientRouting`, `RestoreOriginalRoutes`, `SetupHostNAT`, `CleanupHostNAT`, `EnsureCleanFirewallState`.

- **[backend/vpn/embedded_wintun.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/embedded_wintun.go)** *(122 líneas)*, **[embedded_wintun_embed.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/embedded_wintun_embed.go)** *(12 líneas)* y **[embedded_wintun_noembed.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/embedded_wintun_noembed.go)** *(7 líneas)*
  - **Propósito:** Localiza o extrae `wintun.dll` validando su hash SHA-256 esperado (`EnsureWintunDLL`, `SetDllDirectory`). Con `-tags noembedwintun` (usado en Inno Setup) carga `wintun.dll` desde disco sin embeberla en el `.exe`.

- **[backend/vpn/hardware_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/hardware_windows.go)** *(337 líneas)*
  - **Propósito:** Lectura nativa Win32 de CPU/núcleos, RAM, GPU, OS, tipo de dispositivo y geolocalización IP (`GetLocalHardwareInfo`, `ResolveIPLocation`, `fetchLocalGeoIP`).

- **[backend/vpn/invite.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/invite.go)** *(99 líneas)*
  - **Propósito:** Parsing de códigos cortos (`NX-SALA`), enlaces Base64URL (`NX-...`) e IPs directas (`ParseInviteCode`, `LooksLikeIP`).

- **[backend/vpn/timer_windows.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/timer_windows.go)** *(31 líneas)*
  - **Propósito:** Activa/desactiva resolución de temporizador de 1 ms en `winmm.dll` (`enableHighResTimer`, `disableHighResTimer`) mientras el túnel está activo.

- **[backend/vpn/test_suite.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/test_suite.go)** *(1094 líneas)*
  - **Propósito:** Suite de QA ejecutable desde CLI (`go run . --test` / `--test-system`) o desde la GUI (`RunTestSuite`). Valida 5 pruebas: Wintun C-API, relay multi-juego, auditoría de rutas, Kill-Switch y conectividad P2P de 2 y 4 nodos.

- **Suites de pruebas `backend/vpn/*_test.go`:**
  - [crypto_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/crypto_test.go) *(234 líneas)*: contraseñas, salt, ventana deslizante de 2048 paquetes, zero-alloc round-trip, aislamiento por `senderSalt`, `SealOpaque`/`OpenOpaque`.
  - [minecraft_relay_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/minecraft_relay_test.go) *(330 líneas)*: validación anti-SSRF, colisión de puertos, TTL, checksums IPv4/UDP, anti-eco Wi-Fi y loopback libre en `127.0.0.1:4445`.
  - [nat_traversal_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/nat_traversal_test.go) *(253 líneas)*: framing MQTT fragmentado/coalescido, cifrado de señalización y parser STUN.
  - [resilience_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/resilience_test.go) *(230 líneas)*: errores de socket, bridges, transiciones de señalización y expiración de mundos locales.
  - [vpn_engine_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/vpn_engine_test.go) *(335 líneas)*: asignación sin colisión ni hijacking, anti-spoofing, filtro de ruido, selección anti-hairpinning y telemetría de jitter/pérdida.
  - [four_node_integration_test.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/backend/vpn/four_node_integration_test.go) *(349 líneas)*: prueba real de 4 nodos (1 Host + 3 Clientes sobre UDP cifrado) validando `GetExtendedTcpTable`, cero tormenta de ecos, autoridad del Host, `AssignedIP` en relay, lista completa de 4 peers y pérdida `0.0%` vs expiración `> 2s`.

---

### 6.7 Frontend (`frontend/`)

- **[frontend/index.html](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/index.html)** *(631 líneas)*
  - **Propósito:** SPA con barra superior personalizada (incluyendo píldora `#btnTitlebarUpdate`), vistas `#viewWelcome`, `#viewConfig`, `#viewActiveRoom` (tarjetas de telemetría, lista de amigos, radar `#lanGamesContainer`, overlay de progreso `#connectingProgressOverlay`), drawer de consola técnica y modales (`#modalExitNodeBackdrop`, `#modalDisconnectBackdrop`, `#hwModalBackdrop`, `#modalUpdateBackdrop`).
- **[frontend/app.js](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/app.js)** *(2005 líneas)*
  - **Propósito:** Controlador UI reactivo sobre `window.go.main.App` y `window.runtime.EventsOn`.
  - **Módulos funcionales:**
    - Sesión y navegación: `pullInitialSessionState`, `setupNavigationEvents`, `showScreen`, `selectRole`, `handleStartConnection`, `handleDisconnect`, `onSessionRestored`, `onStateChange`.
    - Progreso determinista: `clearConnectingProgressTimers`, `startConnectingProgress`, `finishConnectingProgress` (ocultado garantizado en `1.2 s`), `hideConnectingProgress`.
    - Peers y telemetría: `createPlayerCardElement`, `onPeersUpdate` (anti-flicker in-place), `onTelemetryUpdate`, `onNetworkStatus`, `onHostDisconnected`, `onEngineError`.
    - Radar LAN: `getCurrentVirtualIP`, `resolveLanHostName`, `onLANGameFound` (deduplicado por `game|hostIp|motd`), `onLANGameExpired`, `renderLanGames`, `handleJoinLanGameDirectly`, `clearAllLanGames`.
    - Consola y hardware: `toggleTerminal`, `appendLogEntry`, `loadInitialLogs`, `openHardwareModal`, `closeHardwareModal`.
    - Auto-Updater estilo Discord: `setupUpdateModalEvents`, `onUpdateAvailable`, `openUpdateModal` (notas vía `textContent`, anti-XSS), `closeUpdateModal`, `onUpdateProgress`.
- **[frontend/style.css](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/frontend/style.css)** *(2433 líneas)*
  - **Propósito:** Diseño oscuro cyberpunk (`--neon-cyan`, `--neon-green`, `--neon-crimson`, `--neon-amber`), layout responsive, tarjetas de radar LAN y estilos de modales/actualizador.

---

### 6.8 Empaquetado, Scripts y Automatización de Releases

- **[installer/NexusLAN.iss](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/installer/NexusLAN.iss)** *(199 líneas)*
  - **Propósito:** Script Inno Setup 6 que empaqueta `NexusLAN.exe`, `NexusLANService.exe` y `wintun.dll`, detiene/instala/arranca `NexusLANService` en `LocalSystem`, configura firewall y relanza `NexusLAN.exe` des-elevado (`runasoriginaluser`) tanto en instalación normal como en auto-actualización silenciosa (`Check: WizardSilent`, `CloseApplications=force`).
- **[installer/main.go](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/installer/main.go)** *(707 líneas)*: instalador Go legado conservado como referencia.
- **[build_exe.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/build_exe.bat)**: genera recursos PE (`go-winres`) y compila `build\bin\NexusLAN.exe`, `build\bin\NexusLANService.exe` y `wintun.dll`.
- **[build_installer.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/build_installer.bat)**: compila ambos binarios con `-tags noembedwintun`, genera `NexusLAN_Instalador.exe` con `ISCC.exe` y calcula automáticamente `SHA256SUMS.txt`.
- **[publicar_actualizacion.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/publicar_actualizacion.bat)** + **[scripts/publish_release.ps1](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/scripts/publish_release.ps1)**: automatización 1-clic que incrementa la versión en todos los archivos, corre `go test -count=1 ./...`, ejecuta `build_installer.bat`, crea commit + tag `vX.Y.Z`, sube a `https://github.com/J7pultra/NexusLang` y publica el GitHub Release con `NexusLAN_Instalador.exe` y `SHA256SUMS.txt`.
- **[run_dev.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/run_dev.bat)** / **[run_test_suite.bat](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/run_test_suite.bat)** / **[setup_wintun.ps1](file:///c:/Users/Usuario/OneDrive/Desktop/Wallpaper/NEXUSLANG/setup_wintun.ps1)**: utilidades de desarrollo, QA y descarga de Wintun.

---

## 7. Comandos Rápidos para Verificación y Desarrollo

```powershell
# 1. Ejecutar toda la suite de tests unitarios e integración (incluye test de 4 nodos)
go test -count=1 ./...

# 2. Ejecutar auditoría QA integrada (modo seguro sin tocar red)
go run . --test

# 3. Compilar solo binarios GUI + Servicio (build\bin\)
.\build_exe.bat

# 4. Compilar instalador Inno Setup + SHA256SUMS.txt
.\build_installer.bat

# 5. Publicar nueva versión y activar auto-actualización en todos los usuarios
.\publicar_actualizacion.bat
```
