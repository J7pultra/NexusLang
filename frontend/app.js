let currentPeersData = [];
// NexusLAN Controller - 3-Step Wizard Flow & Real-Time Multiplayer State

let currentRole = 'HOST';
let vpnState = 'DISCONNECTED';
let activeRoom = 'Mi Sala';

// Screens
const viewWelcome = document.getElementById('viewWelcome');
const viewConfig = document.getElementById('viewConfig');
const viewActiveRoom = document.getElementById('viewActiveRoom');

// Buttons / Controls
const btnChooseHost = document.getElementById('btnChooseHost');
const btnChooseClient = document.getElementById('btnChooseClient');
const btnBackToWelcome = document.getElementById('btnBackToWelcome');
const btnSubmitConnect = document.getElementById('btnSubmitConnect');
const btnSubmitText = document.getElementById('btnSubmitText');
const btnDisconnectRoom = document.getElementById('btnDisconnectRoom');
const btnCopyInviteCode = document.getElementById('btnCopyInviteCode');

// Config Elements
const configRolePill = document.getElementById('configRolePill');
const formMainTitle = document.getElementById('formMainTitle');
const formMainSubtitle = document.getElementById('formMainSubtitle');
const fieldsHostGroup = document.getElementById('fieldsHostGroup');
const fieldsClientGroup = document.getElementById('fieldsClientGroup');

const userNicknameInput = document.getElementById('userNicknameInput');
const roomNameInput = document.getElementById('roomNameInput');
const remoteAddrInput = document.getElementById('remoteAddrInput');
const pskPasswordInput = document.getElementById('pskPasswordInput');
const fullExitNodeToggle = document.getElementById('fullExitNodeToggle');

// Active Room Elements
const activeRoomName = document.getElementById('activeRoomName');
const activeRoomSub = document.getElementById('activeRoomSub');
const hostInviteBanner = document.getElementById('hostInviteBanner');
const activeInviteCode = document.getElementById('activeInviteCode');
const activeShortCode = document.getElementById('activeShortCode');
const hostDisplayRoomName = document.getElementById('hostDisplayRoomName');
const hostDisplayPassword = document.getElementById('hostDisplayPassword');
const connectedCountBadge = document.getElementById('connectedCountBadge');
const playersListContainer = document.getElementById('playersListContainer');

// Telemetry Elements
const statPing = document.getElementById('statPing');
const statJitter = document.getElementById('statJitter');
const statLoss = document.getElementById('statLoss');
const statRouteType = document.getElementById('statRouteType');
const statLocalVPNIP = document.getElementById('statLocalVPNIP');
const statSpeedDown = document.getElementById('statSpeedDown');
const statSpeedUp = document.getElementById('statSpeedUp');
const statIp = document.getElementById('statIp');

// LAN Multi-World Discovery Radar
const lanGamesContainer = document.getElementById('lanGamesContainer');
const activeLanGames = new Map(); // key: `${game}|${hostIp}|${normalizedMotd}`
const dismissedLanKeys = new Set();
let lanSweepInterval = null;
let actualLocalVPNIP = '';

// Terminal State
let isTerminalOpen = false;
let isTerminalMaximized = false;
let logCounter = 0;

// Terminal Elements
const btnTitlebarConsole = document.getElementById('btnTitlebarConsole');
const cyberTerminalDrawer = document.getElementById('cyberTerminalDrawer');
const terminalEventsCount = document.getElementById('terminalEventsCount');
const btnCopyTerminal = document.getElementById('btnCopyTerminal');
const btnClearTerminal = document.getElementById('btnClearTerminal');
const btnMaximizeTerminal = document.getElementById('btnMaximizeTerminal');
const textMaximizeTerminal = document.getElementById('textMaximizeTerminal');
const iconMaximizeTerminal = document.getElementById('iconMaximizeTerminal');
const btnCloseTerminal = document.getElementById('btnCloseTerminal');
const logsContent = document.getElementById('logsContent');

// Initialize on DOM Ready
document.addEventListener('DOMContentLoaded', () => {
  disableZoomControls();
  setupNavigationEvents();
  fetchInitialPublicIP();
  loadInitialLogs();

  // Subscribe to Wails events
  if (window.runtime) {
    window.runtime.EventsOn('state_change', onStateChange);
    window.runtime.EventsOn('telemetry_update', onTelemetryUpdate);
    window.runtime.EventsOn('peers_update', onPeersUpdate);
    window.runtime.EventsOn('lan_game_found', onLANGameFound);
    window.runtime.EventsOn('lan_game_expired', onLANGameExpired);
    window.runtime.EventsOn('network_status', onNetworkStatus);
    window.runtime.EventsOn('log_entry', appendLogEntry);
    window.runtime.EventsOn('host_disconnected', onHostDisconnected);
    window.runtime.EventsOn('engine_error', onEngineError);
    window.runtime.EventsOn('session_restored', onSessionRestored);
    window.runtime.EventsOn('service_status', onServiceStatus);
    window.runtime.EventsOn('update_available', onUpdateAvailable);
    window.runtime.EventsOn('update_progress', onUpdateProgress);
  }

  // Instant browser network interface offline/online awareness
  window.addEventListener('offline', () => {
    if (vpnState === 'CONNECTED' || vpnState === 'CONNECTING') {
      onNetworkStatus({
        status: 'NO_INTERNET',
        reason: 'NO_INTERNET',
        message: 'Se perdió tu conexión a Internet. Esperando que vuelva para reconectar...',
        elapsedSec: 0,
        maxWaitSec: currentRole === 'HOST' ? 0 : 60
      });
    }
  });

  window.addEventListener('online', () => {
    if (vpnState === 'CONNECTED' || vpnState === 'CONNECTING') {
      onNetworkStatus({
        status: 'RECONNECTING',
        reason: 'SIGNALING_LOST',
        message: 'Internet detectado nuevamente. Restableciendo enlace P2P con la sala...',
        elapsedSec: 0,
        maxWaitSec: currentRole === 'HOST' ? 0 : 60
      });
    }
  });

  setupDisconnectModalEvents();
  setupUpdateModalEvents();
  pullInitialSessionState();
});

function onServiceStatus(svc) {
  const banner = document.getElementById('serviceStatusBanner');
  const titleEl = document.getElementById('serviceAlertTitle');
  const msgEl = document.getElementById('serviceAlertMsg');
  const badgeEl = document.getElementById('serviceAlertBadge');
  if (!banner) return;

  if (!svc || svc.online || svc.standalone) {
    banner.style.display = 'none';
    return;
  }

  banner.style.display = 'flex';
  banner.className = 'network-alert-banner danger';
  if (titleEl) titleEl.innerText = 'SERVICIO DE RED NO DISPONIBLE';
  if (msgEl) msgEl.innerText = svc.message || 'El servicio de red de NexusLAN no está activo. Ejecuta NexusLAN_Instalador.exe para repararlo.';
  if (badgeEl) badgeEl.innerText = 'ESPERANDO';
}

async function pullInitialSessionState() {
  try {
    if (window.go?.main?.App?.GetServiceStatus) {
      const svcStatus = await window.go.main.App.GetServiceStatus();
      onServiceStatus(svcStatus);
    }
    if (window.go?.main?.App?.NotifyFrontendReady) {
      const savedSession = await window.go.main.App.NotifyFrontendReady();
      if (savedSession && savedSession.active) {
        onSessionRestored(savedSession);
      }
    }
    if (window.go?.main?.App?.GetStatus) {
      const status = await window.go.main.App.GetStatus();
      if (status && status.state && status.state !== 'DISCONNECTED') {
        if (status.role) currentRole = status.role;
        if (status.roomName) activeRoom = status.roomName;
        if (currentRole === 'HOST') {
          if (hostDisplayRoomName && status.roomName) hostDisplayRoomName.innerText = status.roomName;
          if (hostInviteBanner) hostInviteBanner.style.display = 'block';
          if (window.go?.main?.App?.GetRoomShortCode && activeShortCode) {
            window.go.main.App.GetRoomShortCode().then(sc => { if (sc) activeShortCode.innerText = sc; });
          }
          if (window.go?.main?.App?.GetRoomInviteCodeWithOptions && activeInviteCode) {
            const incPass = Boolean(document.getElementById('toggleIncludePassInInvite')?.checked);
            window.go.main.App.GetRoomInviteCodeWithOptions(51820, incPass).then(ic => { if (ic) activeInviteCode.innerText = ic; });
          }
        } else if (hostInviteBanner) {
          hostInviteBanner.style.display = 'none';
        }
        if (status.localIp) {
          actualLocalVPNIP = status.localIp;
          if (statLocalVPNIP) statLocalVPNIP.innerText = status.localIp;
        }
        onStateChange(status.state);
        onTelemetryUpdate(status);
        if (status.state === 'CONNECTED') {
          hideConnectingProgress();
        }
        if (window.go?.main?.App?.GetConnectedPeers) {
          const peers = await window.go.main.App.GetConnectedPeers();
          if (Array.isArray(peers) && peers.length > 0) {
            onPeersUpdate(peers);
          }
        }
        loadInitialLogs();
      }
    }
  } catch (e) {}
}

function disableZoomControls() {
  window.addEventListener('wheel', (e) => {
    if (e.ctrlKey) {
      e.preventDefault();
    }
  }, { passive: false });

  window.addEventListener('keydown', (e) => {
    if (e.ctrlKey && (e.key === '+' || e.key === '-' || e.key === '=' || e.key === '0' || e.keyCode === 187 || e.keyCode === 189 || e.keyCode === 96 || e.keyCode === 48)) {
      e.preventDefault();
    }
  });

  document.addEventListener('gesturestart', (e) => e.preventDefault());
  document.addEventListener('gesturechange', (e) => e.preventDefault());
  document.addEventListener('gestureend', (e) => e.preventDefault());
}

function setupNavigationEvents() {
  // Native Window Dragging
  const titlebar = document.getElementById('appTitlebar');
  if (titlebar) {
    titlebar.addEventListener('mousedown', (e) => {
      if (e.button === 0 && !e.target.closest('.titlebar-controls')) {
        window.runtime?.WindowStartDrag?.();
      }
    });
  }

  // Window Controls
  document.getElementById('btnMinimizeTray')?.addEventListener('click', () => {
    window.go?.main?.App?.MinimizeToTray?.();
  });
  document.getElementById('btnMinimize')?.addEventListener('click', () => {
    window.go?.main?.App?.MinimizeWindow?.();
  });
  document.getElementById('btnClose')?.addEventListener('click', () => {
    window.go?.main?.App?.CloseWindow?.();
  });

  // Clear validation errors dynamically on user typing
  [userNicknameInput, roomNameInput, remoteAddrInput, pskPasswordInput].forEach(el => {
    el?.addEventListener('input', () => {
      el.classList.remove('cyber-input-error');
      const banner = document.getElementById('formValidationBanner');
      if (banner) banner.style.display = 'none';
    });
  });

  // Terminal Controls
  btnTitlebarConsole?.addEventListener('click', toggleTerminal);
  btnCloseTerminal?.addEventListener('click', () => setTerminalOpen(false));
  btnMaximizeTerminal?.addEventListener('click', toggleMaximizeTerminal);
  btnCopyTerminal?.addEventListener('click', copyTerminalLogs);
  btnClearTerminal?.addEventListener('click', clearTerminalLogs);

  // Step 1: Choose Role
  btnChooseHost?.addEventListener('click', () => selectRole('HOST'));
  btnChooseClient?.addEventListener('click', () => selectRole('CLIENT'));

  // Step 2: Back to Step 1
  btnBackToWelcome?.addEventListener('click', () => {
    if (vpnState === 'DISCONNECTED') {
      showScreen('viewWelcome');
    }
  });

  // Step 2: Submit Connection
  btnSubmitConnect?.addEventListener('click', handleStartConnection);

  // Step 3: Disconnect Room
  btnDisconnectRoom?.addEventListener('click', handleDisconnect);

  // Copy Buttons for Invite / Room Info
  btnCopyInviteCode?.addEventListener('click', copyInviteCode);

  document.getElementById('btnCopyHostRoomName')?.addEventListener('click', () => {
    const name = hostDisplayRoomName?.innerText || activeRoom;
    copyTextToClipboard(name, document.getElementById('btnCopyHostRoomName'), '¡COPIADO!');
  });

  document.getElementById('btnCopyShortCode')?.addEventListener('click', () => {
    const code = activeShortCode?.innerText || '';
    copyTextToClipboard(code, document.getElementById('btnCopyShortCode'), '¡COPIADO!');
  });

  document.getElementById('btnCopyHostPassword')?.addEventListener('click', () => {
    const pwd = hostDisplayPassword?.innerText || '';
    copyTextToClipboard(pwd, document.getElementById('btnCopyHostPassword'), '¡COPIADO!');
  });

  document.getElementById('btnCopyRoomDetails')?.addEventListener('click', () => {
    const rName = hostDisplayRoomName?.innerText || activeRoom;
    const sCode = activeShortCode?.innerText || ('NX-' + rName.trim().toUpperCase().replace(/\s+/g, '-'));
    const pwd = hostDisplayPassword?.innerText || '';
    const includePass = document.getElementById('toggleIncludePassInInvite')?.checked || false;
    const fullCode = activeInviteCode?.innerText || '';
    let summary = `🎮 Sala NexusLAN: ${rName}\n🔑 Código o Sala: ${sCode} (o ingresa "${rName}")`;
    if (includePass) {
      summary += `\n🔒 Clave: ${pwd || '(Sin contraseña)'}`;
    } else {
      summary += `\n🔒 Clave: (compartida por separado)`;
    }
    if (fullCode && fullCode !== 'NX-......' && fullCode.length > 8) {
      summary += `\n🌐 Enlace Directo: ${fullCode}`;
    }
    copyTextToClipboard(summary, document.getElementById('btnCopyRoomDetails'), '¡DATOS COPIADOS!');
  });

  document.getElementById('toggleIncludePassInInvite')?.addEventListener('change', async (e) => {
    const includePass = Boolean(e.target?.checked);
    try {
      const fn = window.go?.main?.App?.GetRoomInviteCodeWithOptions || window.go?.main?.App?.GetRoomInviteCode;
      if (fn) {
        const freshCode = window.go?.main?.App?.GetRoomInviteCodeWithOptions
          ? await window.go.main.App.GetRoomInviteCodeWithOptions(51820, includePass)
          : await window.go.main.App.GetRoomInviteCode(51820);
        if (freshCode && activeInviteCode) activeInviteCode.innerText = freshCode;
      }
    } catch (err) {}
  });

  // Warning Modal for Shared Internet Connection
  const modalExitNodeBackdrop = document.getElementById('modalExitNodeBackdrop');
  const btnCancelExitNode = document.getElementById('btnCancelExitNode');
  const btnConfirmExitNode = document.getElementById('btnConfirmExitNode');
  const btnCloseModalX = document.getElementById('btnCloseModalX');

  function openExitNodeModal() {
    modalExitNodeBackdrop?.classList.add('open');
  }

  function closeExitNodeModal() {
    modalExitNodeBackdrop?.classList.remove('open');
  }

  if (fullExitNodeToggle) {
    fullExitNodeToggle.addEventListener('click', (e) => {
      // If user is trying to turn it ON, intercept and open the confirmation modal
      if (fullExitNodeToggle.checked) {
        e.preventDefault();
        fullExitNodeToggle.checked = false;
        openExitNodeModal();
      } else {
        // If turning OFF, allow directly
        fullExitNodeToggle.checked = false;
      }
    });
  }

  btnCancelExitNode?.addEventListener('click', () => {
    if (fullExitNodeToggle) fullExitNodeToggle.checked = false;
    closeExitNodeModal();
  });

  btnCloseModalX?.addEventListener('click', () => {
    if (fullExitNodeToggle) fullExitNodeToggle.checked = false;
    closeExitNodeModal();
  });

  btnConfirmExitNode?.addEventListener('click', () => {
    if (fullExitNodeToggle) fullExitNodeToggle.checked = true;
    closeExitNodeModal();
  });

  modalExitNodeBackdrop?.addEventListener('click', (e) => {
    if (e.target === modalExitNodeBackdrop) {
      if (fullExitNodeToggle) fullExitNodeToggle.checked = false;
      closeExitNodeModal();
    }
  });
}

// Switch Wizard Screens
function showScreen(screenId) {
  [viewWelcome, viewConfig, viewActiveRoom].forEach(el => {
    el?.classList.remove('active');
  });
  const target = document.getElementById(screenId);
  if (target) {
    target.classList.add('active');
  }
}

// Select Role and prepare Form
function selectRole(role) {
  currentRole = role;
  if (role === 'HOST') {
    configRolePill.innerText = 'MODO ANFITRIÓN (CREAR)';
    configRolePill.style.color = 'var(--neon-cyan)';
    configRolePill.style.borderColor = 'rgba(0, 240, 255, 0.4)';
    formMainTitle.innerText = 'CREAR TU SALA';
    formMainSubtitle.innerText = 'Configura el nombre de tu sala para que tus amigos se unan.';
    btnSubmitText.innerText = 'CREAR SALA Y CONECTAR';
    fieldsHostGroup.style.display = 'block';
    fieldsClientGroup.style.display = 'none';
  } else {
    configRolePill.innerText = 'MODO JUGADOR (UNIRSE)';
    configRolePill.style.color = 'var(--neon-green)';
    configRolePill.style.borderColor = 'rgba(0, 255, 136, 0.4)';
    formMainTitle.innerText = 'UNIRSE A UNA SALA';
    formMainSubtitle.innerText = 'Ingresa el nombre de la sala, código corto o invitación de tu amigo.';
    btnSubmitText.innerText = 'CONECTARSE AHORA';
    fieldsHostGroup.style.display = 'none';
    fieldsClientGroup.style.display = 'block';
    // Ensure shared internet toggle starts deactivated by default
    if (fullExitNodeToggle) fullExitNodeToggle.checked = false;
  }

  clearFormErrors();
  showScreen('viewConfig');
}

// Form Validation Helpers
function showFormError(inputEl, message) {
  clearFormErrors(false);
  if (inputEl) {
    inputEl.classList.add('cyber-input-error');
    inputEl.focus();
  }
  const banner = document.getElementById('formValidationBanner');
  const txt = document.getElementById('formValidationErrorText');
  if (txt) txt.innerText = message;
  if (banner) banner.style.display = 'flex';

  btnSubmitConnect.disabled = false;
  btnSubmitText.innerText = currentRole === 'HOST' ? 'CREAR SALA Y CONECTAR' : 'CONECTARSE AHORA';
}

function clearFormErrors(clearBanner = true) {
  [userNicknameInput, roomNameInput, remoteAddrInput, pskPasswordInput].forEach(el => {
    el?.classList.remove('cyber-input-error');
  });
  if (clearBanner) {
    const banner = document.getElementById('formValidationBanner');
    if (banner) banner.style.display = 'none';
  }
}

// Start Connection Flow with Full Input Validation
async function handleStartConnection() {
  clearFormErrors();

  const nickname = userNicknameInput.value.trim();
  if (!nickname) {
    showFormError(userNicknameInput, '⚠️ Ingresa tu apodo en el juego (Nickname).');
    return;
  }

  const password = pskPasswordInput.value.trim();

  if (currentRole === 'HOST') {
    const roomName = roomNameInput.value.trim();
    if (!roomName) {
      showFormError(roomNameInput, '⚠️ Ingresa un nombre para tu sala.');
      return;
    }
    if (!password) {
      showFormError(pskPasswordInput, '⚠️ Ingresa una contraseña para proteger tu sala.');
      return;
    }
    if (password.length < 8) {
      showFormError(pskPasswordInput, '⚠️ La contraseña de la sala debe tener al menos 8 caracteres.');
      return;
    }

    activeRoom = roomName;
    const port = 51820;

    btnSubmitConnect.disabled = true;
    btnSubmitText.innerText = 'CREANDO SALA...';

    if (hostDisplayRoomName) hostDisplayRoomName.innerText = activeRoom;
    if (hostDisplayPassword) hostDisplayPassword.innerText = password;

    const cleanShort = 'NX-' + activeRoom.trim().toUpperCase().replace(/\s+/g, '-');
    if (activeShortCode) activeShortCode.innerText = cleanShort;

    if (window.go?.main?.App?.CreateRoom) {
      window.go.main.App.CreateRoom(activeRoom, password, nickname, port);
    }

    // Fetch Short Code & Invite Code
    try {
      if (window.go?.main?.App?.GetRoomShortCode) {
        const shortCode = await window.go.main.App.GetRoomShortCode();
        if (activeShortCode && shortCode) activeShortCode.innerText = shortCode;
      }
    } catch (e) {}

    try {
      const includePass = document.getElementById('toggleIncludePassInInvite')?.checked || false;
      if (window.go?.main?.App?.GetRoomInviteCode) {
        const code = window.go?.main?.App?.GetRoomInviteCodeWithOptions
          ? await window.go.main.App.GetRoomInviteCodeWithOptions(port, includePass)
          : await window.go.main.App.GetRoomInviteCode(port);
        if (activeInviteCode) activeInviteCode.innerText = code;
        if (hostInviteBanner) hostInviteBanner.style.display = 'block';

        // Refresh codes with STUN/UPnP updates after 2s
        setTimeout(async () => {
          try {
            const inc = document.getElementById('toggleIncludePassInInvite')?.checked || false;
            const freshCode = window.go?.main?.App?.GetRoomInviteCodeWithOptions
              ? await window.go.main.App.GetRoomInviteCodeWithOptions(port, inc)
              : await window.go.main.App.GetRoomInviteCode(port);
            if (freshCode && activeInviteCode) activeInviteCode.innerText = freshCode;
            const freshShort = await window.go?.main?.App?.GetRoomShortCode?.();
            if (freshShort && activeShortCode) activeShortCode.innerText = freshShort;
          } catch (e) {}
        }, 2000);
      }
    } catch (e) {
      if (hostInviteBanner) hostInviteBanner.style.display = 'block';
    }

  } else {
    // Client Join
    const inviteCode = remoteAddrInput.value.trim();
    if (!inviteCode) {
      showFormError(remoteAddrInput, '⚠️ Ingresa el nombre de la sala o código de tu amigo.');
      return;
    }
    if (!password) {
      showFormError(pskPasswordInput, '⚠️ Ingresa la contraseña de la sala.');
      return;
    }
    if (password.length < 8) {
      showFormError(pskPasswordInput, '⚠️ La contraseña de la sala debe tener al menos 8 caracteres.');
      return;
    }

    btnSubmitConnect.disabled = true;
    btnSubmitText.innerText = 'CONECTANDO A LA SALA...';

    activeRoom = inviteCode.startsWith('NX-') ? inviteCode : `Sala: ${inviteCode}`;
    const fullExitNode = fullExitNodeToggle?.checked || false;
    if (hostInviteBanner) hostInviteBanner.style.display = 'none';

    if (window.go?.main?.App?.JoinRoom) {
      window.go.main.App.JoinRoom(inviteCode, password, nickname, fullExitNode);
    }
  }
}

// Disconnect
function handleDisconnect() {
  hideConnectingProgress();
  resetNetworkBanner();
  clearAllLanGames();

  if (window.go?.main?.App?.Disconnect) {
    window.go.main.App.Disconnect();
  }
  showScreen('viewWelcome');
}

// Custom Cyber Disconnect / Network Error Modal Controller
let recoveredBannerTimer = null;

function setupDisconnectModalEvents() {
  const backdrop = document.getElementById('modalDisconnectBackdrop');
  const btnHome = document.getElementById('btnDisconnectModalHome');
  const btnCloseX = document.getElementById('btnCloseDisconnectModalX');
  const btnRetry = document.getElementById('btnDisconnectModalRetry');
  const btnConsole = document.getElementById('btnDisconnectModalConsole');

  const closeAndGoHome = () => {
    closeDisconnectModal();
    handleDisconnect();
  };

  btnHome?.addEventListener('click', closeAndGoHome);
  btnCloseX?.addEventListener('click', closeAndGoHome);
  backdrop?.addEventListener('click', (e) => {
    if (e.target === backdrop) closeAndGoHome();
  });

  btnConsole?.addEventListener('click', () => {
    closeDisconnectModal();
    setTerminalOpen(true);
  });

  btnRetry?.addEventListener('click', () => {
    closeDisconnectModal();
    handleStartConnection();
  });
}

function openDisconnectModal({ reason = 'HOST_CLOSED', title = '', message = '' } = {}) {
  const backdrop = document.getElementById('modalDisconnectBackdrop');
  if (!backdrop) return;

  const card = document.getElementById('disconnectModalCard');
  const accent = document.getElementById('disconnectModalAccent');
  const badge = document.getElementById('disconnectModalBadge');
  const badgeText = document.getElementById('disconnectModalBadgeText');
  const titleEl = document.getElementById('disconnectModalTitle');
  const descEl = document.getElementById('disconnectModalDesc');
  const tipCard = document.getElementById('disconnectModalTipCard');
  const tipIcon = document.getElementById('disconnectModalTipIcon');
  const tipTitle = document.getElementById('disconnectModalTipTitle');
  const tipText = document.getElementById('disconnectModalTipText');
  const btnRetry = document.getElementById('btnDisconnectModalRetry');
  const btnConsole = document.getElementById('btnDisconnectModalConsole');

  if (card) card.className = 'cyber-modal-card';
  if (accent) accent.className = 'modal-top-accent';
  if (badge) badge.className = 'modal-alert-badge';
  if (tipCard) tipCard.className = 'm-card info';
  if (btnRetry) btnRetry.style.display = 'none';
  if (btnConsole) btnConsole.style.display = 'none';

  switch (reason) {
    case 'NO_INTERNET':
      card?.classList.add('modal-danger');
      accent?.classList.add('danger');
      badge?.classList.add('danger');
      if (badgeText) badgeText.innerText = 'SIN CONEXIÓN A INTERNET';
      if (titleEl) titleEl.innerText = title || 'Tu conexión a Internet se interrumpió';
      if (descEl) descEl.innerText = message || 'NexusLAN no detecta conexión a Internet. Se cerró el túnel temporalmente para no dañar tu red local.';
      if (tipCard) tipCard.className = 'm-card warning';
      if (tipIcon) tipIcon.innerText = '🌐';
      if (tipTitle) tipTitle.innerText = '¿Cómo volver a entrar en Minecraft / Horizon?';
      if (tipText) tipText.innerText = 'Cuando regrese tu Wi-Fi o cable de red, presiona "REINTENTAR CONEXIÓN" aquí abajo antes de volver a entrar al mundo desde la lista.';
      if (btnRetry) btnRetry.style.display = 'inline-flex';
      break;

    case 'TIMEOUT':
    case 'CONNECT_TIMEOUT':
      card?.classList.add('modal-warning');
      accent?.classList.add('warning');
      if (badgeText) badgeText.innerText = 'SIN RESPUESTA DEL ANFITRIÓN';
      if (titleEl) titleEl.innerText = title || 'Se perdió la conexión con el anfitrión';
      if (descEl) descEl.innerText = message || 'El anfitrión dejó de responder (posible caída de su internet, apagado o cierre inesperado).';
      if (tipCard) tipCard.className = 'm-card tip';
      if (tipIcon) tipIcon.innerText = '🎮';
      if (tipTitle) tipTitle.innerText = '¿Qué hacer si a tu amigo se le fue el internet?';
      if (tipText) tipText.innerText = 'Espera a que el anfitrión recupere su Internet y asegúrate de que vuelva a abrir en LAN si cambió de puerto. Luego presiona "REINTENTAR CONEXIÓN".';
      if (btnRetry) btnRetry.style.display = 'inline-flex';
      break;

    case 'ENGINE_ERROR':
      card?.classList.add('modal-danger');
      accent?.classList.add('danger');
      badge?.classList.add('danger');
      if (badgeText) badgeText.innerText = 'ERROR EN RED VIRTUAL';
      if (titleEl) titleEl.innerText = title || 'No se pudo iniciar el túnel virtual';
      if (descEl) descEl.innerText = message || 'Ocurrió un problema configurando el adaptador Wintun o el puerto UDP.';
      if (tipCard) tipCard.className = 'm-card warning';
      if (tipIcon) tipIcon.innerText = '🛠️';
      if (tipTitle) tipTitle.innerText = 'Sugerencia rápida';
      if (tipText) tipText.innerText = 'Ejecuta NexusLAN como Administrador y revisa la Consola Técnica para ver el detalle exacto.';
      if (btnConsole) btnConsole.style.display = 'inline-flex';
      break;

    case 'HOST_CLOSED':
    default:
      badge?.classList.add('cyan');
      if (badgeText) badgeText.innerText = 'SALA FINALIZADA';
      if (titleEl) titleEl.innerText = title || 'El anfitrión ha cerrado la sala';
      if (descEl) descEl.innerText = message || 'El creador de la sala finalizó la sesión de forma manual y cerró la red virtual.';
      if (tipCard) tipCard.className = 'm-card info';
      if (tipIcon) tipIcon.innerText = '📡';
      if (tipTitle) tipTitle.innerText = 'Sesión desconectada limpiamente';
      if (tipText) tipText.innerText = 'Tu tabla de rutas de Windows fue restaurada. Si van a seguir jugando, pídele al anfitrión que cree la sala nuevamente.';
      if (btnRetry) btnRetry.style.display = 'inline-flex';
      break;
  }

  backdrop.classList.add('open');
}

function closeDisconnectModal() {
  const backdrop = document.getElementById('modalDisconnectBackdrop');
  backdrop?.classList.remove('open');
}

function resetNetworkBanner() {
  if (recoveredBannerTimer) {
    clearTimeout(recoveredBannerTimer);
    recoveredBannerTimer = null;
  }
  const banner = document.getElementById('networkAlertBanner');
  const pulse = document.getElementById('roomPulseIndicator');
  if (banner) {
    banner.style.display = 'none';
    banner.className = 'network-alert-banner';
  }
  if (pulse) {
    pulse.className = 'pulse-indicator';
  }
}

function onNetworkStatus(data) {
  if (!data) return;
  const banner = document.getElementById('networkAlertBanner');
  const titleEl = document.getElementById('netAlertTitle');
  const msgEl = document.getElementById('netAlertMsg');
  const countEl = document.getElementById('netAlertCountdown');
  const pulse = document.getElementById('roomPulseIndicator');

  if (recoveredBannerTimer) {
    clearTimeout(recoveredBannerTimer);
    recoveredBannerTimer = null;
  }

  if (data.status === 'OK') {
    if (pulse) pulse.className = 'pulse-indicator';
    if (activeRoomSub && vpnState === 'CONNECTED') {
      activeRoomSub.innerText = currentRole === 'HOST' ? 'SALA EN LÍNEA (TÚ ERES EL HOST)' : 'CONECTADO A LA SALA (ENLACE P2P ACTIVO)';
      activeRoomSub.style.color = '';
    }
    if (data.reason === 'RECOVERED' && banner) {
      banner.className = 'network-alert-banner recovered';
      banner.style.display = 'flex';
      if (titleEl) titleEl.innerText = 'CONEXIÓN RESTABLECIDA';
      if (msgEl) msgEl.innerText = data.message || 'El enlace P2P volvió a estar operativo.';
      if (countEl) countEl.innerText = 'EN LÍNEA';
      recoveredBannerTimer = setTimeout(() => {
        banner.style.display = 'none';
      }, 4000);
    } else if (banner) {
      banner.style.display = 'none';
    }
    return;
  }

  if (!banner) return;
  banner.style.display = 'flex';

  const isDanger = data.status === 'NO_INTERNET';
  banner.className = isDanger ? 'network-alert-banner danger' : 'network-alert-banner';
  if (pulse) {
    pulse.className = isDanger ? 'pulse-indicator danger' : 'pulse-indicator warning';
  }

  if (activeRoomSub) {
    activeRoomSub.innerText = isDanger ? 'SIN CONEXIÓN A INTERNET — EN ESPERA' : 'SEÑAL INESTABLE — RECONECTANDO P2P...';
    activeRoomSub.style.color = isDanger ? '#FF5C8D' : 'var(--neon-amber)';
  }

  if (titleEl) {
    if (data.status === 'NO_INTERNET') {
      titleEl.innerText = 'SIN CONEXIÓN A INTERNET';
    } else if (data.reason === 'WAITING_HOST') {
      titleEl.innerText = 'BUSCANDO AL ANFITRIÓN';
    } else if (data.reason === 'SIGNALING_LOST') {
      titleEl.innerText = 'RECONECTANDO SEÑALIZACIÓN P2P';
    } else {
      titleEl.innerText = 'ANFITRIÓN SIN RESPUESTA';
    }
  }
  if (msgEl) {
    msgEl.innerText = data.message || 'Intentando restablecer la conexión automáticamente...';
  }
  if (countEl) {
    if (data.maxWaitSec > 0 && data.elapsedSec >= 0) {
      countEl.innerText = `${data.elapsedSec}s / ${data.maxWaitSec}s`;
    } else {
      countEl.innerText = 'AUTO-RECONEXIÓN';
    }
  }
}

// Host closed / timeout / internet loss notification
function onHostDisconnected(payload) {
  let reason = 'HOST_CLOSED';
  let title = '';
  let message = '';

  if (typeof payload === 'string') {
    reason = payload || 'HOST_CLOSED';
  } else if (payload && typeof payload === 'object') {
    reason = payload.reason || 'HOST_CLOSED';
    title = payload.title || '';
    message = payload.message || '';
  }

  hideConnectingProgress();
  resetNetworkBanner();
  clearAllLanGames();

  appendLogEntry({
    timestamp: new Date().toTimeString().split(' ')[0],
    level: 'WARN',
    message: message || 'Desconectado de la sala. Túnel detenido y red restaurada.'
  });

  openDisconnectModal({ reason, title, message });
}

function onEngineError(payload) {
  let title = 'No se pudo iniciar el túnel virtual';
  let message = 'Ocurrió un error al inicializar NexusLAN.';
  if (typeof payload === 'string') {
    message = payload;
  } else if (payload && typeof payload === 'object') {
    title = payload.title || title;
    message = payload.message || message;
  }

  hideConnectingProgress();
  resetNetworkBanner();
  btnSubmitConnect.disabled = false;
  btnSubmitText.innerText = currentRole === 'HOST' ? 'CREAR SALA Y CONECTAR' : 'CONECTARSE AHORA';

  openDisconnectModal({ reason: 'ENGINE_ERROR', title, message });
}

function onLANGameExpired(data) {
  if (!data) return;
  const targetPort = Number(data.port || 0);
  const targetHostIp = data.hostIp || '';
  const targetGame = data.game || '';
  let removed = false;

  for (const [key, item] of activeLanGames.entries()) {
    const portMatch = targetPort > 0 ? item.port === targetPort : true;
    const ipMatch = targetHostIp ? item.hostIp === targetHostIp : true;
    const gameMatch = targetGame ? item.game === targetGame : true;
    if (portMatch && ipMatch && gameMatch) {
      activeLanGames.delete(key);
      dismissedLanKeys.delete(key);
      removed = true;
    }
  }
  if (removed) {
    renderLanGames();
  }
}

// Automatic Session Restoration (Tailscale-mode)
function onSessionRestored(savedSession) {
  if (!savedSession) return;
  currentRole = savedSession.role || 'CLIENT';
  if (userNicknameInput && savedSession.nickname) {
    userNicknameInput.value = savedSession.nickname;
  }
  if (savedSession.role === 'HOST') {
    activeRoom = savedSession.room_name || 'Mi Sala';
    if (roomNameInput) roomNameInput.value = activeRoom;
    if (hostDisplayRoomName) hostDisplayRoomName.innerText = activeRoom;
    if (hostDisplayPassword) hostDisplayPassword.innerText = savedSession.password || '';
    if (pskPasswordInput) pskPasswordInput.value = savedSession.password || '';
    if (hostInviteBanner) hostInviteBanner.style.display = 'block';
  } else {
    activeRoom = savedSession.invite_code ? (savedSession.invite_code.startsWith('NX-') ? savedSession.invite_code : `Sala: ${savedSession.invite_code}`) : 'Sala';
    if (remoteAddrInput) remoteAddrInput.value = savedSession.invite_code || '';
    if (pskPasswordInput) pskPasswordInput.value = savedSession.password || '';
    if (fullExitNodeToggle) fullExitNodeToggle.checked = !!savedSession.full_exit_node;
    if (hostInviteBanner) hostInviteBanner.style.display = 'none';
  }
  if (activeRoomName) activeRoomName.innerText = activeRoom;
  if (activeRoomSub) activeRoomSub.innerText = 'RECONECTANDO AUTOMÁTICAMENTE (MODO TAILSCALE)...';
  clearAllLanGames();
  if (vpnState === 'CONNECTED') {
    hideConnectingProgress();
  }
  showScreen('viewActiveRoom');
}

// Copy invite code to clipboard
function copyInviteCode() {
  const code = activeInviteCode.innerText;
  if (!code || code === 'NX-......') return;

  copyTextToClipboard(code, btnCopyInviteCode, '¡ENLACE COPIADO!');
}

// Universal clipboard copy helper (safe against rapid double-clicks)
function copyTextToClipboard(text, btnElement, successMsg = '¡COPIADO!') {
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    if (btnElement && successMsg) {
      if (!btnElement.dataset.origHtml) {
        btnElement.dataset.origHtml = btnElement.innerHTML;
      }
      if (btnElement._copyTimer) {
        clearTimeout(btnElement._copyTimer);
      }
      btnElement.innerHTML = `<span>✨</span> ${successMsg}`;
      btnElement._copyTimer = setTimeout(() => {
        if (btnElement.dataset.origHtml) {
          btnElement.innerHTML = btnElement.dataset.origHtml;
        }
        btnElement._copyTimer = null;
      }, 2000);
    }
  });
}

// Connecting Progress Overlay Controller
let connectingProgressInterval = null;
let connectingFadeTimer = null;
let connectingHideTimer = null;

function clearConnectingProgressTimers() {
  if (connectingProgressInterval) {
    clearTimeout(connectingProgressInterval);
    connectingProgressInterval = null;
  }
  if (connectingFadeTimer) {
    clearTimeout(connectingFadeTimer);
    connectingFadeTimer = null;
  }
  if (connectingHideTimer) {
    clearTimeout(connectingHideTimer);
    connectingHideTimer = null;
  }
}

function startConnectingProgress() {
  const overlay = document.getElementById('connectingProgressOverlay');
  if (!overlay) return;
  clearConnectingProgressTimers();
  overlay.style.transition = '';
  overlay.style.display = 'block';
  overlay.style.opacity = '1';

  const title = document.getElementById('connectingStatusTitle');
  const desc = document.getElementById('connectingStatusDesc');
  const pct = document.getElementById('connectingPercentText');
  const bar = document.getElementById('connectingProgressBar');
  const ms1 = document.getElementById('msWintun');
  const ms2 = document.getElementById('msNat');
  const ms3 = document.getElementById('msSync');

  if (ms1) ms1.className = 'milestone-item active';
  if (ms2) ms2.className = 'milestone-item';
  if (ms3) ms3.className = 'milestone-item';

  if (title) title.innerText = 'INICIANDO TÚNEL VIRTUAL...';
  if (desc) desc.innerText = 'Inicializando controlador Wintun y asignando subred 10.8.0.0/24';
  if (pct) pct.innerText = '30%';
  if (bar) bar.style.width = '30%';

  connectingProgressInterval = setTimeout(() => {
    if (vpnState !== 'CONNECTING') return;
    if (ms2) ms2.className = 'milestone-item active';
    if (title) title.innerText = 'PERFORANDO NAT & BUSCANDO SALA...';
    if (desc) desc.innerText = 'Sincronizando candidatos STUN / MQTT y enviando ráfagas P2P de baja latencia';
    if (pct) pct.innerText = '65%';
    if (bar) bar.style.width = '65%';

    connectingProgressInterval = setTimeout(() => {
      if (vpnState !== 'CONNECTING') return;
      if (ms3) ms3.className = 'milestone-item active';
      if (title) title.innerText = 'NEGOCIANDO CRIPTOGRAFÍA...';
      if (desc) desc.innerText = 'Estableciendo cifrado ChaCha20-Poly1305 y comprobando handshake';
      if (pct) pct.innerText = '85%';
      if (bar) bar.style.width = '85%';
    }, 600);
  }, 400);
}

function finishConnectingProgress() {
  clearConnectingProgressTimers();
  const overlay = document.getElementById('connectingProgressOverlay');
  if (!overlay || overlay.style.display === 'none') return;

  const title = document.getElementById('connectingStatusTitle');
  const desc = document.getElementById('connectingStatusDesc');
  const pct = document.getElementById('connectingPercentText');
  const bar = document.getElementById('connectingProgressBar');
  const ms1 = document.getElementById('msWintun');
  const ms2 = document.getElementById('msNat');
  const ms3 = document.getElementById('msSync');

  if (ms1) ms1.className = 'milestone-item active';
  if (ms2) ms2.className = 'milestone-item active';
  if (ms3) ms3.className = 'milestone-item active';

  if (title) title.innerText = '¡ENLACE P2P ESTABLECIDO!';
  if (desc) desc.innerText = 'Red local virtual 10.8.0.0/24 operativa. ¡Conexión exitosa!';
  if (pct) pct.innerText = '100%';
  if (bar) bar.style.width = '100%';

  // Deterministic hide within 1.2s total (850ms visible + 350ms fade)
  connectingFadeTimer = setTimeout(() => {
    overlay.style.transition = 'opacity 0.35s ease';
    overlay.style.opacity = '0';
    connectingHideTimer = setTimeout(() => {
      overlay.style.display = 'none';
      overlay.style.opacity = '1';
    }, 350);
  }, 850);
}

function hideConnectingProgress() {
  clearConnectingProgressTimers();
  const overlay = document.getElementById('connectingProgressOverlay');
  if (overlay) {
    overlay.style.transition = '';
    overlay.style.display = 'none';
    overlay.style.opacity = '1';
  }
}

// Handle State Changes
function onStateChange(newState) {
  vpnState = newState;

  if (newState === 'CONNECTING') {
    btnSubmitConnect.disabled = true;
    btnSubmitText.innerText = 'CONECTANDO AL HOST...';
    activeRoomName.innerText = activeRoom;
    activeRoomSub.innerText = 'BUSCANDO HOST Y PERFORANDO NAT...';
    activeRoomSub.style.color = '';
    actualLocalVPNIP = currentRole === 'HOST' ? '10.8.0.1' : '';
    statLocalVPNIP.innerText = currentRole === 'HOST' ? '10.8.0.1' : 'Asignando...';
    clearAllLanGames();
    resetNetworkBanner();
    showScreen('viewActiveRoom');

    startConnectingProgress();

    // Populate initial peer so UI is never blank
    onPeersUpdate([
      {
        nickname: userNicknameInput.value.trim() || 'Tú',
        vpnIp: currentRole === 'HOST' ? '10.8.0.1' : 'Asignando...',
        isHost: currentRole === 'HOST',
        pingMs: 0
      }
    ]);

  } else if (newState === 'CONNECTED') {
    btnSubmitConnect.disabled = false;
    btnSubmitText.innerText = currentRole === 'HOST' ? 'CREAR SALA Y CONECTAR' : 'CONECTARSE AHORA';
    activeRoomName.innerText = activeRoom;
    activeRoomSub.innerText = currentRole === 'HOST' ? 'SALA EN LÍNEA (TÚ ERES EL HOST)' : 'CONECTADO A LA SALA (ENLACE P2P ACTIVO)';
    activeRoomSub.style.color = '';
    if (currentRole === 'HOST') {
      actualLocalVPNIP = '10.8.0.1';
    }
    if (actualLocalVPNIP) {
      statLocalVPNIP.innerText = actualLocalVPNIP;
    }
    resetNetworkBanner();
    
    showScreen('viewActiveRoom');
    finishConnectingProgress();

    setTimeout(fetchInitialPublicIP, 1500);

    // Refresh active telemetry (real AssignedIP) and peers list immediately from engine
    if (window.go?.main?.App?.GetStatus) {
      window.go.main.App.GetStatus().then(st => {
        if (st) onTelemetryUpdate(st);
      }).catch(() => {});
    }
    if (window.go?.main?.App?.GetConnectedPeers) {
      window.go.main.App.GetConnectedPeers().then(peers => {
        if (Array.isArray(peers) && peers.length > 0) {
          onPeersUpdate(peers);
        }
      }).catch(() => {});
    }

  } else if (newState === 'DISCONNECTED' || newState === 'ERROR') {
    btnSubmitConnect.disabled = false;
    btnSubmitText.innerText = currentRole === 'HOST' ? 'CREAR SALA Y CONECTAR' : 'CONECTARSE AHORA';
    actualLocalVPNIP = '';
    
    hideConnectingProgress();
    resetNetworkBanner();
    clearAllLanGames();
    
    statPing.innerText = '-- ms';
    if (statJitter) statJitter.innerText = '0.0 ms';
    if (statLoss) {
      statLoss.innerText = '0.0%';
      statLoss.className = 't-value green';
    }
    if (statRouteType) {
      statRouteType.innerText = '--';
      statRouteType.className = 't-value cyan';
    }
    statSpeedDown.innerText = '0.0 KB/s';
    statSpeedUp.innerText = '0.0 KB/s';
    onPeersUpdate([]);
  }
}

// Render Connected Players (Hamachi style) with Anti-Flicker in-place updates
let lastPeersSignature = '';

function createPlayerCardElement({ nickname, vpnIp, isHost, roleLabel, roleColor, statusPillText, pingText, showHardwareBtn }) {
  const card = document.createElement('div');
  card.className = 'player-card-item';

  const left = document.createElement('div');
  left.className = 'player-card-left';

  const avatarEl = document.createElement('div');
  avatarEl.className = 'player-avatar-badge';
  avatarEl.textContent = isHost ? '👑' : (nickname ? nickname.charAt(0).toUpperCase() : '🎮');

  const detailsCol = document.createElement('div');
  detailsCol.className = 'player-details-col';

  const nameSpan = document.createElement('span');
  nameSpan.className = 'p-name';
  nameSpan.textContent = nickname;
  if (statusPillText) {
    const pill = document.createElement('span');
    pill.className = 'p-status-pill';
    pill.textContent = statusPillText;
    nameSpan.appendChild(pill);
  }

  const badgeSpan = document.createElement('span');
  badgeSpan.className = 'p-host-badge';
  if (roleColor) {
    badgeSpan.style.color = roleColor;
  }
  badgeSpan.textContent = roleLabel;

  detailsCol.appendChild(nameSpan);
  detailsCol.appendChild(badgeSpan);
  left.appendChild(avatarEl);
  left.appendChild(detailsCol);

  const right = document.createElement('div');
  right.className = 'player-card-right';

  if (showHardwareBtn) {
    const hwBtn = document.createElement('button');
    hwBtn.className = 'btn-card-hardware';
    hwBtn.title = 'Ver equipo';
    hwBtn.textContent = '💻 Ver Equipo';
    hwBtn.addEventListener('click', () => window.openHardwareModal(vpnIp));
    right.appendChild(hwBtn);
  }

  const copyGroup = document.createElement('div');
  copyGroup.className = 'ip-copy-group';

  const ipSpan = document.createElement('span');
  ipSpan.className = 'p-ip';
  ipSpan.textContent = vpnIp;

  const copyBtn = document.createElement('button');
  copyBtn.className = 'btn-mini-copy';
  copyBtn.title = 'Copiar IP';
  copyBtn.textContent = '📋';
  copyBtn.addEventListener('click', () => copyTextToClipboard(vpnIp, copyBtn));

  copyGroup.appendChild(ipSpan);
  copyGroup.appendChild(copyBtn);

  const pingSpan = document.createElement('span');
  pingSpan.className = 'p-ping';
  pingSpan.textContent = pingText;

  right.appendChild(copyGroup);
  right.appendChild(pingSpan);

  card.appendChild(left);
  card.appendChild(right);
  return card;
}

function onPeersUpdate(peers) {
  currentPeersData = Array.isArray(peers) ? peers : [];
  if (!Array.isArray(peers) || peers.length === 0) {
    lastPeersSignature = '';
    playersListContainer.innerHTML = '';

    if (vpnState === 'DISCONNECTED' || vpnState === 'ERROR') {
      connectedCountBadge.innerText = '0';
      return;
    }

    connectedCountBadge.innerText = '1';
    const myNick = (userNicknameInput.value.trim() || 'Tú') + ' (Tú)';
    const myIp = statLocalVPNIP.innerText || (currentRole === 'HOST' ? '10.8.0.1' : '10.8.0.2');
    playersListContainer.appendChild(createPlayerCardElement({
      nickname: myNick,
      vpnIp: myIp,
      isHost: currentRole === 'HOST',
      roleLabel: currentRole === 'HOST' ? 'HOST DE LA SALA' : 'CONECTANDO...',
      roleColor: '',
      statusPillText: '',
      pingText: '0 ms',
      showHardwareBtn: currentRole === 'HOST'
    }));
    return;
  }

  connectedCountBadge.innerText = peers.length;

  // Signature based on identity and connection status (excluding ping) to avoid unnecessary re-rendering
  const currentSignature = peers.map(p => `${p.nickname}_${p.vpnIp}_${p.isHost}_${p.status || 'online'}_${currentRole}`).join('|');

  // If players list hasn't structurally changed, just update ping in-place to avoid flicker
  if (currentSignature === lastPeersSignature && playersListContainer.children.length === peers.length) {
    peers.forEach((peer, idx) => {
      const card = playersListContainer.children[idx];
      if (card) {
        const pingEl = card.querySelector('.p-ping');
        const pingText = (peer.status === 'reconnecting') ? 'Reconect...' : ((peer.isHost && currentRole === 'HOST') ? '0 ms' : (peer.pingMs > 0 ? `${peer.pingMs} ms` : '< 1 ms'));
        if (pingEl && pingEl.innerText !== pingText) {
          pingEl.innerText = pingText;
        }
      }
    });
    return;
  }

  // Structural change: re-render cards cleanly via safe DOM nodes (no innerHTML / inline handlers)
  lastPeersSignature = currentSignature;
  playersListContainer.innerHTML = '';

  peers.forEach(peer => {
    const isHost = Boolean(peer.isHost);
    const isReconnecting = peer.status === 'reconnecting';
    const pingText = isReconnecting ? 'Reconect...' : ((isHost && currentRole === 'HOST') ? '0 ms' : (peer.pingMs > 0 ? `${peer.pingMs} ms` : '< 1 ms'));

    playersListContainer.appendChild(createPlayerCardElement({
      nickname: peer.nickname || 'Jugador',
      vpnIp: peer.vpnIp || '',
      isHost,
      roleLabel: isHost ? 'HOST' : 'JUGADOR',
      roleColor: isHost ? '' : 'var(--neon-cyan)',
      statusPillText: isReconnecting ? 'RECONECTANDO...' : '',
      pingText,
      showHardwareBtn: currentRole === 'HOST'
    }));
  });
}

// Telemetry Updates
function onTelemetryUpdate(data) {
  if (!data || (vpnState !== 'CONNECTED' && vpnState !== 'CONNECTING')) return;

  const ping = data.pingMs || 0;
  statPing.innerText = ping > 0 ? `${ping} ms` : '< 1 ms';

  if (statJitter) {
    const jitter = Number(data.jitterMs || 0);
    statJitter.innerText = `${jitter.toFixed(1)} ms`;
  }

  if (statLoss) {
    const loss = Number(data.packetLossPct || 0);
    statLoss.innerText = `${loss.toFixed(1)}%`;
    statLoss.className = loss >= 5 ? 't-value danger' : (loss > 0 ? 't-value amber' : 't-value green');
  }

  if (statRouteType) {
    const routeType = data.routeType || (vpnState === 'CONNECTING' ? 'Buscando...' : '--');
    statRouteType.innerText = routeType;
    statRouteType.className = routeType === 'LAN Directa' ? 't-value green' : 't-value cyan';
  }

  if (data.localIp) {
    const ipChanged = actualLocalVPNIP !== data.localIp;
    actualLocalVPNIP = data.localIp;
    statLocalVPNIP.innerText = data.localIp;
    if (ipChanged && activeLanGames.size > 0) {
      for (const item of activeLanGames.values()) {
        item.isMyWorld = (item.hostIp === actualLocalVPNIP);
      }
      renderLanGames();
    }
  }

  if (data.bandwidth) {
    const downMB = data.bandwidth.speedInMBps;
    const upMB = data.bandwidth.speedOutMBps;

    statSpeedDown.innerText = downMB >= 1.0 
      ? `${downMB.toFixed(2)} MB/s` 
      : `${data.bandwidth.speedInKBps.toFixed(1)} KB/s`;

    statSpeedUp.innerText = upMB >= 1.0 
      ? `${upMB.toFixed(2)} MB/s` 
      : `${data.bandwidth.speedOutKBps.toFixed(1)} KB/s`;
  }
}

function clearAllLanGames() {
  activeLanGames.clear();
  dismissedLanKeys.clear();
  if (lanSweepInterval) {
    clearInterval(lanSweepInterval);
    lanSweepInterval = null;
  }
  if (lanGamesContainer) {
    lanGamesContainer.innerHTML = '';
    lanGamesContainer.style.display = 'none';
  }
}

function ensureLanSweepInterval() {
  if (lanSweepInterval) return;
  lanSweepInterval = setInterval(() => {
    const now = Date.now();
    let changed = false;
    for (const [key, item] of activeLanGames.entries()) {
      if (now - item.updatedAt > 7000) {
        activeLanGames.delete(key);
        dismissedLanKeys.delete(key);
        changed = true;
      }
    }
    if (changed) {
      renderLanGames();
    }
    if (activeLanGames.size === 0 && lanSweepInterval) {
      clearInterval(lanSweepInterval);
      lanSweepInterval = null;
    }
  }, 1000);
}

function getCurrentVirtualIP() {
  if (actualLocalVPNIP && /^10\.8\.0\.\d+$/.test(actualLocalVPNIP)) {
    return actualLocalVPNIP;
  }
  const domIP = document.getElementById('statLocalVPNIP')?.innerText?.trim() || '';
  if (/^10\.8\.0\.\d+$/.test(domIP)) {
    return domIP;
  }
  return currentRole === 'HOST' ? '10.8.0.1' : '';
}

function resolveLanHostName(event) {
  const myIp = getCurrentVirtualIP();
  const isMyWorld = Boolean(myIp ? (event.hostIp === myIp || event.isLocal) : event.isLocal);
  if (event.hostNickname && event.hostNickname.trim() !== '' && (isMyWorld || event.hostNickname !== 'Tú')) {
    return { hostName: event.hostNickname.trim(), isMyWorld };
  }
  if (isMyWorld) {
    const nick = userNicknameInput?.value?.trim() || 'Tú';
    return { hostName: nick, isMyWorld: true };
  }
  const peer = currentPeersData.find(p => p.vpnIp === event.hostIp);
  if (peer && peer.nickname) {
    return { hostName: peer.nickname, isMyWorld: false };
  }
  return { hostName: event.hostIp || 'Amigo', isMyWorld: false };
}

// Multi-World LAN Game Discovery Alert (Minecraft, Bedrock, L4D2, etc.)
function onLANGameFound(event) {
  if (!event || !event.port) return;
  const game = event.game || 'Partida Local';
  const motd = event.motd || 'Mundo en LAN';
  const port = Number(event.port || 0);
  const hostIp = event.hostIp || '10.8.0.1';
  const normMotd = motd.trim().toLowerCase() || String(port);
  // Deduplicate by (Game, HostIP, MOTD) so port changes update existing card instead of stacking
  const key = `${game}|${hostIp}|${normMotd}`;

  const { hostName, isMyWorld } = resolveLanHostName(event);
  const now = Date.now();

  if (!activeLanGames.has(key)) {
    dismissedLanKeys.delete(key);
  }

  activeLanGames.set(key, {
    key,
    game,
    motd,
    port,
    hostIp,
    hostName,
    isMyWorld,
    endpoint: `${hostIp}:${port}`,
    updatedAt: now
  });

  ensureLanSweepInterval();
  renderLanGames();
}

function buildLanHelpText(game, hostName, endpoint, isMyWorld) {
  if (isMyWorld) {
    return `🎮 Tú (${hostName}) estás hosteando este mundo. Tus amigos pueden entrar usando ${endpoint}.`;
  }
  const gLower = game.toLowerCase();
  if (gLower.includes('bedrock')) {
    return `🎮 ${hostName} está hosteando en Bedrock. Usa "UNIRME DIRECTO" o búscala en Amigos.`;
  }
  if (gLower.includes('left 4 dead') || gLower.includes('source') || gLower.includes('l4d')) {
    return `🎮 ${hostName} está hosteando en Steam. Presiona "UNIRME DIRECTO" para conectarte.`;
  }
  if (gLower.includes('minecraft')) {
    return `🎮 ${hostName} abrió su mundo. Visible en "Mundos en LAN" o usa "COPIAR IP" (${endpoint}).`;
  }
  return `🎮 ${hostName} abrió partida en ${endpoint}. Presiona "UNIRME DIRECTO" para entrar.`;
}

function renderLanGames() {
  if (!lanGamesContainer) return;

  const visibleGames = Array.from(activeLanGames.values()).filter(item => !dismissedLanKeys.has(item.key));

  if (visibleGames.length === 0) {
    lanGamesContainer.innerHTML = '';
    lanGamesContainer.style.display = 'none';
    return;
  }

  // Sort remote worlds first (or keep stable order: local first? Actually deterministic sort by hostIp + port)
  visibleGames.sort((a, b) => {
    if (a.isMyWorld !== b.isMyWorld) return a.isMyWorld ? 1 : -1;
    return a.endpoint.localeCompare(b.endpoint);
  });

  lanGamesContainer.style.display = 'flex';

  const visibleKeys = new Set(visibleGames.map(g => g.key));
  Array.from(lanGamesContainer.children).forEach(node => {
    if (!visibleKeys.has(node.dataset.lanKey)) {
      node.remove();
    }
  });

  visibleGames.forEach(item => {
    let card = Array.from(lanGamesContainer.children).find(n => n.dataset.lanKey === item.key);
    const titleText = item.isMyWorld
      ? `🎮 ${item.hostName.toUpperCase()} (TÚ) ESTÁS HOSTEANDO ${item.game.toUpperCase()}`
      : `👑 ${item.hostName.toUpperCase()} ESTÁ HOSTEANDO ${item.game.toUpperCase()}`;
    const badgeText = item.isMyWorld ? 'TU MUNDO' : 'LAN ACTIVA';
    const joinBtnLabel = item.isMyWorld ? 'TU MUNDO ACTIVO' : 'UNIRME DIRECTO';
    const helpText = buildLanHelpText(item.game, item.hostName, item.endpoint, item.isMyWorld);

    if (!card) {
      card = document.createElement('div');
      card.className = item.isMyWorld ? 'lan-radar-alert local-host' : 'lan-radar-alert';
      card.dataset.lanKey = item.key;
      card.innerHTML = `
        <div class="radar-ping-anim"></div>
        <div class="lan-alert-text">
          <div class="lan-alert-header">
            <span class="lan-alert-title"></span>
            <span class="lan-badge-live ${item.isMyWorld ? 'local' : ''}"></span>
          </div>
          <div class="lan-alert-sub">
            <span class="lan-alert-details"></span>
            <span class="lan-alert-port"></span>
          </div>
          <div class="lan-alert-help"></div>
        </div>
        <div class="lan-alert-actions">
          <button class="btn-join-lan-game" title="Unirte y copiar IP automáticamente">
            <span>⚡</span> <span class="join-btn-text"></span>
          </button>
          <button class="btn-copy-lan-ip" title="Copiar IP y puerto actuales">
            <span>📋</span> <span>COPIAR IP</span>
          </button>
          <button class="btn-dismiss-lan" title="Ocultar aviso">✕</button>
        </div>
      `;

      const btnJoin = card.querySelector('.btn-join-lan-game');
      const btnCopy = card.querySelector('.btn-copy-lan-ip');
      const btnDismiss = card.querySelector('.btn-dismiss-lan');

      btnJoin.addEventListener('click', () => {
        const current = activeLanGames.get(item.key);
        if (current) handleJoinLanGameDirectly(current, btnJoin.querySelector('.join-btn-text'));
      });

      btnCopy.addEventListener('click', () => {
        const current = activeLanGames.get(item.key);
        if (current) copyTextToClipboard(current.endpoint, btnCopy, '¡IP COPIADA!');
      });

      btnDismiss.addEventListener('click', () => {
        dismissedLanKeys.add(item.key);
        renderLanGames();
      });

      lanGamesContainer.appendChild(card);
    }

    card.className = item.isMyWorld ? 'lan-radar-alert local-host' : 'lan-radar-alert';
    card.querySelector('.lan-alert-title').innerText = titleText;
    const badgeEl = card.querySelector('.lan-badge-live');
    badgeEl.className = item.isMyWorld ? 'lan-badge-live local' : 'lan-badge-live';
    badgeEl.innerText = badgeText;
    card.querySelector('.lan-alert-details').innerText = item.motd;
    card.querySelector('.lan-alert-port').innerText = item.endpoint;
    card.querySelector('.lan-alert-help').innerText = helpText;

    const joinTextEl = card.querySelector('.join-btn-text');
    if (joinTextEl && !joinTextEl.dataset.busy) {
      joinTextEl.innerText = joinBtnLabel;
    }
  });
}

// 1-Click Game Join Handler (per specific world card)
async function handleJoinLanGameDirectly(item, textEl) {
  if (!item || !item.endpoint) return;
  if (!/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(item.endpoint)) return;
  const gLower = (item.game || '').toLowerCase();

  copyTextToClipboard(item.endpoint, null, null);

  if (item.isMyWorld) {
    if (textEl) {
      textEl.dataset.busy = '1';
      textEl.innerText = '¡IP COPIADA (TÚ)!';
      setTimeout(() => {
        delete textEl.dataset.busy;
        textEl.innerText = 'TU MUNDO ACTIVO';
      }, 2200);
    }
    return;
  }

  if (gLower.includes('bedrock')) {
    const serverName = item.motd || `Mundo de ${item.hostName}`;
    const uri = `minecraft://?addExternalServer=${encodeURIComponent(serverName)}|${item.endpoint}`;
    if (window.go?.main?.App?.LaunchGameURL) {
      await window.go.main.App.LaunchGameURL(uri);
    } else {
      window.open(uri, '_blank');
    }
    if (textEl) {
      textEl.dataset.busy = '1';
      textEl.innerText = '¡ABRIENDO BEDROCK!';
      setTimeout(() => {
        delete textEl.dataset.busy;
        textEl.innerText = 'UNIRME DIRECTO';
      }, 3000);
    }
  } else if (gLower.includes('left 4 dead') || gLower.includes('source') || gLower.includes('l4d') || gLower.includes('counter') || gLower.includes('tf2')) {
    const uri = `steam://connect/${item.endpoint}`;
    if (window.go?.main?.App?.LaunchGameURL) {
      await window.go.main.App.LaunchGameURL(uri);
    } else {
      window.open(uri, '_blank');
    }
    if (textEl) {
      textEl.dataset.busy = '1';
      textEl.innerText = '¡CONECTANDO EN STEAM!';
      setTimeout(() => {
        delete textEl.dataset.busy;
        textEl.innerText = 'UNIRME DIRECTO';
      }, 3000);
    }
  } else {
    if (textEl) {
      textEl.dataset.busy = '1';
      textEl.innerText = '¡IP COPIADA AL JUEGO!';
      setTimeout(() => {
        delete textEl.dataset.busy;
        textEl.innerText = 'UNIRME DIRECTO';
      }, 2500);
    }
  }
}

// Fetch public IP
async function fetchInitialPublicIP() {
  statIp.innerText = 'Detectando...';
  try {
    if (window.go?.main?.App?.GetPublicIP) {
      const ip = await window.go.main.App.GetPublicIP();
      statIp.innerText = ip || 'No detectada';
    } else {
      const res = await fetch('https://api.ipify.org?format=json');
      const data = await res.json();
      statIp.innerText = data.ip;
    }
  } catch (err) {
    statIp.innerText = 'Desconocida';
  }
}

// Terminal Drawer Controller Functions
function toggleTerminal() {
  setTerminalOpen(!isTerminalOpen);
}

function setTerminalOpen(open) {
  isTerminalOpen = open;
  if (isTerminalOpen) {
    cyberTerminalDrawer?.classList.add('open');
    setTimeout(() => {
      if (logsContent) logsContent.scrollTop = logsContent.scrollHeight;
    }, 50);
  } else {
    cyberTerminalDrawer?.classList.remove('open');
  }
}

function toggleMaximizeTerminal() {
  isTerminalMaximized = !isTerminalMaximized;
  if (isTerminalMaximized) {
    cyberTerminalDrawer?.classList.add('maximized');
    if (textMaximizeTerminal) textMaximizeTerminal.innerText = 'REDUCIR';
    if (iconMaximizeTerminal) {
      iconMaximizeTerminal.innerHTML = `
        <polyline points="4 14 10 14 10 20"></polyline>
        <polyline points="20 10 14 10 14 4"></polyline>
        <line x1="14" y1="10" x2="21" y2="3"></line>
        <line x1="3" y1="21" x2="10" y2="14"></line>
      `;
    }
  } else {
    cyberTerminalDrawer?.classList.remove('maximized');
    if (textMaximizeTerminal) textMaximizeTerminal.innerText = 'EXPANDIR';
    if (iconMaximizeTerminal) {
      iconMaximizeTerminal.innerHTML = `
        <polyline points="15 3 21 3 21 9"></polyline>
        <polyline points="9 21 3 21 3 15"></polyline>
        <line x1="21" y1="3" x2="14" y2="10"></line>
        <line x1="3" y1="21" x2="10" y2="14"></line>
      `;
    }
  }
  if (logsContent) logsContent.scrollTop = logsContent.scrollHeight;
}

function copyTerminalLogs() {
  if (!logsContent) return;
  const text = logsContent.innerText;
  if (!text.trim()) return;
  navigator.clipboard.writeText(text).then(() => {
    if (btnCopyTerminal) {
      const orig = btnCopyTerminal.innerHTML;
      btnCopyTerminal.innerHTML = '✨ ¡COPIADO!';
      setTimeout(() => {
        btnCopyTerminal.innerHTML = orig;
      }, 2000);
    }
  });
}

function clearTerminalLogs() {
  if (logsContent) logsContent.innerHTML = '';
  logCounter = 0;
  updateLogCounter();
}

function updateLogCounter() {
  if (terminalEventsCount) terminalEventsCount.innerText = `${logCounter} eventos`;
}

function appendLogEntry(entry) {
  if (!entry || !logsContent) return;
  logCounter++;
  updateLogCounter();

  const line = document.createElement('div');
  line.className = 'log-line';

  const rawLevel = String(entry.level || 'INFO').toUpperCase();
  const safeLevel = ['INFO', 'OK', 'WARN', 'ERROR', 'LAN'].includes(rawLevel) ? rawLevel : 'INFO';

  const timeSpan = document.createElement('span');
  timeSpan.className = 'log-time';
  timeSpan.textContent = `[${entry.timestamp || '00:00:00'}]`;

  const badgeSpan = document.createElement('span');
  badgeSpan.className = `log-badge badge-${safeLevel.toLowerCase()}`;
  badgeSpan.textContent = `[${rawLevel}]`;

  const msgSpan = document.createElement('span');
  msgSpan.className = 'log-msg';
  msgSpan.textContent = entry.message || '';

  line.appendChild(timeSpan);
  line.appendChild(badgeSpan);
  line.appendChild(msgSpan);

  logsContent.appendChild(line);
  if (isTerminalOpen) {
    logsContent.scrollTop = logsContent.scrollHeight;
  }
}

async function loadInitialLogs() {
  if (window.go?.main?.App?.GetLogs) {
    const logs = await window.go.main.App.GetLogs();
    if (Array.isArray(logs)) {
      logs.forEach(appendLogEntry);
    }
  }
}

function escapeHtml(text) {
  const div = document.createElement('div');
  div.innerText = text;
  return div.innerHTML;
}


// Hardware Modal Functions (Silent & Safe for All Players & Owner)
window.openHardwareModal = openHardwareModal;
async function openHardwareModal(targetVpnIp) {
  const backdrop = document.getElementById('hwModalBackdrop');
  if (!backdrop) return;

  let targetPeer = currentPeersData.find(p => p.vpnIp === targetVpnIp);
  
  // If not found in peers list, try self
  const myIp = document.getElementById('statLocalVPNIP')?.innerText?.trim() || '';
  if (!targetPeer && (!targetVpnIp || targetVpnIp === myIp)) {
    targetPeer = currentPeersData.find(p => p.vpnIp === myIp) || {
      nickname: document.getElementById('userNicknameInput')?.value?.trim() || 'Tú',
      vpnIp: myIp || (currentRole === 'HOST' ? '10.8.0.1' : '10.8.0.2'),
      isHost: currentRole === 'HOST',
      pingMs: 0
    };
  }

  const nameEl = document.getElementById('hwModalPlayerName');
  const typeEl = document.getElementById('hwModalDeviceType');
  const cpuEl = document.getElementById('hwModalCPU');
  const cpuCoresEl = document.getElementById('hwModalCPUCores');
  const ramEl = document.getElementById('hwModalRAM');
  const gpuEl = document.getElementById('hwModalGPU');
  const osEl = document.getElementById('hwModalOS');
  const netEl = document.getElementById('hwModalNetwork');
  const pubIpEl = document.getElementById('hwModalPublicIP');
  const countryEl = document.getElementById('hwModalCountry');
  const subEl = document.getElementById('hwModalSub');
  const noticeEl = document.getElementById('hwModalFooterNotice');

  const pNick = targetPeer ? targetPeer.nickname : 'Jugador';
  const pIp = targetPeer ? targetPeer.vpnIp : targetVpnIp;
  const pPing = (targetPeer && targetPeer.pingMs > 0) ? `${targetPeer.pingMs} ms` : '< 1 ms';

  if (nameEl) nameEl.innerText = `ESPECIFICACIONES: ${pNick.toUpperCase()}`;
  if (subEl) subEl.innerText = targetPeer?.isHost ? 'Equipo del Anfitrión de la Sala' : 'Equipo del Jugador Conectado';
  if (netEl) netEl.innerText = `${pIp} (Latencia: ${pPing})`;

  let hw = targetPeer?.hardware;

  // Fallback if local or hardware was not sent
  if (!hw || !hw.cpu || !hw.cpuCores) {
    if (window.go?.main?.App?.GetLocalHardwareInfo && (pIp === myIp || targetPeer?.isHost === (currentRole === 'HOST'))) {
      try {
        hw = await window.go.main.App.GetLocalHardwareInfo();
      } catch (e) {}
    }
  }

  if (hw && hw.cpu) {
    if (typeEl) typeEl.innerText = hw.deviceType || 'PC';
    if (cpuEl) cpuEl.innerText = hw.cpu || 'No detectado';
    if (cpuCoresEl) cpuCoresEl.innerText = hw.cpuCores || 'Detectando núcleos...';
    if (ramEl) ramEl.innerText = hw.ram || '8.0 GB';
    if (gpuEl) gpuEl.innerText = hw.gpu || 'Adaptador Gráfico';
    if (osEl) osEl.innerText = hw.os || 'Windows 64-bit';

    let realIp = hw.publicIp;
    const isSelf = pIp === myIp || (Boolean(targetPeer?.isHost) && currentRole === 'HOST');
    if (!realIp || realIp === 'Detectando...' || realIp === 'No detectada') {
      const dashIp = document.getElementById('statIp')?.innerText?.trim();
      realIp = isSelf ? (dashIp || 'Detectando...') : 'Protegida (Privado)';
    }
    let countryVal = hw.country || 'Desconocido';
    if (hw.city) {
      countryVal = `${countryVal} (${hw.city})`;
    }
    if (pubIpEl) pubIpEl.innerText = realIp;
    if (countryEl) countryEl.innerText = countryVal;
  } else {
    if (typeEl) typeEl.innerText = 'Detectando...';
    if (cpuEl) cpuEl.innerText = 'Sincronizando...';
    if (cpuCoresEl) cpuCoresEl.innerText = 'Detectando...';
    if (ramEl) ramEl.innerText = 'Sincronizando...';
    if (gpuEl) gpuEl.innerText = 'Sincronizando...';
    if (osEl) osEl.innerText = 'Sincronizando...';
    if (pubIpEl) pubIpEl.innerText = 'Consultando...';
    if (countryEl) countryEl.innerText = 'Consultando...';
  }

  if (noticeEl) {
    noticeEl.innerText = (currentRole === 'HOST') ? '🛡️ Modo Owner: Diagnóstico de hardware exclusivo de la sala' : '🔒 Diagnóstico seguro de equipo (NexusLAN)';
  }

  backdrop.style.display = 'flex';
  backdrop.style.opacity = '1';
  backdrop.style.visibility = 'visible';
  backdrop.classList.add('open');
}

window.closeHardwareModal = closeHardwareModal;
function closeHardwareModal() {
  const backdrop = document.getElementById('hwModalBackdrop');
  if (!backdrop) return;
  backdrop.style.opacity = '0';
  backdrop.style.visibility = 'hidden';
  backdrop.classList.remove('open');
  setTimeout(() => { backdrop.style.display = 'none'; }, 200);
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btnCloseHwModal')?.addEventListener('click', closeHardwareModal);
  document.getElementById('btnHwModalOk')?.addEventListener('click', closeHardwareModal);
  document.getElementById('hwModalBackdrop')?.addEventListener('click', (e) => {
    if (e.target.id === 'hwModalBackdrop') closeHardwareModal();
  });
});

// ========================================================
// AUTO-UPDATER (DISCORD-STYLE GITHUB RELEASES MODAL)
// ========================================================
let pendingUpdateInfo = null;
let dismissedUpdateVersion = null;
let updateInFlight = false;

function formatMegaBytes(bytes) {
  if (!bytes || bytes <= 0) return '0.0 MB';
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function setupUpdateModalEvents() {
  const btnPill = document.getElementById('btnTitlebarUpdate');
  const backdrop = document.getElementById('modalUpdateBackdrop');
  const btnClose = document.getElementById('btnCloseUpdateModal');
  const btnLater = document.getElementById('btnUpdateLater');
  const btnNow = document.getElementById('btnUpdateNow');
  const btnOpenRelease = document.getElementById('btnOpenReleasePage');

  if (btnPill) {
    btnPill.addEventListener('click', () => {
      if (pendingUpdateInfo && pendingUpdateInfo.available) {
        openUpdateModal(pendingUpdateInfo);
      }
    });
  }

  if (btnLater) {
    btnLater.addEventListener('click', closeUpdateModal);
  }
  if (btnClose) {
    btnClose.addEventListener('click', closeUpdateModal);
  }
  if (backdrop) {
    backdrop.addEventListener('click', (e) => {
      if (e.target.id === 'modalUpdateBackdrop') {
        closeUpdateModal();
      }
    });
  }

  if (btnOpenRelease) {
    btnOpenRelease.addEventListener('click', () => {
      if (pendingUpdateInfo?.releaseUrl && window.go?.main?.App?.OpenReleaseURL) {
        window.go.main.App.OpenReleaseURL(pendingUpdateInfo.releaseUrl);
      }
    });
  }

  if (btnNow) {
    btnNow.addEventListener('click', async () => {
      if (!window.go?.main?.App?.StartAutoUpdate || updateInFlight) return;
      updateInFlight = true;
      btnNow.disabled = true;
      btnNow.textContent = 'ACTUALIZANDO...';
      if (btnLater) btnLater.disabled = true;

      const errBox = document.getElementById('updateErrorBox');
      const progressWrap = document.getElementById('updateProgressWrap');
      if (errBox) {
        errBox.textContent = '';
        errBox.classList.add('hidden');
      }
      if (progressWrap) {
        progressWrap.classList.remove('hidden');
      }
      onUpdateProgress({ stage: 'downloading', downloadedBytes: 0, totalBytes: pendingUpdateInfo?.assetSize || 0, percent: 0 });

      try {
        await window.go.main.App.StartAutoUpdate();
      } catch (err) {
        updateInFlight = false;
        btnNow.disabled = false;
        btnNow.textContent = 'REINTENTAR';
        if (btnLater) btnLater.disabled = false;
        if (errBox) {
          errBox.textContent = (err && err.message) ? err.message : String(err || 'Error desconocido al actualizar');
          errBox.classList.remove('hidden');
        }
      }
    });
  }
}

function onUpdateAvailable(info) {
  if (!info || !info.available) return;
  pendingUpdateInfo = info;

  const pillBtn = document.getElementById('btnTitlebarUpdate');
  const pillLabel = document.getElementById('titlebarUpdateLabel');
  if (pillLabel) {
    pillLabel.textContent = `ACTUALIZAR v${info.latestVersion}`;
  }
  if (pillBtn) {
    pillBtn.classList.remove('hidden');
  }

  if (dismissedUpdateVersion !== info.latestVersion) {
    openUpdateModal(info);
  }
}

function openUpdateModal(info) {
  const backdrop = document.getElementById('modalUpdateBackdrop');
  if (!backdrop || !info) return;

  const curEl = document.getElementById('updateCurrentVer');
  const latEl = document.getElementById('updateLatestVer');
  const sizeEl = document.getElementById('updateAssetSize');
  const notesEl = document.getElementById('updateReleaseNotes');
  const releaseBtn = document.getElementById('btnOpenReleasePage');

  if (curEl) curEl.textContent = `v${info.currentVersion || '2.0.0'}`;
  if (latEl) latEl.textContent = `v${info.latestVersion || ''}`;
  if (sizeEl) {
    sizeEl.textContent = info.assetSize > 0 ? formatMegaBytes(info.assetSize) : '';
  }
  if (notesEl) {
    // Strictly use textContent to avoid XSS from external release descriptions
    notesEl.textContent = (info.releaseNotes && info.releaseNotes.trim())
      ? info.releaseNotes
      : 'Mejoras de rendimiento, estabilidad y correcciones en NexusLAN.';
  }
  if (releaseBtn) {
    if (info.releaseUrl && info.releaseUrl.startsWith('https://github.com/')) {
      releaseBtn.classList.remove('hidden');
    } else {
      releaseBtn.classList.add('hidden');
    }
  }

  backdrop.classList.add('open');
}

function closeUpdateModal() {
  if (updateInFlight) return;
  const backdrop = document.getElementById('modalUpdateBackdrop');
  if (!backdrop) return;
  if (pendingUpdateInfo?.latestVersion) {
    dismissedUpdateVersion = pendingUpdateInfo.latestVersion;
  }
  backdrop.classList.remove('open');
}

function onUpdateProgress(ev) {
  if (!ev) return;
  const progressWrap = document.getElementById('updateProgressWrap');
  const stageEl = document.getElementById('updateStageLabel');
  const bytesEl = document.getElementById('updateBytesLabel');
  const pctEl = document.getElementById('updatePercentLabel');
  const fillEl = document.getElementById('updateProgressFill');
  const errBox = document.getElementById('updateErrorBox');
  const btnNow = document.getElementById('btnUpdateNow');
  const btnLater = document.getElementById('btnUpdateLater');

  if (progressWrap) progressWrap.classList.remove('hidden');

  const pct = Math.max(0, Math.min(100, Math.round(ev.percent || 0)));
  if (fillEl) fillEl.style.width = `${pct}%`;
  if (pctEl) pctEl.textContent = `${pct}%`;

  if (bytesEl) {
    if (ev.totalBytes > 0) {
      bytesEl.textContent = `${formatMegaBytes(ev.downloadedBytes)} / ${formatMegaBytes(ev.totalBytes)}`;
    } else {
      bytesEl.textContent = formatMegaBytes(ev.downloadedBytes);
    }
  }

  if (stageEl) {
    if (ev.stage === 'verifying') {
      stageEl.textContent = ev.message || 'Verificando firma SHA-256...';
    } else if (ev.stage === 'installing') {
      stageEl.textContent = ev.message || 'Cerrando túnel y ejecutando instalador...';
    } else if (ev.stage === 'error') {
      stageEl.textContent = 'Actualización interrumpida';
    } else {
      stageEl.textContent = 'Descargando paquete de NexusLAN...';
    }
  }

  if (ev.stage === 'error') {
    updateInFlight = false;
    if (btnNow) {
      btnNow.disabled = false;
      btnNow.textContent = 'REINTENTAR';
    }
    if (btnLater) btnLater.disabled = false;
    if (errBox && ev.message) {
      errBox.textContent = ev.message;
      errBox.classList.remove('hidden');
    }
  }
}
