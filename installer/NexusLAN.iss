; ============================================================================
; NexusLAN 2.0.0 - Instalador Oficial Inno Setup
; Arquitectura: GUI sin UAC (asInvoker) + Servicio Windows (LocalSystem)
; Reemplaza al instalador Go para eliminar falsos positivos heuristicos AV.
; ============================================================================

#define MyAppName "NexusLAN"
#define MyAppVersion "2.0.3"
#define MyAppPublisher "NexusLAN"
#define MyAppURL "https://github.com/J7pultra/NexusLang"
#define MyAppExeName "NexusLAN.exe"
#define MyServiceExeName "NexusLANService.exe"
#define MyServiceName "NexusLANService"

[Setup]
AppId={{E053F312-7013-4A6C-9407-742880B952BC}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\build\bin
OutputBaseFilename=NexusLAN_Instalador
SetupIconFile=..\build\windows\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} - Red Gamer P2P & ExitNode
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

; Metadatos PE completos del instalador
VersionInfoVersion=2.0.0.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Instalador Oficial de NexusLAN - Red Gamer P2P y ExitNode
VersionInfoProductName={#MyAppName}
VersionInfoProductVersion={#MyAppVersion}
VersionInfoCopyright=Copyright 2026 {#MyAppPublisher}

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Iniciar NexusLAN minimizado en la bandeja al iniciar Windows"; GroupDescription: "Opciones de inicio:"

[Files]
Source: "..\build\bin\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build\bin\{#MyServiceExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\build\bin\wintun.dll"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "{#MyAppName}"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
; Lanzar GUI des-elevada bajo la sesion del usuario original al terminar (sin explorer.exe)
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#MyAppName}}"; Flags: nowait postinstall runasoriginaluser skipifsilent
; Reabrir GUI automaticamente tras auto-actualizacion silenciosa (/VERYSILENT)
Filename: "{app}\{#MyAppExeName}"; Flags: nowait runasoriginaluser; Check: WizardSilent

[UninstallRun]
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyAppExeName} /T"; Flags: runhidden; RunOnceId: "KillNexusLANGUI"
Filename: "sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden; RunOnceId: "StopNexusLANService"
Filename: "taskkill.exe"; Parameters: "/F /IM {#MyServiceExeName} /T"; Flags: runhidden; RunOnceId: "KillNexusLANService"
Filename: "sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden; RunOnceId: "DeleteNexusLANService"
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -WindowStyle Hidden -Command ""Get-NetFirewallRule -DisplayName 'NexusLAN*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue"""; Flags: runhidden; RunOnceId: "CleanNexusLANFirewall"
Filename: "schtasks.exe"; Parameters: "/Delete /TN NexusLAN_AutoStart /F"; Flags: runhidden; RunOnceId: "CleanLegacyTask"

[Code]
function RunHidden(const FileName, Params: string): Integer;
var
  ResultCode: Integer;
begin
  ResultCode := -1;
  Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := ResultCode;
end;

procedure StopPreviousInstances();
var
  Retries: Integer;
begin
  RunHidden('taskkill.exe', '/F /IM {#MyAppExeName} /T');
  if RunHidden('sc.exe', 'query {#MyServiceName}') = 0 then
  begin
    RunHidden('sc.exe', 'stop {#MyServiceName}');
    for Retries := 1 to 16 do
    begin
      if RunHidden('powershell.exe', '-NoProfile -NonInteractive -Command "if ((Get-Service -Name ''{#MyServiceName}'' -ErrorAction SilentlyContinue).Status -eq ''Stopped'') { exit 0 } else { exit 1 }"') = 0 then
        Break;
      Sleep(250);
    end;
  end;
  RunHidden('taskkill.exe', '/F /IM {#MyServiceExeName} /T');
  RunHidden('schtasks.exe', '/Delete /TN NexusLAN_AutoStart /F');
end;

procedure ConfigureFirewallRules();
var
  AppExe, SvcExe, Cmd: string;
begin
  AppExe := ExpandConstant('{app}\{#MyAppExeName}');
  SvcExe := ExpandConstant('{app}\{#MyServiceExeName}');
  StringChangeEx(AppExe, '''', '''''', True);
  StringChangeEx(SvcExe, '''', '''''', True);

  Cmd :=
    '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' +
    'Get-NetFirewallRule -DisplayName ''NexusLAN*'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; ' +
    'New-NetFirewallRule -Name ''NexusLAN_Tunnel_UDP'' -DisplayName ''NexusLAN_Tunnel_UDP'' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51820 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ' +
    'New-NetFirewallRule -Name ''NexusLAN_Minecraft_LAN'' -DisplayName ''NexusLAN_Minecraft_LAN'' -Direction Inbound -Action Allow -Protocol UDP -LocalPort @(''4445'',''19132'') -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ' +
    'New-NetFirewallRule -Name ''NexusLAN_Minecraft_Server'' -DisplayName ''NexusLAN_Minecraft_Server'' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 25565 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ' +
    'New-NetFirewallRule -Name ''NexusLAN_Service_Exe'' -DisplayName ''NexusLAN_Service_Exe'' -Direction Inbound -Action Allow -Program ''' + SvcExe + ''' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ' +
    'New-NetFirewallRule -Name ''NexusLAN_App_Exe'' -DisplayName ''NexusLAN_App_Exe'' -Direction Inbound -Action Allow -Program ''' + AppExe + ''' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null"';

  RunHidden('powershell.exe', Cmd);
end;

procedure InstallAndStartService();
var
  SvcPath, CreateParams, ConfigParams: string;
  RC: Integer;
begin
  SvcPath := ExpandConstant('{app}\{#MyServiceExeName}');
  if RunHidden('sc.exe', 'query {#MyServiceName}') = 0 then
  begin
    ConfigParams := 'config {#MyServiceName} binPath= "' + SvcPath + '" start= auto obj= LocalSystem DisplayName= "NexusLAN Network Service"';
    RC := RunHidden('sc.exe', ConfigParams);
    if RC <> 0 then
      Log('sc.exe config fallo con codigo: ' + IntToStr(RC));
  end
  else
  begin
    CreateParams := 'create {#MyServiceName} binPath= "' + SvcPath + '" start= auto obj= LocalSystem DisplayName= "NexusLAN Network Service"';
    RC := RunHidden('sc.exe', CreateParams);
    if RC <> 0 then
      RaiseException('No se pudo registrar el servicio {#MyServiceName} (codigo ' + IntToStr(RC) + ').');
  end;

  RunHidden('sc.exe', 'description {#MyServiceName} "Servicio de túnel virtual y descubrimiento LAN de NexusLAN"');
  RunHidden('sc.exe', 'failure {#MyServiceName} reset= 86400 actions= restart/5000/restart/10000/restart/30000');
  RunHidden('sc.exe', 'failureflag {#MyServiceName} 1');

  RC := RunHidden('sc.exe', 'start {#MyServiceName}');
  if RC <> 0 then
    Log('sc.exe start aviso codigo: ' + IntToStr(RC));
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    StopPreviousInstances();
  end
  else if CurStep = ssPostInstall then
  begin
    ConfigureFirewallRules();
    InstallAndStartService();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ProgDataDir, AppDataDir, LocalAppDataDir: string;
begin
  if CurUninstallStep = usUninstall then
  begin
    StopPreviousInstances();
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    ProgDataDir := ExpandConstant('{commonappdata}\NexusLAN');
    LocalAppDataDir := ExpandConstant('{localappdata}\NexusLAN');
    AppDataDir := ExpandConstant('{userappdata}\NexusLAN');

    if DirExists(ProgDataDir) then
      DelTree(ProgDataDir, True, True, True);
    if DirExists(LocalAppDataDir) then
      DelTree(LocalAppDataDir, True, True, True);

    if DirExists(AppDataDir) then
    begin
      if UninstallSilent or (MsgBox('¿Deseas eliminar también la configuración y sesión guardada de NexusLAN en AppData?', mbConfirmation, MB_YESNO) = IDYES) then
        DelTree(AppDataDir, True, True, True);
    end;
  end;
end;
