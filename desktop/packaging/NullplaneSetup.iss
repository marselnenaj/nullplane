; Nullplane Desktop + CLI Windows Installer (Inno Setup 6)
; Dynamically links Qt 6 (LGPLv3) and bundles SIL OFL 1.1 & Apache-2.0 notices.
; Per-user install by default (no UAC admin elevation required).

#ifndef AppVersion
  #define AppVersion "0.9.2"
#endif
#ifndef StageDir
  #define StageDir "stage-win64"
#endif

[Setup]
AppId={{8F6C4E12-3D9A-4B7E-9A51-6E0C2D4F8B10}
AppName=Nullplane
AppVersion={#AppVersion}
AppVerName=Nullplane {#AppVersion}
AppPublisher=Marsel Nenaj (Nullplane)
AppPublisherURL=https://nullplane.dev
AppSupportURL=https://nullplane.dev/docs.html
AppUpdatesURL=https://github.com/marselnenaj/nullplane/releases
DefaultDirName={localappdata}\Nullplane
DefaultGroupName=Nullplane
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
OutputDir=dist
OutputBaseFilename=Nullplane-Setup-{#AppVersion}-x64
LicenseFile=..\..\LICENSE
InfoBeforeFile=..\..\THIRD_PARTY_NOTICES.md
UninstallDisplayIcon={app}\nullplane-desktop.exe
UninstallDisplayName=Nullplane {#AppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "german"; MessagesFile: "compiler:Languages\German.isl"

[Tasks]
Name: "addpath"; Description: "Add nullplane CLI to user PATH (recommended)"; Flags: checkedonce
Name: "desktopicon"; Description: "Create a Desktop shortcut"; Flags: unchecked
Name: "autostart"; Description: "Start Nullplane in the system tray at Windows sign-in"; Flags: unchecked

[Files]
; Desktop app + dynamically linked Qt 6 runtime (windeployqt) + bin\nullplane.exe + LICENSES + THIRD_PARTY_NOTICES.md
Source: "{#StageDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\Nullplane"; Filename: "{app}\nullplane-desktop.exe"; Comment: "Local firewall for AI agents"
Name: "{autodesktop}\Nullplane"; Filename: "{app}\nullplane-desktop.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "NullplaneDesktop"; ValueData: """{app}\nullplane-desktop.exe"""; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\nullplane-desktop.exe"; Description: "Launch Nullplane Desktop"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvKey = 'Environment';

function NormalizePathEntry(const S: string): string;
begin
  Result := Lowercase(Trim(S));
  while (Length(Result) > 1) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

procedure AddToUserPath(const DirPath: string);
var
  Paths, NewPaths, Part, NormTarget: string;
  P: Integer;
  Found: Boolean;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', Paths) then
    Paths := '';

  NormTarget := NormalizePathEntry(DirPath);
  Found := False;
  NewPaths := '';

  while Length(Paths) > 0 do
  begin
    P := Pos(';', Paths);
    if P = 0 then
    begin
      Part := Paths;
      Paths := '';
    end
    else
    begin
      Part := Copy(Paths, 1, P - 1);
      Delete(Paths, 1, P);
    end;

    if Trim(Part) <> '' then
    begin
      if NormalizePathEntry(Part) = NormTarget then
        Found := True;
      if NewPaths <> '' then
        NewPaths := NewPaths + ';';
      NewPaths := NewPaths + Part;
    end;
  end;

  if not Found then
  begin
    if NewPaths <> '' then
      NewPaths := NewPaths + ';';
    NewPaths := NewPaths + DirPath;
    RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', NewPaths);
  end;
end;

procedure RemoveFromUserPath(const DirPath: string);
var
  Paths, NewPaths, Part, NormTarget: string;
  P: Integer;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', Paths) then
    Exit;

  NormTarget := NormalizePathEntry(DirPath);
  NewPaths := '';

  while Length(Paths) > 0 do
  begin
    P := Pos(';', Paths);
    if P = 0 then
    begin
      Part := Paths;
      Paths := '';
    end
    else
    begin
      Part := Copy(Paths, 1, P - 1);
      Delete(Paths, 1, P);
    end;

    if (Trim(Part) <> '') and (NormalizePathEntry(Part) <> NormTarget) then
    begin
      if NewPaths <> '' then
        NewPaths := NewPaths + ';';
      NewPaths := NewPaths + Part;
    end;
  end;

  RegWriteExpandStringValue(HKEY_CURRENT_USER, EnvKey, 'Path', NewPaths);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addpath') then
    AddToUserPath(ExpandConstant('{app}\bin'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveFromUserPath(ExpandConstant('{app}\bin'));
end;
