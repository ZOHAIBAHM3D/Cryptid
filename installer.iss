; Cryptid - the installer for Windows. Inno Setup 7 compiles it, and build_installer.bat runs all of it.
;
; It works only in the account of the person: it never asks for more rights, and it never closes Cryptid by itself.
; Of what other programs own, it changes nothing: see EncIsFree.

#ifndef Version
  #error Run build_installer.bat. It builds the program and gathers the licences before it compiles this
#endif
#ifndef Licenses
  #error Run build_installer.bat. It builds the program and gathers the licences before it compiles this
#endif

; To test it, change all of these from the command line of ISCC (/DName=value): then it stays away from the real menu,
; shortcuts and files of this computer. The public one never does.
#ifndef AppName
  #define AppName "Cryptid"
#endif
#ifndef AppGuid
  #define AppGuid "0CE6CE7E-59D8-4A29-A8E3-C67850E1ED70"
#endif
; The same name as OPEN_MUTEX in cryptid_gui.py
#ifndef AppMutex
  #define AppMutex "Cryptid.Open"
#endif
#ifndef Classes
  #define Classes "Software\Classes"
#endif
#ifndef MachineRoot
  #define MachineRoot "HKLM"
#endif
#ifndef MachineClasses
  #define MachineClasses "Software\Classes"
#endif
#ifndef StartMenu
  #define StartMenu "{autoprograms}"
#endif
#ifndef Desktop
  #define Desktop "{autodesktop}"
#endif
; Where the open windows find each other: see folder() in cryptid_handover.py
#ifndef Places
  #define Places "{localappdata}\Cryptid"
#endif

#define ProgId "Cryptid.EncryptedFile"
#define Link "https://github.com/ZOHAIBAHM3D/Cryptid"

[Setup]
; Never another AppId: with a new one, the next version would not know that this one is there.
AppId={{{#AppGuid}}
AppName={#AppName}
AppVersion={#Version}
AppPublisher=ZOHAIBAHM3D
AppPublisherURL={#Link}
AppSupportURL={#Link}
VersionInfoVersion={#Version}
PrivilegesRequired=lowest
; Blank: nobody can ask for an installation for all the accounts, not even from the command line.
PrivilegesRequiredOverridesAllowed=
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Windows 10 1809, the oldest one for Qt 6.11
MinVersion=10.0.17763
DefaultDirName={autopf}\{#AppName}
DisableDirPage=yes
DisableProgramGroupPage=yes
DisableReadyPage=yes
; It could be removing an original: the person closes it, never this.
AppMutex={#AppMutex}
CloseApplications=no
; Cancelling an update half way would leave the program without its libraries.
AllowCancelDuringInstall=no
ChangesAssociations=yes
SetupIconFile=cryptid.ico
UninstallDisplayIcon={app}\Cryptid.exe
UninstallDisplayName={#AppName}
WizardStyle=modern
Compression=lzma2/max
SolidCompression=yes
OutputDir=dist
OutputBaseFilename=Cryptid-Setup-{#Version}

[Tasks]
; What each one adds goes away when it is turned off in a later installation: see CurStepChanged.
Name: menu; Description: """Encrypt with Cryptid"" and ""Decrypt with Cryptid"" in the right-click menu"
Name: open; Description: "Open .enc files with a double-click"
Name: desktop; Description: "Put a shortcut on the desktop"; Flags: unchecked

[InstallDelete]
; The libraries of an older version must not mix with these. Never the folder of the program itself: other files can be there.
Type: filesandordirs; Name: "{app}\_internal"; Check: CryptidWasHere
Type: filesandordirs; Name: "{app}\licenses"; Check: CryptidWasHere

[Files]
Source: "dist\Cryptid\Cryptid.exe"; DestDir: "{app}"; Flags: ignoreversion
; opengl32sw.dll is a large graphics library of others (Mesa) that comes with PySide6, and Cryptid does not use it.
Source: "dist\Cryptid\_internal\*"; DestDir: "{app}\_internal"; Excludes: "\PySide6\opengl32sw.dll"; Flags: ignoreversion recursesubdirs
Source: "THIRD-PARTY-NOTICES.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "{#Licenses}\*"; DestDir: "{app}\licenses"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{#StartMenu}\{#AppName}"; Filename: "{app}\Cryptid.exe"
Name: "{#Desktop}\{#AppName}"; Filename: "{app}\Cryptid.exe"; Tasks: desktop

; RemoveMenu and RemoveOpen take these away, also when a task is turned off. "uninsdeletekey" is for a first installation
; that fails, so that no menu stays without a program: only on keys that are all ours, never on the ones of .enc.
; Only what is here: nothing for drives or for the background of a folder, no verb that runs as administrator, no address
; that a web page could open, and never UserChoice, which is the choice of the person. "Player" is what lets up to 100
; selected files be opened at once: without it, the menu entry goes away with more than 15.
[Registry]
Root: HKA; Subkey: "{#Classes}\*\shell\Cryptid.Encrypt"; ValueType: string; ValueData: "Encrypt with Cryptid"; Flags: uninsdeletekey; Tasks: menu
Root: HKA; Subkey: "{#Classes}\*\shell\Cryptid.Encrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Cryptid.exe,0"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\*\shell\Cryptid.Encrypt"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Player"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\*\shell\Cryptid.Encrypt\command"; ValueType: string; ValueData: """{app}\Cryptid.exe"" --encrypt -- ""%1"""; Tasks: menu
Root: HKA; Subkey: "{#Classes}\Directory\shell\Cryptid.Encrypt"; ValueType: string; ValueData: "Encrypt with Cryptid"; Flags: uninsdeletekey; Tasks: menu
Root: HKA; Subkey: "{#Classes}\Directory\shell\Cryptid.Encrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Cryptid.exe,0"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\Directory\shell\Cryptid.Encrypt"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Player"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\Directory\shell\Cryptid.Encrypt\command"; ValueType: string; ValueData: """{app}\Cryptid.exe"" --encrypt -- ""%1"""; Tasks: menu
Root: HKA; Subkey: "{#Classes}\SystemFileAssociations\.enc\shell\Cryptid.Decrypt"; ValueType: string; ValueData: "Decrypt with Cryptid"; Flags: uninsdeletekey; Tasks: menu
Root: HKA; Subkey: "{#Classes}\SystemFileAssociations\.enc\shell\Cryptid.Decrypt"; ValueType: string; ValueName: "Icon"; ValueData: "{app}\Cryptid.exe,0"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\SystemFileAssociations\.enc\shell\Cryptid.Decrypt"; ValueType: string; ValueName: "MultiSelectModel"; ValueData: "Player"; Tasks: menu
Root: HKA; Subkey: "{#Classes}\SystemFileAssociations\.enc\shell\Cryptid.Decrypt\command"; ValueType: string; ValueData: """{app}\Cryptid.exe"" --decrypt -- ""%1"""; Tasks: menu
Root: HKA; Subkey: "{#Classes}\{#ProgId}"; ValueType: string; ValueData: "File encrypted with Cryptid"; Flags: uninsdeletekey; Tasks: open
; FTA_NoRecentDocs: the names of encrypted files do not stay in the recent items of Windows. Nothing here says that the
; type is safe to open or safe for elevation.
Root: HKA; Subkey: "{#Classes}\{#ProgId}"; ValueType: dword; ValueName: "EditFlags"; ValueData: "$00100000"; Tasks: open
Root: HKA; Subkey: "{#Classes}\{#ProgId}\DefaultIcon"; ValueType: string; ValueData: "{app}\Cryptid.exe,0"; Tasks: open
Root: HKA; Subkey: "{#Classes}\{#ProgId}\shell\open\command"; ValueType: string; ValueData: """{app}\Cryptid.exe"" --decrypt -- ""%1"""; Tasks: open
Root: HKA; Subkey: "{#Classes}\.enc\OpenWithProgids"; ValueType: string; ValueName: "{#ProgId}"; ValueData: ""; Tasks: open
Root: HKA; Subkey: "{#Classes}\.enc"; ValueType: string; ValueData: "{#ProgId}"; Tasks: open; Check: EncIsFree

[UninstallDelete]
; How the open windows find each other. The settings of the person stay.
Type: files; Name: "{#Places}\gate-*"
Type: files; Name: "{#Places}\window-*"
Type: dirifempty; Name: "{#Places}"

[Code]
{ With /DIR= the folder can be any, and another program can have an _internal of its own there. }
function CryptidWasHere: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\Cryptid.exe')) or
    (CompareText(RemoveBackslashUnlessRoot(WizardForm.PrevAppDir), ExpandConstant('{app}')) = 0);
end;

{ If a program has .enc already. One that is there but cannot be read as text counts too. }
function HasProgram(Root: HKEY; Key: String): Boolean;
var
  Program_: String;
begin
  if RegQueryStringValue(Root, Key, '', Program_) then
    Result := Program_ <> ''
  else
    Result := RegValueExists(Root, Key, '');
end;

function EncIsOurs: Boolean;
var
  Program_: String;
begin
  Result := RegQueryStringValue(HKA, '{#Classes}\.enc', '', Program_) and (CompareText(Program_, '{#ProgId}') = 0);
end;

{ A value in the part of the person hides the one of the computer, so both have to be free. }
function EncIsFree: Boolean;
begin
  Result := EncIsOurs or
    not (HasProgram(HKA, '{#Classes}\.enc') or HasProgram({#MachineRoot}, '{#MachineClasses}\.enc'));
end;

{ The key of a verb and, if nothing else is in them, the ones above it. }
procedure RemoveVerb(FileType, Verb: String);
begin
  RegDeleteKeyIncludingSubkeys(HKA, '{#Classes}\' + FileType + '\shell\' + Verb);
  RegDeleteKeyIfEmpty(HKA, '{#Classes}\' + FileType + '\shell');
  RegDeleteKeyIfEmpty(HKA, '{#Classes}\' + FileType);
end;

{ A verb that a later version drops has to stay in this list: without it, updating leaves it in the menu forever. }
procedure RemoveMenu;
begin
  RemoveVerb('*', 'Cryptid.Encrypt');
  RemoveVerb('Directory', 'Cryptid.Encrypt');
  RemoveVerb('SystemFileAssociations\.enc', 'Cryptid.Decrypt');
  RegDeleteKeyIfEmpty(HKA, '{#Classes}\SystemFileAssociations');
end;

procedure RemoveOpen;
begin
  if EncIsOurs then
    RegDeleteValue(HKA, '{#Classes}\.enc', '');
  RegDeleteValue(HKA, '{#Classes}\.enc\OpenWithProgids', '{#ProgId}');
  RegDeleteKeyIfEmpty(HKA, '{#Classes}\.enc\OpenWithProgids');
  RegDeleteKeyIfEmpty(HKA, '{#Classes}\.enc');
  RegDeleteKeyIncludingSubkeys(HKA, '{#Classes}\{#ProgId}');
end;

{ To know later whether the shortcut on the desktop was made here: the person can have one with the same name. }
procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  if WizardIsTaskSelected('desktop') then
    SetPreviousData(PreviousDataKey, 'Desktop', 'yes')
  else
    SetPreviousData(PreviousDataKey, 'Desktop', 'no');
end;

{ AppMutex is only looked at when Setup starts, and Cryptid can have been opened since then. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  if CheckForMutexes('{#AppMutex}') then
    Result := '{#AppName} is open, and it could be working. Close it, go back and press Install again.'
  else
    Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
  begin
    if not WizardIsTaskSelected('menu') then
      RemoveMenu;
    if not WizardIsTaskSelected('open') then
      RemoveOpen;
    if not WizardIsTaskSelected('desktop') and (GetPreviousData('Desktop', 'no') = 'yes') then
      DeleteFile(ExpandConstant('{#Desktop}\{#AppName}.lnk'));
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  { Without the page that says that all is ready, this is the last one before it installs. }
  if CurPageID = wpSelectTasks then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall)
  else if CurPageID = wpFinished then
  begin
    WizardForm.NextButton.Caption := SetupMessage(msgButtonFinish);
    { It is not started from here: what Setup starts can inherit from it a limit on folders that are links. }
    if WizardIsTaskSelected('menu') then
      WizardForm.FinishedLabel.Caption := 'To encrypt a file or folder, right-click it and choose "Encrypt with Cryptid".' +
        ' On Windows 11, choose "Show more options" first (or press Shift+F10).'
    else
      WizardForm.FinishedLabel.Caption := 'Open {#AppName} from the Start menu and drop your files on it.';
    WizardForm.FinishedLabel.AdjustHeight;
  end
  else
    WizardForm.NextButton.Caption := SetupMessage(msgButtonNext);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then
  begin
    RemoveMenu;
    RemoveOpen;
  end;
end;
