// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.ImageSnapshots;

interface

uses
  System.SysUtils, Winapi.Windows,
  NativeProcesses.Processes, NativeProcesses.Monitoring.Images;

type
  INativeModuleSnapshotBackend = interface
    ['{5164975B-5610-4B09-912F-5E0155F22198}']
    function OpenProcessForQuery(APid: Cardinal): THandle;
    function TryGetCreateTime(AHandle: THandle; out ACreateTime: Int64): Boolean;
    function TryCaptureModules(APid: Cardinal; out AModules: TArray<TNativeImageInfo>): Boolean;
    procedure CloseProcessQuery(AHandle: THandle);
  end;

  TWin32ModuleSnapshotBackend = class(TInterfacedObject, INativeModuleSnapshotBackend)
  protected
    class function TryNormalizeModules(const AModules: TArray<TNativeImageInfo>;
      out AUnique: TArray<TNativeImageInfo>): Boolean; static;
  public
    function OpenProcessForQuery(APid: Cardinal): THandle;
    function TryGetCreateTime(AHandle: THandle; out ACreateTime: Int64): Boolean;
    function TryCaptureModules(APid: Cardinal; out AModules: TArray<TNativeImageInfo>): Boolean;
    procedure CloseProcessQuery(AHandle: THandle);
  end;

  TNativeToolhelpImageSnapshotSource = class(TInterfacedObject, INativeImageSnapshotSource)
  private
    FBackend: INativeModuleSnapshotBackend;
  public
    constructor Create(const ABackend: INativeModuleSnapshotBackend = nil);
    function TryCaptureProcess(const AIdentity: TNativeProcessIdentity; out AImages: TArray<TNativeImageInfo>): Boolean;
  end;

implementation

uses
  System.Generics.Collections;

const
  NativeSnapModule = $00000008;
  NativeSnapModule32 = $00000010;
  NativeQueryLimitedInformation = $00001000;
  NativeMaxModules = 16384;
  NativeSnapshotRetries = 8;

type
  TNativeToolhelpModuleEntry32W = record
    dwSize: Cardinal;
    th32ModuleID: Cardinal;
    th32ProcessID: Cardinal;
    GlblcntUsage: Cardinal;
    ProccntUsage: Cardinal;
    modBaseAddr: Pointer;
    modBaseSize: Cardinal;
    hModule: HMODULE;
    szModule: array [0..255] of WideChar;
    szExePath: array [0..259] of WideChar;
  end;

function NativeCreateToolhelp32Snapshot(AFlags, APid: Cardinal): THandle; stdcall; external 'kernel32.dll' name 'CreateToolhelp32Snapshot';
function NativeModule32FirstW(ASnapshot: THandle; var AEntry: TNativeToolhelpModuleEntry32W): BOOL; stdcall; external 'kernel32.dll' name 'Module32FirstW';
function NativeModule32NextW(ASnapshot: THandle; var AEntry: TNativeToolhelpModuleEntry32W): BOOL; stdcall; external 'kernel32.dll' name 'Module32NextW';

function ReadModulePath(const AEntry: TNativeToolhelpModuleEntry32W; out APath: string): Boolean;
var
  I: Integer;
begin
  APath := '';
  I := 0;
  while I < Length(AEntry.szExePath) do
  begin
    if AEntry.szExePath[I] = #0 then Break;
    Inc(I);
  end;
  Result := (I > 0) and (I < Length(AEntry.szExePath));
  if Result then SetString(APath, PWideChar(@AEntry.szExePath[0]), I);
end;

function TWin32ModuleSnapshotBackend.OpenProcessForQuery(APid: Cardinal): THandle;
begin
  Result := Winapi.Windows.OpenProcess(NativeQueryLimitedInformation, False, APid);
end;

function TWin32ModuleSnapshotBackend.TryGetCreateTime(AHandle: THandle; out ACreateTime: Int64): Boolean;
var
  Created, Exited, Kernel, User: TFileTime;
begin
  ACreateTime := 0;
  Result := Winapi.Windows.GetProcessTimes(AHandle, Created, Exited, Kernel, User);
  if Result then ACreateTime := Int64((UInt64(Created.dwHighDateTime) shl 32) or UInt64(Created.dwLowDateTime));
end;

class function TWin32ModuleSnapshotBackend.TryNormalizeModules(const AModules: TArray<TNativeImageInfo>;
  out AUnique: TArray<TNativeImageInfo>): Boolean;
var
  Seen: TDictionary<UInt64, Integer>;
  Items: TList<TNativeImageInfo>;
  Item, Previous: TNativeImageInfo;
  Index: Integer;
begin
  AUnique := nil;
  Result := False;
  if Length(AModules) > NativeMaxModules then Exit;
  Seen := TDictionary<UInt64, Integer>.Create;
  try
    Items := TList<TNativeImageInfo>.Create;
    try
      for Item in AModules do
      begin
        if (Item.BaseAddress = 0) or (Item.ImageSize = 0) or (Item.ImageName = '') or
          (Item.ImageSize > High(UInt64) - Item.BaseAddress) then Exit;
        if Seen.TryGetValue(Item.BaseAddress, Index) then
        begin
          Previous := Items[Index];
          // Combining SNAPMODULE and SNAPMODULE32 can repeat the same WoW64 image.
          if (Previous.ImageSize <> Item.ImageSize) or (Previous.ImageName <> Item.ImageName) or
            (Previous.Identity.ProcessId <> Item.Identity.ProcessId) or
            (Previous.Identity.CreateTime <> Item.Identity.CreateTime) then Exit;
        end
        else
        begin
          Seen.Add(Item.BaseAddress, Items.Count);
          Items.Add(Item);
        end;
      end;
      AUnique := Items.ToArray;
      Result := True;
    finally Items.Free; end;
  finally Seen.Free; end;
end;

function TWin32ModuleSnapshotBackend.TryCaptureModules(APid: Cardinal; out AModules: TArray<TNativeImageInfo>): Boolean;
var
  Snapshot: THandle;
  Entry: TNativeToolhelpModuleEntry32W;
  Items: TList<TNativeImageInfo>;
  Info: TNativeImageInfo;
  ErrorCode: Cardinal;
  Attempt: Integer;
begin
  AModules := nil;
  Result := False;
  if (SizeOf(Pointer) <> 8) or (SizeOf(TNativeToolhelpModuleEntry32W) <> 1080) then Exit;
  for Attempt := 1 to NativeSnapshotRetries do
  begin
    Snapshot := NativeCreateToolhelp32Snapshot(NativeSnapModule or NativeSnapModule32, APid);
    if Snapshot <> INVALID_HANDLE_VALUE then Break;
    if GetLastError <> ERROR_BAD_LENGTH then Exit;
  end;
  if Snapshot = INVALID_HANDLE_VALUE then Exit;
  try
    Items := TList<TNativeImageInfo>.Create;
    try
      Entry := Default(TNativeToolhelpModuleEntry32W);
      Entry.dwSize := SizeOf(Entry);
      if not NativeModule32FirstW(Snapshot, Entry) then Exit;
      repeat
        if (Entry.th32ProcessID <> APid) or (Entry.modBaseAddr = nil) or (Entry.modBaseSize = 0) or
          (Items.Count >= NativeMaxModules) then Exit;
        Info := Default(TNativeImageInfo);
        Info.BaseAddress := UInt64(NativeUInt(Entry.modBaseAddr));
        Info.ImageSize := Entry.modBaseSize;
        if not ReadModulePath(Entry, Info.ImageName) then Exit;
        Items.Add(Info);
        Entry.dwSize := SizeOf(Entry);
        if NativeModule32NextW(Snapshot, Entry) then Continue;
        ErrorCode := GetLastError;
        if ErrorCode <> ERROR_NO_MORE_FILES then Exit;
        Break;
      until False;
      Result := TryNormalizeModules(Items.ToArray, AModules);
    finally
      Items.Free;
    end;
  finally
    CloseHandle(Snapshot);
  end;
end;

procedure TWin32ModuleSnapshotBackend.CloseProcessQuery(AHandle: THandle);
begin
  Winapi.Windows.CloseHandle(AHandle);
end;

constructor TNativeToolhelpImageSnapshotSource.Create(const ABackend: INativeModuleSnapshotBackend);
begin
  inherited Create;
  if ABackend = nil then FBackend := TWin32ModuleSnapshotBackend.Create else FBackend := ABackend;
end;

function TNativeToolhelpImageSnapshotSource.TryCaptureProcess(const AIdentity: TNativeProcessIdentity; out AImages: TArray<TNativeImageInfo>): Boolean;
var
  Handle: THandle;
  Created: Int64;
  Modules: TArray<TNativeImageInfo>;
  Seen: TDictionary<UInt64, Byte>;
  I: Integer;
begin
  AImages := nil;
  Result := False;
  if (AIdentity.ProcessId = 0) or (AIdentity.ProcessId > High(Cardinal)) or (AIdentity.CreateTime <= 0) then Exit;
  Handle := FBackend.OpenProcessForQuery(Cardinal(AIdentity.ProcessId));
  if (Handle = 0) or (Handle = INVALID_HANDLE_VALUE) then Exit;
  try
    if not FBackend.TryGetCreateTime(Handle, Created) or (Created <> AIdentity.CreateTime) then Exit;
    if not FBackend.TryCaptureModules(Cardinal(AIdentity.ProcessId), Modules) then Exit;
    if not FBackend.TryGetCreateTime(Handle, Created) or (Created <> AIdentity.CreateTime) then Exit;
    if Length(Modules) > NativeMaxModules then Exit;
    Seen := TDictionary<UInt64, Byte>.Create;
    try
      for I := 0 to High(Modules) do
      begin
        if (Modules[I].BaseAddress = 0) or (Modules[I].ImageSize = 0) or (Modules[I].ImageSize > High(UInt64) - Modules[I].BaseAddress) or
          (Modules[I].ImageName = '') or Seen.ContainsKey(Modules[I].BaseAddress) then Exit;
        Seen.Add(Modules[I].BaseAddress, 1);
        Modules[I].Identity := AIdentity;
      end;
    finally
      Seen.Free;
    end;
    AImages := Modules;
    Result := True;
  finally
    FBackend.CloseProcessQuery(Handle);
  end;
end;

end.
