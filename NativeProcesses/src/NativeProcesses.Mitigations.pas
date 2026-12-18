// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Mitigations;

interface

uses
  Winapi.Windows, System.SysUtils;

type
  TNativeGetProcessMitigationPolicyProc = function(AProcess: THandle; APolicy: Cardinal;
    ABuffer: Pointer; ALength: NativeUInt): BOOL; stdcall;

  INativeMitigationBackend = interface
    ['{44823444-49EE-4345-AC1E-E80D7BB92B18}']
    function Query(AProcessHandle: THandle; APolicy: Cardinal; out AFlags: Cardinal): Cardinal;
  end;

  INativeDepMitigationBackend = interface
    ['{97FE22DA-4301-4ED1-BDD5-AF19DC544DE4}']
    function QueryDep(AProcessHandle: THandle; out AFlags: Cardinal; out APermanent: Boolean): Cardinal;
  end;

  TWin32MitigationBackend = class(TInterfacedObject, INativeMitigationBackend, INativeDepMitigationBackend)
  private
    FQuery: TNativeGetProcessMitigationPolicyProc;
  public
    constructor Create; overload;
    constructor Create(AQuery: TNativeGetProcessMitigationPolicyProc); overload;
    function Query(AProcessHandle: THandle; APolicy: Cardinal; out AFlags: Cardinal): Cardinal;
    function QueryDep(AProcessHandle: THandle; out AFlags: Cardinal; out APermanent: Boolean): Cardinal;
  end;

  TNativeMitigationValue = record
    Available: Boolean;
    Flags: Cardinal;
    ErrorCode: Cardinal;
  end;

  TNativeMitigationSnapshot = record
    DynamicCode: TNativeMitigationValue;
    ExtensionPoints: TNativeMitigationValue;
    ControlFlowGuard: TNativeMitigationValue;
    Signature: TNativeMitigationValue;
    ImageLoad: TNativeMitigationValue;
    DEP: TNativeMitigationValue;
    DepPermanent: Boolean;
    ASLR: TNativeMitigationValue;
    StrictHandle: TNativeMitigationValue;
    SystemCallDisable: TNativeMitigationValue;
    FontDisable: TNativeMitigationValue;
    PayloadRestriction: TNativeMitigationValue;
    ChildProcess: TNativeMitigationValue;
    SideChannelIsolation: TNativeMitigationValue;
    UserShadowStack: TNativeMitigationValue;
  end;

  TNativeMitigationInspector = class
  private
    FBackend: INativeMitigationBackend;
    function Read(AProcess: THandle; APolicy: Cardinal): TNativeMitigationValue;
  public
    constructor Create(const ABackend: INativeMitigationBackend);
    function Capture(AProcess: THandle): TNativeMitigationSnapshot;
  end;

implementation

type
  TNativeDepPolicyBuffer = record
    Flags: Cardinal;
    Permanent: Byte;
    Reserved: array[0..2] of Byte;
  end;

const
  PolicyDEP = 0;
  PolicyASLR = 1;
  PolicyDynamicCode = 2;
  PolicyStrictHandle = 3;
  PolicySystemCallDisable = 4;
  PolicyExtensionPointDisable = 6;
  PolicyControlFlowGuard = 7;
  PolicySignature = 8;
  PolicyFontDisable = 9;
  PolicyImageLoad = 10;
  PolicyPayloadRestriction = 12;
  PolicyChildProcess = 13;
  PolicySideChannelIsolation = 14;
  PolicyUserShadowStack = 15;

constructor TWin32MitigationBackend.Create;
var
  LModule: HMODULE;
begin
  inherited Create;
  LModule := GetModuleHandle('kernel32.dll');
  if LModule <> 0 then FQuery := TNativeGetProcessMitigationPolicyProc(GetProcAddress(LModule, 'GetProcessMitigationPolicy'));
end;

constructor TWin32MitigationBackend.Create(AQuery: TNativeGetProcessMitigationPolicyProc);
begin
  inherited Create;
  FQuery := AQuery;
end;

function TWin32MitigationBackend.Query(AProcessHandle: THandle; APolicy: Cardinal; out AFlags: Cardinal): Cardinal;
var
  Flags: Cardinal;
  Permanent: Boolean;
begin
  AFlags := 0;
  if APolicy = PolicyDEP then Exit(QueryDep(AProcessHandle, AFlags, Permanent));
  // The options mask (5) has a different buffer layout; do not send a DWORD.
  if not (APolicy in [1..4, 6..10, 12..15]) then Exit(ERROR_NOT_SUPPORTED);
  if not Assigned(FQuery) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Flags := 0;
  if FQuery(AProcessHandle, APolicy, @Flags, SizeOf(Flags)) then
  begin
    AFlags := Flags;
    Exit(ERROR_SUCCESS);
  end;
  Result := GetLastError;
  if Result = ERROR_SUCCESS then Result := ERROR_GEN_FAILURE;
end;

function TWin32MitigationBackend.QueryDep(AProcessHandle: THandle; out AFlags: Cardinal;
  out APermanent: Boolean): Cardinal;
var
  Buffer: TNativeDepPolicyBuffer;
begin
  AFlags := 0;
  APermanent := False;
  if not Assigned(FQuery) then Exit(ERROR_CALL_NOT_IMPLEMENTED);
  Buffer := Default(TNativeDepPolicyBuffer);
  if FQuery(AProcessHandle, PolicyDEP, @Buffer, SizeOf(Buffer)) then
  begin
    AFlags := Buffer.Flags;
    APermanent := Buffer.Permanent <> 0;
    Exit(ERROR_SUCCESS);
  end;
  Result := GetLastError;
  if Result = ERROR_SUCCESS then Result := ERROR_GEN_FAILURE;
end;

constructor TNativeMitigationInspector.Create(const ABackend: INativeMitigationBackend);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

function TNativeMitigationInspector.Read(AProcess: THandle; APolicy: Cardinal): TNativeMitigationValue;
begin
  Result := Default(TNativeMitigationValue);
  Result.ErrorCode := FBackend.Query(AProcess, APolicy, Result.Flags);
  Result.Available := Result.ErrorCode = ERROR_SUCCESS;
  if not Result.Available then Result.Flags := 0;
end;

function TNativeMitigationInspector.Capture(AProcess: THandle): TNativeMitigationSnapshot;
var
  DepBackend: INativeDepMitigationBackend;
begin
  Result := Default(TNativeMitigationSnapshot);
  Result.DynamicCode := Read(AProcess, PolicyDynamicCode);
  Result.ExtensionPoints := Read(AProcess, PolicyExtensionPointDisable);
  Result.ControlFlowGuard := Read(AProcess, PolicyControlFlowGuard);
  Result.Signature := Read(AProcess, PolicySignature);
  Result.ImageLoad := Read(AProcess, PolicyImageLoad);
  Result.DEP.ErrorCode := ERROR_NOT_SUPPORTED;
  if Supports(FBackend, INativeDepMitigationBackend, DepBackend) then
  begin
    Result.DEP.ErrorCode := DepBackend.QueryDep(AProcess, Result.DEP.Flags, Result.DepPermanent);
    Result.DEP.Available := Result.DEP.ErrorCode = ERROR_SUCCESS;
    if not Result.DEP.Available then
    begin
      Result.DEP.Flags := 0;
      Result.DepPermanent := False;
    end;
  end;
  Result.ASLR := Read(AProcess, PolicyASLR);
  Result.StrictHandle := Read(AProcess, PolicyStrictHandle);
  Result.SystemCallDisable := Read(AProcess, PolicySystemCallDisable);
  Result.FontDisable := Read(AProcess, PolicyFontDisable);
  Result.PayloadRestriction := Read(AProcess, PolicyPayloadRestriction);
  Result.ChildProcess := Read(AProcess, PolicyChildProcess);
  Result.SideChannelIsolation := Read(AProcess, PolicySideChannelIsolation);
  Result.UserShadowStack := Read(AProcess, PolicyUserShadowStack);
end;

end.
