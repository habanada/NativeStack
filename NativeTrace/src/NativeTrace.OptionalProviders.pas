// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.OptionalProviders;

interface

{$SCOPEDENUMS ON}

uses
  NativeTrace.Session;

type
  TNativeOptionalProviderState = (Disabled, Enabled, AccessDenied, Unsupported, Failed);
  TNativeOptionalProviderResult = record
    State: TNativeOptionalProviderState;
    ErrorCode: Cardinal;
  end;
  TNativeTraceEnableAttempt = reference to function(const AProvider: TGUID;
    AKeywords: UInt64; ALevel: Byte): Cardinal;

  TNativeTraceOptionalProvider = class
  public
    class function Attempt(const AEnable: TNativeTraceEnableAttempt; const AProvider: TGUID;
      AKeywords: UInt64; ALevel: Byte = 5): TNativeOptionalProviderResult; static;
    class function TryEnable(ASession: TNativeTraceSession; const AProvider: TGUID;
      AKeywords: UInt64; ALevel: Byte = 5): TNativeOptionalProviderResult; static;
  end;

const
  NativeTraceThreatIntelligenceGuid: TGUID = '{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}';

implementation

uses
  System.SysUtils;

class function TNativeTraceOptionalProvider.Attempt(const AEnable: TNativeTraceEnableAttempt;
  const AProvider: TGUID; AKeywords: UInt64; ALevel: Byte): TNativeOptionalProviderResult;
begin
  if not Assigned(AEnable) then raise EArgumentNilException.Create('AEnable');
  Result.ErrorCode := AEnable(AProvider, AKeywords, ALevel);
  case Result.ErrorCode of
    0: Result.State := TNativeOptionalProviderState.Enabled;
    5, 1314: Result.State := TNativeOptionalProviderState.AccessDenied;
    50, 120, 1168, 4200: Result.State := TNativeOptionalProviderState.Unsupported;
  else Result.State := TNativeOptionalProviderState.Failed;
  end;
end;

class function TNativeTraceOptionalProvider.TryEnable(ASession: TNativeTraceSession;
  const AProvider: TGUID; AKeywords: UInt64; ALevel: Byte): TNativeOptionalProviderResult;
begin
  if ASession = nil then raise EArgumentNilException.Create('ASession');
  Result := Attempt(
    function(const AId: TGUID; AMask: UInt64; AVerbosity: Byte): Cardinal
    begin
      try
        ASession.EnableProvider(AId, AMask, AVerbosity);
        Result := 0;
      except
        on E: ENativeTraceSession do Result := E.ErrorCode;
      end;
    end, AProvider, AKeywords, ALevel);
end;

end.
