// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.KernelProcess;

interface

{$SCOPEDENUMS ON}

uses
  NativeTrace.Events, NativeTrace.Properties;

type
  TNativeTraceProcessSignalKind = (Started, Stopped);

  TNativeTraceProcessSignal = record
    Kind: TNativeTraceProcessSignalKind;
    ProcessId: Cardinal;
    ParentProcessId: Cardinal;
    CreateTime: Int64;
    ImageName: string;
    TimeStamp: Int64;
  end;

  TNativeTraceKernelProcess = class
  public
    class function TryReadClassicV4(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceProcessSignal): Boolean; static;
  end;

const
  NativeTraceKernelProcessGuid: TGUID = '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}';
  NativeTraceClassicProcessGuid: TGUID = '{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}';

implementation

uses
  System.SysUtils;

class function TNativeTraceKernelProcess.TryReadClassicV4(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  PointerBytes, I: Integer;
begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if not IsEqualGUID(AEvent.ProviderId, NativeTraceClassicProcessGuid) or
    (AEvent.Descriptor.Version <> 4) or not (AEvent.Descriptor.Opcode in [1, 2]) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: PointerBytes := 4;
    $0040: PointerBytes := 8;
  else Exit;
  end;
  // UniqueProcessKey, PID, parent, session, exit status, directory table, flags.
  if Length(AEvent.UserData) < 20 + PointerBytes * 2 then Exit;
  SetLength(AProperties.Properties, 2);
  AProperties.Properties[0].Name := 'ProcessID';
  AProperties.Properties[0].InType := 8;
  AProperties.Properties[0].Data := Copy(AEvent.UserData, PointerBytes, 4);
  AProperties.Properties[1].Name := 'ParentProcessID';
  AProperties.Properties[1].InType := 8;
  AProperties.Properties[1].Data := Copy(AEvent.UserData, PointerBytes + 4, 4);
  // Classic v4 has no CreateTime. Never use its key or event timestamp as one.
  Result := True;
end;

class function TNativeTraceKernelProcess.TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceProcessSignal): Boolean;
var
  Value: UInt64;
  Modern, Classic: Boolean;
  OpCode: Byte;
begin
  Result := False;
  Value := 0;
  ASignal := Default(TNativeTraceProcessSignal);
  Modern := IsEqualGUID(AEvent.ProviderId, NativeTraceKernelProcessGuid);
  Classic := IsEqualGUID(AEvent.ProviderId, NativeTraceClassicProcessGuid);
  if not (Modern or Classic) or (AProperties.Status <> 0) then Exit;
  if Modern then
  begin
    case AEvent.Descriptor.Id of
      1: ASignal.Kind := TNativeTraceProcessSignalKind.Started;
      2: ASignal.Kind := TNativeTraceProcessSignalKind.Stopped;
    else
      Exit;
    end;
  end
  else
  begin
    OpCode := AEvent.Descriptor.Opcode;
    case OpCode of
      1: ASignal.Kind := TNativeTraceProcessSignalKind.Started;
      2: ASignal.Kind := TNativeTraceProcessSignalKind.Stopped;
    else
      Exit;
    end;
  end;
  if not AProperties.TryUnsigned('ProcessID', Value) or (Value = 0) or (Value > High(Cardinal)) then Exit;
  ASignal.ProcessId := Cardinal(Value);
  if AProperties.TryUnsigned('ParentProcessID', Value) and (Value <= High(Cardinal)) then
    ASignal.ParentProcessId := Cardinal(Value);
  if AProperties.TryUnsigned('CreateTime', Value) then ASignal.CreateTime := Int64(Value);
  AProperties.TryText('ImageName', ASignal.ImageName);
  ASignal.TimeStamp := AEvent.TimeStamp;
  Result := True;
end;

end.
