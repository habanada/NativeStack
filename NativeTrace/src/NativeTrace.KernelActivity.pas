// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.KernelActivity;

interface

{$SCOPEDENUMS ON}

uses
  NativeTrace.Events, NativeTrace.Properties;

type
  TNativeTraceActivityKind = (ThreadStarted, ThreadStopped, ImageLoaded, ImageUnloaded);

  TNativeTraceActivitySignal = record
    Kind: TNativeTraceActivityKind;
    ProcessId: Cardinal;
    ThreadId: Cardinal;
    StartAddress: UInt64;
    ImageBase: UInt64;
    ImageSize: UInt64;
    ImageName: string;
    Timestamp: Int64;
  end;

  TNativeTraceKernelActivity = class
  public
    class function IsCandidate(const AEvent: TNativeTraceEvent): Boolean; static;
    class function TryReadClassicV3(const AEvent: TNativeTraceEvent;
      out AProperties: TNativeTracePropertyResult): Boolean; static;
    class function TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceActivitySignal): Boolean; static;
  end;

const
  NativeTraceActivityProcessGuid: TGUID = '{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}';
  NativeTraceClassicThreadGuid: TGUID = '{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}';
  NativeTraceClassicImageGuid: TGUID = '{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}';

implementation

uses
  System.SysUtils;

class function TNativeTraceKernelActivity.IsCandidate(const AEvent: TNativeTraceEvent): Boolean;
begin
  if IsEqualGUID(AEvent.ProviderId, NativeTraceActivityProcessGuid) then
    Exit(AEvent.Descriptor.Id in [3, 4, 5, 6]);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceClassicThreadGuid) then
    Exit(AEvent.Descriptor.Opcode in [1, 2]);
  if IsEqualGUID(AEvent.ProviderId, NativeTraceClassicImageGuid) then
    Exit(AEvent.Descriptor.Opcode in [10, 2]);
  Result := False;
end;

class function TNativeTraceKernelActivity.TryReadClassicV3(const AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult): Boolean;
var
  PointerBytes, NameOffset, NameBytes, I: Integer;
  Ch: Word;

  procedure Field(AIndex: Integer; const AName: string; AType: Word; AOffset, ABytes: Integer);
  begin
    AProperties.Properties[AIndex].Name := AName;
    AProperties.Properties[AIndex].InType := AType;
    AProperties.Properties[AIndex].Data := Copy(AEvent.UserData, AOffset, ABytes);
  end;

begin
  AProperties := Default(TNativeTracePropertyResult);
  Result := False;
  if (AEvent.Descriptor.Version <> 3) or not IsCandidate(AEvent) then Exit;
  if not (IsEqualGUID(AEvent.ProviderId, NativeTraceClassicThreadGuid) or
    IsEqualGUID(AEvent.ProviderId, NativeTraceClassicImageGuid)) then Exit;
  if ((AEvent.HeaderFlags and $0100) = 0) or ((AEvent.HeaderFlags and $000C) <> 0) then Exit;
  for I := 0 to High(AEvent.ExtendedData) do
    if AEvent.ExtendedData[I].ExtType = 11 then Exit;
  case AEvent.HeaderFlags and $0060 of
    $0020: PointerBytes := 4;
    $0040: PointerBytes := 8;
  else Exit;
  end;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceClassicThreadGuid) then
  begin
    // PID/TID, seven pointer fields, subprocess tag and four priority/flag bytes.
    if Length(AEvent.UserData) < 16 + PointerBytes * 7 then Exit;
    SetLength(AProperties.Properties, 3);
    Field(0, 'ProcessID', 8, 0, 4);
    Field(1, 'ThreadID', 8, 4, 4);
    Field(2, 'Win32StartAddr', 16, 8 + PointerBytes * 5, PointerBytes);
  end
  else
  begin
    // Three pointers plus PID, checksum, timestamp and reserved DWORD fields.
    NameOffset := 32 + PointerBytes * 3;
    if (Length(AEvent.UserData) < NameOffset + 2) or
      (Length(AEvent.UserData) > NameOffset + 65536) then Exit;
    NameBytes := Length(AEvent.UserData) - NameOffset;
    if NameBytes mod 2 <> 0 then Exit;
    I := 0;
    Ch := 1;
    while I < NameBytes do
    begin
      Move(AEvent.UserData[NameOffset + I], Ch, 2);
      if Ch = 0 then Break;
      Inc(I, 2);
    end;
    if (Ch <> 0) or (I + 2 <> NameBytes) then Exit;
    SetLength(AProperties.Properties, 4);
    Field(0, 'ImageBase', 16, 0, PointerBytes);
    Field(1, 'ImageSize', 16, PointerBytes, PointerBytes);
    Field(2, 'ProcessID', 8, PointerBytes * 2, 4);
    Field(3, 'FileName', 1, NameOffset, NameBytes);
  end;
  Result := True;
end;

class function TNativeTraceKernelActivity.TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceActivitySignal): Boolean;
var
  Value: UInt64;
  IsThread: Boolean;
begin
  ASignal := Default(TNativeTraceActivitySignal);
  Result := False;
  if (AProperties.Status <> 0) or not IsCandidate(AEvent) then Exit;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceActivityProcessGuid) then
  begin
    case AEvent.Descriptor.Id of
      3: ASignal.Kind := TNativeTraceActivityKind.ThreadStarted;
      4: ASignal.Kind := TNativeTraceActivityKind.ThreadStopped;
      5: ASignal.Kind := TNativeTraceActivityKind.ImageLoaded;
      6: ASignal.Kind := TNativeTraceActivityKind.ImageUnloaded;
    else
      Exit;
    end;
  end
  else if IsEqualGUID(AEvent.ProviderId, NativeTraceClassicThreadGuid) then
  begin
    if AEvent.Descriptor.Opcode = 1 then ASignal.Kind := TNativeTraceActivityKind.ThreadStarted
    else ASignal.Kind := TNativeTraceActivityKind.ThreadStopped;
  end
  else
  begin
    if AEvent.Descriptor.Opcode = 10 then ASignal.Kind := TNativeTraceActivityKind.ImageLoaded
    else ASignal.Kind := TNativeTraceActivityKind.ImageUnloaded;
  end;
  if not (AProperties.TryUnsigned('ProcessID', Value) or AProperties.TryUnsigned('PID', Value)) or
    (Value = 0) or (Value > High(Cardinal)) then Exit;
  ASignal.ProcessId := Cardinal(Value);
  IsThread := ASignal.Kind in [TNativeTraceActivityKind.ThreadStarted, TNativeTraceActivityKind.ThreadStopped];
  if IsThread then
  begin
    if not AProperties.TryUnsigned('ThreadID', Value) or (Value = 0) or (Value > High(Cardinal)) then Exit;
    ASignal.ThreadId := Cardinal(Value);
    if AProperties.TryUnsigned('Win32StartAddr', Value) or AProperties.TryUnsigned('StartAddr', Value) then
      ASignal.StartAddress := Value;
  end
  else
  begin
    if not AProperties.TryUnsigned('ImageBase', ASignal.ImageBase) then Exit;
    if not AProperties.TryUnsigned('ImageSize', ASignal.ImageSize) then Exit;
    if not AProperties.TryText('ImageName', ASignal.ImageName) then
      AProperties.TryText('FileName', ASignal.ImageName);
  end;
  ASignal.Timestamp := AEvent.TimeStamp;
  Result := True;
end;

end.
