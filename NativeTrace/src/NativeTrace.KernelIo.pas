// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.KernelIo;

interface

{$SCOPEDENUMS ON}

uses
  NativeTrace.Events, NativeTrace.Properties;

type
  TNativeTraceIoKind = (DiskRead, DiskWrite, TcpSend, TcpReceive, UdpSend, UdpReceive);
  TNativeTraceIoSignal = record
    Kind: TNativeTraceIoKind;
    ProcessId: Cardinal;
    ProcessIdFromPayload: Boolean;
    Size: UInt64;
    Timestamp: Int64;
  end;

  TNativeTraceKernelIo = class
  public
    class function TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceIoSignal): Boolean; static;
  end;

const
  NativeTraceDiskIoGuid: TGUID = '{3D6FA8D4-FE05-11D0-9DDA-00C04FD7BA7C}';
  NativeTraceTcpIpGuid: TGUID = '{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}';
  NativeTraceIoUdpGuid: TGUID = '{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}';

implementation

uses
  System.SysUtils;

class function TNativeTraceKernelIo.TryParse(const AEvent: TNativeTraceEvent; const AProperties: TNativeTracePropertyResult; out ASignal: TNativeTraceIoSignal): Boolean;
var
  Value: UInt64;
begin
  Result := False;
  ASignal := Default(TNativeTraceIoSignal);
  if AProperties.Status <> 0 then Exit;
  if IsEqualGUID(AEvent.ProviderId, NativeTraceDiskIoGuid) then
  begin
    case AEvent.Descriptor.Opcode of
      10: ASignal.Kind := TNativeTraceIoKind.DiskRead;
      11: ASignal.Kind := TNativeTraceIoKind.DiskWrite;
    else
      Exit;
    end;
    if not AProperties.TryUnsigned('TransferSize', ASignal.Size) then Exit;
  end
  else if IsEqualGUID(AEvent.ProviderId, NativeTraceTcpIpGuid) then
  begin
    if (AEvent.Descriptor.Opcode in [26, 27]) and (AEvent.Descriptor.Version <> 2) then Exit;
    case AEvent.Descriptor.Opcode of
      10, 26: ASignal.Kind := TNativeTraceIoKind.TcpSend;
      11, 27: ASignal.Kind := TNativeTraceIoKind.TcpReceive;
    else
      Exit;
    end;
    if not AProperties.TryUnsigned('size', ASignal.Size) then Exit;
  end
  else if IsEqualGUID(AEvent.ProviderId, NativeTraceIoUdpGuid) then
  begin
    if AEvent.Descriptor.Version <> 2 then Exit;
    case AEvent.Descriptor.Opcode of
      10, 26: ASignal.Kind := TNativeTraceIoKind.UdpSend;
      11, 27: ASignal.Kind := TNativeTraceIoKind.UdpReceive;
    else Exit;
    end;
    if not AProperties.TryUnsigned('size', ASignal.Size) then Exit;
  end
  else
    Exit;
  ASignal.ProcessId := AEvent.ProcessId;
  if (AProperties.TryUnsigned('ProcessId', Value) or AProperties.TryUnsigned('PID', Value)) and
    (Value <= High(Cardinal)) and (Value <> 0) then
  begin
    ASignal.ProcessId := Cardinal(Value);
    ASignal.ProcessIdFromPayload := True;
  end;
  if ASignal.ProcessId = 0 then Exit;
  ASignal.Timestamp := AEvent.TimeStamp;
  Result := True;
end;

end.
