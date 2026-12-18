// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ExtendedDataTests;

{$APPTYPE CONSOLE}

uses
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  System.SysUtils, NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.ExtendedData in '..\NativeTrace\src\NativeTrace.ExtendedData.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Event: TNativeTraceEvent;
  Key, Value: UInt64;
begin
  Event := Default(TNativeTraceEvent);
  Require(not TryGetEmitterProcessStartKey(Event, Key), 'Missing key accepted');
  SetLength(Event.ExtendedData, 1);
  Event.ExtendedData[0].ExtType := NativeTraceProcessStartKeyType;
  Value := $7BCDEF1234567890;
  SetLength(Event.ExtendedData[0].Data, SizeOf(UInt64));
  Move(Value, Event.ExtendedData[0].Data[0], SizeOf(UInt64));
  Require(TryGetEmitterProcessStartKey(Event, Key) and (Key = Value), 'Emitter key invalid');
  SetLength(Event.ExtendedData[0].Data, 7);
  Require(not TryGetEmitterProcessStartKey(Event, Key), 'Truncated key accepted');
  SetLength(Event.ExtendedData[0].Data, 8);
  Move(Value, Event.ExtendedData[0].Data[0], SizeOf(UInt64));
  SetLength(Event.ExtendedData, 2);
  Event.ExtendedData[1].ExtType := NativeTraceProcessStartKeyType;
  SetLength(Event.ExtendedData[1].Data, 8);
  Value := Value + 1;
  Move(Value, Event.ExtendedData[1].Data[0], SizeOf(UInt64));
  Require(not TryGetEmitterProcessStartKey(Event, Key), 'Contradicting keys accepted');
end;

begin
  try
    Check;
    Writeln('PASS: ETW emitter process start key, length and conflict checks');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
