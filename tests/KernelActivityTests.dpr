// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program KernelActivityTests;

{$APPTYPE CONSOLE}

uses
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  NativeTrace.RecordView in '..\NativeTrace\src\NativeTrace.RecordView.pas',
  NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas',
  NativeTrace.Tdh in '..\NativeTrace\src\NativeTrace.Tdh.pas',
  System.SysUtils, NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.Properties in '..\NativeTrace\src\NativeTrace.Properties.pas', NativeTrace.KernelActivity in '..\NativeTrace\src\NativeTrace.KernelActivity.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

function Number(const AName: string; AValue: UInt64; ABytes: Integer): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.Status := 0;
  Result.InType := 10;
  SetLength(Result.Data, ABytes);
  Move(AValue, Result.Data[0], ABytes);
end;

function Text(const AName, AValue: string): TNativeTraceProperty;
begin
  Result := Default(TNativeTraceProperty);
  Result.Name := AName;
  Result.Status := 0;
  Result.InType := 1;
  SetLength(Result.Data, (Length(AValue) + 1) * 2);
  if AValue <> '' then Move(PWideChar(AValue)^, Result.Data[0], Length(AValue) * 2);
end;

procedure Check;
var
  Event: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Signal: TNativeTraceActivitySignal;
begin
  Event := Default(TNativeTraceEvent);
  Event.ProviderId := NativeTraceActivityProcessGuid;
  Event.ProcessId := 9999;
  Event.Descriptor.Id := 3;
  Event.TimeStamp := 12345;
  Props := Default(TNativeTracePropertyResult);
  Props.Properties := [Number('ProcessID', 102, 4), Number('ThreadID', 300, 4), Number('Win32StartAddr', $FEDCBA98, 8)];
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'ThreadStart decode');
  Require((Signal.ProcessId = 102) and (Signal.ThreadId = 300), 'Thread ID came from event header');
  Require(Signal.StartAddress = $FEDCBA98, 'Thread start address');
  Event.Descriptor.Id := 4;
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal) and
    (Signal.Kind = TNativeTraceActivityKind.ThreadStopped), 'ThreadStop decode');
  Event.Descriptor.Id := 5;
  Props.Properties := [Number('ProcessID', 102, 4), Number('ImageBase', $180000000, 8),
    Number('ImageSize', 8192, 8), Text('ImageName', 'C:\Windows\System32\test.dll')];
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'ImageLoad decode');
  Require((Signal.ImageBase = $180000000) and (Signal.ImageSize = 8192) and (Signal.ProcessId = 102), 'Image fields');
  Event.Descriptor.Id := 6;
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal) and
    (Signal.Kind = TNativeTraceActivityKind.ImageUnloaded), 'ImageUnload decode');
  Event.ProviderId := NativeTraceClassicImageGuid;
  Event.Descriptor.Id := 0;
  Event.Descriptor.Opcode := 10;
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'Classic image load');
  Event.Descriptor.Opcode := 3;
  Require(not TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'Classic rundown misclassified');
  Event.ProviderId := NativeTraceClassicThreadGuid;
  Event.Descriptor.Opcode := 1;
  Props.Properties := [Number('ProcessID', 102, 4), Number('ThreadID', 300, 4)];
  Require(TNativeTraceKernelActivity.TryParse(Event, Props, Signal) and
    (Signal.Kind = TNativeTraceActivityKind.ThreadStarted), 'Classic thread start');
  Props.Properties := [Number('ThreadID', 300, 4)];
  Require(not TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'Missing payload PID accepted');
end;

procedure CheckClassicV3;
var
  Event, Invalid: TNativeTraceEvent;
  Props: TNativeTracePropertyResult;
  Signal: TNativeTraceActivitySignal;
  PointerBytes, I, NameOffset: Integer;
  Pid, Tid: Cardinal;
  Address, ImageSize: UInt64;
  Name: string;
begin
  for I := 0 to 1 do
  begin
    PointerBytes := 4 + I * 4;
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := NativeTraceClassicThreadGuid;
    Event.Descriptor.Version := 3;
    Event.Descriptor.Opcode := 2;
    Event.HeaderFlags := $0100 or $0020;
    Address := $AABBCCDD;
    if PointerBytes = 8 then
    begin
      Event.HeaderFlags := $0100 or $0040;
      Address := UInt64($1122334455667788);
    end;
    Event.ProcessId := 9999;
    SetLength(Event.UserData, 16 + PointerBytes * 7);
    Pid := 42;
    Tid := 77;
    Move(Pid, Event.UserData[0], 4);
    Move(Tid, Event.UserData[4], 4);
    Move(Address, Event.UserData[8 + PointerBytes * 5], PointerBytes);
    Require(TNativeTraceKernelActivity.TryReadClassicV3(Event, Props) and
      TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'Raw thread v3 rejected');
    Require((Signal.ProcessId = 42) and (Signal.ThreadId = 77) and
      (Signal.StartAddress = Address) and (Signal.Kind = TNativeTraceActivityKind.ThreadStopped), 'Raw thread offsets');
    Event.Descriptor.Opcode := 1;
    Require(TNativeTraceKernelActivity.TryReadClassicV3(Event, Props) and
      TNativeTraceKernelActivity.TryParse(Event, Props, Signal) and
      (Signal.Kind = TNativeTraceActivityKind.ThreadStarted), 'Raw thread start');
    Invalid := Event;
    Invalid.UserData := Copy(Event.UserData, 0, 8);
    Require(not TNativeTraceKernelActivity.TryReadClassicV3(Invalid, Props), 'Truncated thread v3 accepted');
    Event.ProviderId := NativeTraceClassicImageGuid;
    Event.Descriptor.Opcode := 10;
    Name := '\Device\volume\Gr' + WideChar($00FC) + 'n.dll';
    NameOffset := 32 + PointerBytes * 3;
    Event.UserData := nil;
    SetLength(Event.UserData, NameOffset + (Length(Name) + 1) * 2);
    ImageSize := $1000;
    Move(Address, Event.UserData[0], PointerBytes);
    Move(ImageSize, Event.UserData[PointerBytes], PointerBytes);
    Move(Pid, Event.UserData[PointerBytes * 2], 4);
    Move(PWideChar(Name)^, Event.UserData[NameOffset], Length(Name) * 2);
    Require(TNativeTraceKernelActivity.TryReadClassicV3(Event, Props) and
      TNativeTraceKernelActivity.TryParse(Event, Props, Signal), 'Raw image v3 rejected');
    Require((Signal.ProcessId = 42) and (Signal.ImageBase = Address) and
      (Signal.ImageSize = ImageSize) and (Signal.ImageName = Name), 'Raw image offsets/Unicode');
    Event.Descriptor.Opcode := 2;
    Require(TNativeTraceKernelActivity.TryReadClassicV3(Event, Props) and
      TNativeTraceKernelActivity.TryParse(Event, Props, Signal) and
      (Signal.Kind = TNativeTraceActivityKind.ImageUnloaded), 'Raw image unload');
    Invalid := Event;
    Invalid.UserData := Copy(Event.UserData);
    Invalid.UserData[Length(Invalid.UserData) - 2] := Ord('X');
    Require(not TNativeTraceKernelActivity.TryReadClassicV3(Invalid, Props), 'Unterminated image name accepted');
    Invalid := Event;
    Invalid.HeaderFlags := $0100 or $0060;
    Require(not TNativeTraceKernelActivity.TryReadClassicV3(Invalid, Props), 'Ambiguous image pointer width accepted');
    Invalid := Event;
    Invalid.Descriptor.Version := 4;
    Require(not TNativeTraceKernelActivity.TryReadClassicV3(Invalid, Props), 'Unknown activity version accepted');
  end;
end;

begin
  try
    Check;
    CheckClassicV3;
    Writeln('PASS: modern/classic thread/image signals, raw v3 layouts, payload PID and validation');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
