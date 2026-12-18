// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program WmiProcessTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, Winapi.ActiveX, System.SysUtils, System.Variants,
  System.Generics.Collections, NativeProcesses.Monitoring.Wmi;

type
  TRow = class(TInterfacedObject, INativeWmiRow)
  public
    Values: TDictionary<string, OleVariant>;
    constructor Create;
    destructor Destroy; override;
    function Read(const AName: string; out AValue: OleVariant): HRESULT;
  end;

constructor TRow.Create;
begin
  inherited;
  Values := TDictionary<string, OleVariant>.Create;
end;

destructor TRow.Destroy;
begin
  Values.Free;
  inherited;
end;

function TRow.Read(const AName: string; out AValue: OleVariant): HRESULT;
begin
  AValue := Unassigned;
  if Values.TryGetValue(LowerCase(AName), AValue) then Result := S_OK
  else Result := HRESULT($80041002);
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Run;
var
  Obj: TRow;
  Row: INativeWmiRow;
  Info: TNativeWmiProcessInfo;
  Event: TNativeWmiProcessEvent;
begin
  Obj := TRow.Create;
  Row := Obj;
  Obj.Values.Add('processid', 42);
  Obj.Values.Add('parentprocessid', 1);
  Obj.Values.Add('sessionid', 3);
  Obj.Values.Add('name', 'test.exe');
  Obj.Values.Add('creationdate', '20261029090000.123456+000');
  Obj.Values.Add('executablepath', Null);
  Obj.Values.Add('commandline', 'test.exe "Gr' + WideChar($00FC) + 'n"');
  Require(TNativeWmiProcessParser.TryProcess(Row, Info), 'Process row rejected');
  Require((Info.ProcessId = 42) and (Info.ParentProcessId = 1), 'PID mapping');
  Require(not Info.ExecutablePath.Available and Info.CommandLine.Available, 'Null field mapping');
  Require(Info.CommandLine.Value = 'test.exe "Gr' + WideChar($00FC) + 'n"', 'Unicode mapping');
  Obj.Values.AddOrSetValue('processid', '4294967296');
  Require(not TNativeWmiProcessParser.TryProcess(Row, Info), 'PID overflow accepted');
  Require(Info.ProcessId = 0, 'Partial result escaped');
  Obj.Values.AddOrSetValue('processid', -1);
  Require(not TNativeWmiProcessParser.TryProcess(Row, Info), 'Negative PID accepted');
  Obj.Values.AddOrSetValue('processid', 42);
  Obj.Values.Add('__class', 'Win32_ProcessStartTrace');
  Obj.Values.Add('processname', 'test.exe');
  Obj.Values.Add('time_created', '134377380001234567');
  Require(TNativeWmiProcessParser.TryEvent(Row, Event), 'Start row rejected');
  Require((Event.Kind = TNativeWmiProcessEventKind.Started) and
    (Event.EventTime100ns = UInt64(134377380001234567)), 'Event time lost precision');
  Obj.Values.AddOrSetValue('__class', 'Win32_ProcessStopTrace');
  Obj.Values.Add('exitstatus', '4294967295');
  Require(TNativeWmiProcessParser.TryEvent(Row, Event), 'Stop row rejected');
  Require(Event.HasExitStatus and (Event.ExitStatus = High(Cardinal)), 'Exit status mapping');
  Obj.Values.AddOrSetValue('time_created', 1.5);
  Require(not TNativeWmiProcessParser.TryEvent(Row, Event), 'Floating point timestamp accepted');
  Obj.Values.AddOrSetValue('__class', '__InstanceDeletionEvent');
  Require(not TNativeWmiProcessParser.TryEvent(Row, Event), 'Unknown event accepted');
end;

begin
  try
    Run;
    Writeln('PASS: WMI nulls, Unicode, PID bounds, event classes and exact uint64 conversion');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
