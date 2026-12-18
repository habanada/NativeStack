// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program ObservationHistoryTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas',
  System.SysUtils, NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas', NativeProcesses.Monitoring.Observations in '..\NativeProcesses\src\NativeProcesses.Monitoring.Observations.pas',
  NativeProcesses.Monitoring.History in '..\NativeProcesses\src\NativeProcesses.Monitoring.History.pas', NativeProcesses.Monitoring.ObservationHistory in '..\NativeProcesses\src\NativeProcesses.Monitoring.ObservationHistory.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  History: TNativeProcessHistory;
  First, Second: TNativeProcessObservation;
  Events: TArray<TNativeProcessActivity>;
  Kind: TNativeObservationKind;
begin
  History := TNativeProcessHistory.Create(3, 16);
  try
    First := Default(TNativeProcessObservation);
    First.Identity.ProcessId := 111;
    First.Identity.CreateTime := 100;
    First.Kind := TNativeObservationKind.ThreadStart;
    First.ThreadId := 333;
    First.Address := $100000;
    Require(TNativeProcessObservationHistory.Append(First, History), 'First append');
    Second := First;
    Second.Identity.CreateTime := 200;
    Second.Kind := TNativeObservationKind.ImageLoad;
    Second.Description := 'new.dll';
    Require(TNativeProcessObservationHistory.Append(Second, History), 'Second append');
    Events := History.Events(First.Identity);
    Require((Length(Events) = 1) and (Events[0].ThreadId = 333) and
      (Events[0].Kind = TNativeProcessActivityKind.ThreadStart), 'Historical thread overwritten');
    Events := History.Events(Second.Identity);
    Require((Length(Events) = 1) and (Events[0].Description = 'new.dll') and
      (Events[0].Kind = TNativeProcessActivityKind.ImageLoad), 'Wrong process generation');
    for Kind := TNativeObservationKind.FileRead to High(TNativeObservationKind) do
    begin
      Second.Kind := Kind;
      Require(not TNativeProcessObservationHistory.Append(Second, History),
        'Unsupported observation was mislabeled as a thread start');
    end;
    Require(Length(History.Events(Second.Identity)) = 1, 'Unsupported events changed history');
  finally
    History.Free;
  end;
end;

begin
  try
    Check;
    Writeln('PASS: thread/image history, identity isolation and unsupported-kind rejection');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
