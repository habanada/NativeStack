// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SystemSnapshotTests;

{$APPTYPE CONSOLE}

uses
  NativeProcesses.NtApi.Buffer in '..\NativeProcesses\src\NativeProcesses.NtApi.Buffer.pas',
  NativeProcesses.NtApi.Provider in '..\NativeProcesses\src\NativeProcesses.NtApi.Provider.pas',
  NativeProcesses.Processes in '..\NativeProcesses\src\NativeProcesses.Processes.pas',
  System.SysUtils, NativeProcesses.NtApi.Types in '..\NativeProcesses\src\NativeProcesses.NtApi.Types.pas', NativeProcesses.Snapshots in '..\NativeProcesses\src\NativeProcesses.Snapshots.pas';

procedure Require(AOk: Boolean; const AMessage: string);
begin
  if not AOk then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Data: TBytes;
  Header: PSystemProcessInformationHeader;
  Info: TNativeSystemSnapshot;
  Name: string;
  Failed: Boolean;
begin
  SetLength(Data, 400);
  FillChar(Data[0], Length(Data), 0);
  Header := PSystemProcessInformationHeader(@Data[0]);
  Header^.NumberOfThreads := 1;
  Header^.UniqueProcessId := 123;
  Header^.CreateTime := 10000;
  Header^.KernelTime := 10000000;
  Header^.UserTime := 20000000;
  Header^.HandleCount := 9;
  PNativeUInt(@Data[144])^ := 32768;
  PNativeUInt(@Data[200])^ := 16384;
  PInt64(@Data[208])^ := 5;
  PInt64(@Data[232])^ := 2048;
  PNativeUInt(@Data[256 + 48])^ := 777;
  PInt64(@Data[256 + 16])^ := 2222;
  PCardinal(@Data[256 + 64])^ := 15;
  Name := 'sample.exe';
  Header^.ImageName.Length := Word(Length(Name) * 2);
  Header^.ImageName.Buffer := PWideChar(@Data[336]);
  Move(PWideChar(Name)^, Data[336], Header^.ImageName.Length);
  Info := TNativeProcessSnapshotSource.Parse(Data, 1000);
  Require((Length(Info.Processes) = 1) and (Length(Info.Threads) = 1), 'Snapshot counts');
  Require((Info.Processes[0].ProcessInfo.ImageName = Name) and (Info.Processes[0].ReadBytes = 2048), 'Snapshot fields');
  Require((Info.Threads[0].ThreadId = 777) and (Info.Threads[0].Identity.CreateTime = 10000), 'Thread generation');
  Require(Info.Threads[0].ContextSwitches = 15, 'Thread layout');
  Header^.NumberOfThreads := 3;
  Failed := False;
  try
    TNativeProcessSnapshotSource.Parse(Data, 1000);
  except
    on EArgumentException do Failed := True;
  end;
  Require(Failed, 'Truncated threads accepted');
end;

begin
  try
    Check;
    Writeln('PASS: full process ABI, thread offsets, bounds, generation');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
