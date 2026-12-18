// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program PssInspect;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Pss in '..\..\NativeProcesses\src\NativeProcesses.Pss.pas';

procedure Run;
var
  LInspector: TNativePssInspector;
  LSnapshot: TNativePssSnapshot;
  LFailure: TNativePssFailure;
  LPid: Int64;
  LRegion: TNativePssRegion;
  LShown: Integer;
begin
  if ParamCount > 1 then raise EArgumentException.Create('Usage: PssInspect.exe [PID]');
  LPid := GetCurrentProcessId;
  if ParamCount = 1 then
  begin
    LPid := StrToInt64(ParamStr(1));
    if (LPid <= 0) or (LPid > High(Cardinal)) then raise EArgumentOutOfRangeException.Create('Invalid process ID');
  end;
  LInspector := TNativePssInspector.Create(TNativePssWindowsBackend.Create);
  try
    if not LInspector.TryCapture(Cardinal(LPid), LSnapshot, LFailure) then
      raise Exception.CreateFmt('PSS capture failed: stage=%d Win32=%d', [Ord(LFailure.Stage), LFailure.ErrorCode]);
    LShown := 0;
    for LRegion in LSnapshot.Regions do
    begin
      if LShown >= 20 then Break;
      Writeln('0x', IntToHex(LRegion.BaseAddress, 16), ' length=', LRegion.RegionSize,
        ' state=', LRegion.State, ' protect=', LRegion.Protect, ' type=', LRegion.MemoryType,
        ' path=', LRegion.MappedFileName);
      Inc(LShown);
    end;
    Writeln('PASS: pid=', LSnapshot.ProcessId, ' create=', LSnapshot.CreateTime,
      ' regions=', Length(LSnapshot.Regions), ' shown=', LShown);
  finally
    LInspector.Free;
  end;
end;

begin
  try
    Run;
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
