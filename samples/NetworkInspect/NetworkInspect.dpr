// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NetworkInspect;

{$APPTYPE CONSOLE}

uses
  System.SysUtils, NativeProcesses.Network in '..\..\NativeProcesses\src\NativeProcesses.Network.pas';

procedure Run;
var
  LInspector: TNativeNetworkInspector;
  LConnections: TArray<TNativeNetworkConnection>;
  LFailure: TNativeNetworkFailure;
  LConnection: TNativeNetworkConnection;
  LRequestedPid: Int64;
  LCount, LShown: Integer;
  LProtocol, LFamily, LRemote: string;
begin
  if ParamCount > 1 then raise EArgumentException.Create('Usage: NetworkInspect.exe [PID]');
  LRequestedPid := 0;
  if ParamCount = 1 then
  begin
    LRequestedPid := StrToInt64(ParamStr(1));
    if (LRequestedPid <= 0) or (LRequestedPid > High(Cardinal)) then
      raise EArgumentOutOfRangeException.Create('PID must be a positive 32-bit value');
  end;
  LInspector := TNativeNetworkInspector.Create(TIpHelperNetworkBackend.Create);
  try
    if not LInspector.TryCapture(LConnections, LFailure) then
      raise Exception.CreateFmt('Network table %d failed: Win32 error %d', [Ord(LFailure.Table), LFailure.ErrorCode]);
    LCount := 0;
    LShown := 0;
    for LConnection in LConnections do
    begin
      if (LRequestedPid <> 0) and (LConnection.ProcessId <> Cardinal(LRequestedPid)) then Continue;
      Inc(LCount);
      if LShown >= 40 then Continue;
      if LConnection.Protocol = nnpTcp then LProtocol := 'TCP' else LProtocol := 'UDP';
      if LConnection.Family = nnfIPv4 then LFamily := '4' else LFamily := '6';
      LRemote := '-';
      if LConnection.Protocol = nnpTcp then
        LRemote := LConnection.RemoteEndpoint.Address + ':' + IntToStr(LConnection.RemoteEndpoint.Port);
      Writeln(LProtocol, LFamily, ' pid=', LConnection.ProcessId, ' ', LConnection.LocalEndpoint.Address, ':',
        LConnection.LocalEndpoint.Port, ' -> ', LRemote, ' state=', LConnection.TcpState);
      Inc(LShown);
    end;
    Writeln('PASS: entries=', LCount, ' shown=', LShown, ' all-tables=', Length(LConnections));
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
