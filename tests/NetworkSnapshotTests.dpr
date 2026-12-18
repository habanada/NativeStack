// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program NetworkSnapshotTests;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, NativeProcesses.Network in '..\NativeProcesses\src\NativeProcesses.Network.pas';

type
  TMockNetworkMode = (nmNormal, nmRetry, nmMalformed, nmDenied, nmTooLarge, nmListener, nmEmpty, nmAllEmpty);

  TMockNetworkBackend = class(TInterfacedObject, INativeNetworkTableBackend)
  private
    FMode: TMockNetworkMode;
    FCalls: array[TNativeNetworkTableKind] of Integer;
    FTables: array[TNativeNetworkTableKind] of TBytes;
  public
    constructor Create(AMode: TMockNetworkMode);
    function QueryTable(AKind: TNativeNetworkTableKind; ABuffer: Pointer; var ASize: Cardinal): Cardinal;
    function Calls(AKind: TNativeNetworkTableKind): Integer;
  end;

procedure Check(ACondition: Boolean; const AMessage: string);
begin
  if not ACondition then raise Exception.Create(AMessage);
end;

procedure Put32(var AData: TBytes; AOffset: Integer; AValue: Cardinal);
begin
  Check((AOffset >= 0) and (AOffset + 4 <= Length(AData)), 'Invalid mock data offset');
  Move(AValue, AData[AOffset], SizeOf(AValue));
end;

function TableWithOneRow(ARowSize: Integer): TBytes;
begin
  SetLength(Result, 4 + ARowSize);
  FillChar(Result[0], Length(Result), 0);
  Put32(Result, 0, 1);
end;

constructor TMockNetworkBackend.Create(AMode: TMockNetworkMode);
var
  Kind: TNativeNetworkTableKind;
begin
  inherited Create;
  FMode := AMode;
  FTables[nntTcp4] := TableWithOneRow(24);
  Put32(FTables[nntTcp4], 4, 5);
  Put32(FTables[nntTcp4], 8, $0100007F);
  Put32(FTables[nntTcp4], 12, $0000901F);
  Put32(FTables[nntTcp4], 16, $0200000A);
  Put32(FTables[nntTcp4], 20, $0000BB01);
  Put32(FTables[nntTcp4], 24, 1234);
  FTables[nntTcp6] := TableWithOneRow(56);
  FTables[nntTcp6][19] := 1;
  Put32(FTables[nntTcp6], 24, $00005000);
  FTables[nntTcp6][28] := $20;
  FTables[nntTcp6][29] := $01;
  FTables[nntTcp6][30] := $0D;
  FTables[nntTcp6][31] := $B8;
  FTables[nntTcp6][43] := 1;
  Put32(FTables[nntTcp6], 48, $0000BB01);
  Put32(FTables[nntTcp6], 52, 5);
  Put32(FTables[nntTcp6], 56, 5678);
  FTables[nntUdp4] := TableWithOneRow(12);
  Put32(FTables[nntUdp4], 4, $0100007F);
  Put32(FTables[nntUdp4], 8, $00003500);
  Put32(FTables[nntUdp4], 12, 4321);
  if FMode = nmListener then Put32(FTables[nntTcp4], 4, 2);
  if FMode = nmEmpty then Put32(FTables[nntTcp4], 0, 0);
  FTables[nntUdp6] := TableWithOneRow(28);
  FTables[nntUdp6][19] := 1;
  Put32(FTables[nntUdp6], 20, $02000000);
  Put32(FTables[nntUdp6], 24, $00003500);
  Put32(FTables[nntUdp6], 28, 8765);
  if FMode = nmAllEmpty then
    for Kind := Low(TNativeNetworkTableKind) to High(TNativeNetworkTableKind) do
    begin
      SetLength(FTables[Kind], 4);
      Put32(FTables[Kind], 0, 0);
    end;
end;

function TMockNetworkBackend.Calls(AKind: TNativeNetworkTableKind): Integer;
begin
  Result := FCalls[AKind];
end;

function TMockNetworkBackend.QueryTable(AKind: TNativeNetworkTableKind; ABuffer: Pointer; var ASize: Cardinal): Cardinal;
var
  LRequired: Cardinal;
begin
  Inc(FCalls[AKind]);
  LRequired := Length(FTables[AKind]);
  if (FMode = nmTooLarge) and (AKind = nntTcp4) then
  begin
    ASize := 17 * 1024 * 1024;
    Exit(ERROR_INSUFFICIENT_BUFFER);
  end;
  if (ABuffer = nil) or (ASize < LRequired) then
  begin
    ASize := LRequired;
    Exit(ERROR_INSUFFICIENT_BUFFER);
  end;
  if (FMode = nmDenied) and (AKind = nntUdp6) then Exit(ERROR_ACCESS_DENIED);
  if (FMode = nmRetry) and (AKind = nntTcp4) and (FCalls[AKind] = 2) then
  begin
    ASize := LRequired + 64;
    Exit(ERROR_INSUFFICIENT_BUFFER);
  end;
  Move(FTables[AKind][0], ABuffer^, LRequired);
  ASize := LRequired;
  if (FMode = nmMalformed) and (AKind = nntTcp6) then PCardinal(ABuffer)^ := 2;
  Result := ERROR_SUCCESS;
end;

procedure TestSuccess;
var
  LBackend: INativeNetworkTableBackend;
  LInspector: TNativeNetworkInspector;
  LConnections: TArray<TNativeNetworkConnection>;
  LFailure: TNativeNetworkFailure;
begin
  LBackend := TMockNetworkBackend.Create(nmNormal);
  LInspector := TNativeNetworkInspector.Create(LBackend);
  try
    Check(LInspector.TryCapture(LConnections, LFailure), 'All four tables should succeed');
    Check(Length(LConnections) = 4, 'Unexpected entry count');
    Check((LConnections[0].Protocol = nnpTcp) and (LConnections[0].Family = nnfIPv4) and (LConnections[0].ProcessId = 1234), 'TCP4 identity mismatch');
    Check((LConnections[0].LocalEndpoint.Address = '127.0.0.1') and (LConnections[0].LocalEndpoint.Port = 8080), 'TCP4 local endpoint mismatch');
    Check((LConnections[0].RemoteEndpoint.Address = '10.0.0.2') and (LConnections[0].RemoteEndpoint.Port = 443), 'TCP4 remote endpoint mismatch');
    Check((LConnections[1].Family = nnfIPv6) and (LConnections[1].ProcessId = 5678), 'TCP6 identity mismatch');
    Check((LConnections[1].LocalEndpoint.Address = '0:0:0:0:0:0:0:1') and (LConnections[1].RemoteEndpoint.Address = '2001:DB8:0:0:0:0:0:1'), 'TCP6 address mismatch');
    Check((LConnections[2].Protocol = nnpUdp) and (LConnections[2].ProcessId = 4321) and (LConnections[2].LocalEndpoint.Port = 53), 'UDP4 mismatch');
    Check((LConnections[3].Protocol = nnpUdp) and (LConnections[3].Family = nnfIPv6) and (LConnections[3].LocalEndpoint.ScopeId = 2), 'UDP6 mismatch');
    Check(LConnections[3].RemoteEndpoint.Address = '', 'UDP must not invent remote endpoint');
  finally
    LInspector.Free;
  end;
end;

procedure TestListenerAndEmpty;
var
  LInspector: TNativeNetworkInspector;
  LConnections: TArray<TNativeNetworkConnection>;
  LFailure: TNativeNetworkFailure;
begin
  LInspector := TNativeNetworkInspector.Create(TMockNetworkBackend.Create(nmListener));
  try
    Check(LInspector.TryCapture(LConnections, LFailure), 'Listener snapshot failed');
    Check((LConnections[0].TcpState = 2) and (LConnections[0].RemoteEndpoint.Address = '') and
      (LConnections[0].RemoteEndpoint.Port = 0), 'Listener remote endpoint must be ignored');
  finally
    LInspector.Free;
  end;
  LInspector := TNativeNetworkInspector.Create(TMockNetworkBackend.Create(nmEmpty));
  try
    Check(LInspector.TryCapture(LConnections, LFailure), 'Empty table must be accepted');
    Check(Length(LConnections) = 3, 'Unexpected number of entries in empty table scenario');
  finally
    LInspector.Free;
  end;
  LInspector := TNativeNetworkInspector.Create(TMockNetworkBackend.Create(nmAllEmpty));
  try
    Check(LInspector.TryCapture(LConnections, LFailure), 'Four empty header-only tables rejected');
    Check(Length(LConnections) = 0, 'Empty network snapshot invented entries');
  finally LInspector.Free; end;
end;

procedure TestRetry;
var
  LMock: TMockNetworkBackend;
  LBackend: INativeNetworkTableBackend;
  LInspector: TNativeNetworkInspector;
  LConnections: TArray<TNativeNetworkConnection>;
  LFailure: TNativeNetworkFailure;
begin
  LMock := TMockNetworkBackend.Create(nmRetry);
  LBackend := LMock;
  LInspector := TNativeNetworkInspector.Create(LBackend);
  try
    Check(LInspector.TryCapture(LConnections, LFailure), 'Retry should succeed');
    Check(LMock.Calls(nntTcp4) = 3, 'Missing resize retry');
  finally
    LInspector.Free;
  end;
end;

procedure TestFailure(AMode: TMockNetworkMode; AKind: TNativeNetworkTableKind; AExpectedCode: Cardinal);
var
  LInspector: TNativeNetworkInspector;
  LConnections: TArray<TNativeNetworkConnection>;
  LFailure: TNativeNetworkFailure;
begin
  LInspector := TNativeNetworkInspector.Create(TMockNetworkBackend.Create(AMode));
  try
    SetLength(LConnections, 1);
    Check(not LInspector.TryCapture(LConnections, LFailure), 'Expected table failure');
    Check((LFailure.Table = AKind) and (LFailure.ErrorCode = AExpectedCode), 'Incorrect failure attribution');
    Check(Length(LConnections) = 0, 'A failed capture must not return partial results');
  finally
    LInspector.Free;
  end;
end;

begin
  try
    TestSuccess;
    TestListenerAndEmpty;
    TestRetry;
    TestFailure(nmMalformed, nntTcp6, ERROR_INVALID_DATA);
    TestFailure(nmDenied, nntUdp6, ERROR_ACCESS_DENIED);
    TestFailure(nmTooLarge, nntTcp4, ERROR_BAD_LENGTH);
    Writeln('PASS: TCP/UDP IPv4/IPv6, signed empty-table loops, retry, bounds and all-or-nothing');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
