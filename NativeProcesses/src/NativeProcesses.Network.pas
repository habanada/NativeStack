// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Network;

interface

uses
  Winapi.Windows, System.SysUtils;

type
  TNativeNetworkTableKind = (nntTcp4, nntTcp6, nntUdp4, nntUdp6);
  TNativeNetworkProtocol = (nnpTcp, nnpUdp);
  TNativeNetworkFamily = (nnfIPv4, nnfIPv6);

  TNativeNetworkEndpoint = record
    Address: string;
    Port: Word;
    ScopeId: Cardinal;
  end;

  TNativeNetworkConnection = record
    Protocol: TNativeNetworkProtocol;
    Family: TNativeNetworkFamily;
    ProcessId: Cardinal;
    LocalEndpoint: TNativeNetworkEndpoint;
    RemoteEndpoint: TNativeNetworkEndpoint;
    TcpState: Cardinal;
  end;

  TNativeNetworkFailure = record
    Table: TNativeNetworkTableKind;
    ErrorCode: Cardinal;
  end;

  INativeNetworkTableBackend = interface
    ['{E3A6F731-07E3-45A1-9C5A-BDD6EAF00E2A}']
    function QueryTable(AKind: TNativeNetworkTableKind; ABuffer: Pointer; var ASize: Cardinal): Cardinal;
  end;

  TIpHelperNetworkBackend = class(TInterfacedObject, INativeNetworkTableBackend)
  public
    function QueryTable(AKind: TNativeNetworkTableKind; ABuffer: Pointer; var ASize: Cardinal): Cardinal;
  end;

  TNativeNetworkInspector = class
  private
    FBackend: INativeNetworkTableBackend;
    function ReadTable(AKind: TNativeNetworkTableKind; out AConnections: TArray<TNativeNetworkConnection>): Cardinal;
    class function ParseTable(const ABuffer: TBytes; AKind: TNativeNetworkTableKind; out AConnections: TArray<TNativeNetworkConnection>): Boolean; static;
  public
    constructor Create(const ABackend: INativeNetworkTableBackend);
    function TryCapture(out AConnections: TArray<TNativeNetworkConnection>; out AFailure: TNativeNetworkFailure): Boolean;
  end;

implementation

const
  NativeAfInet = 2;
  NativeAfInet6 = 23;
  TcpTableOwnerPidAll = 5;
  UdpTableOwnerPid = 1;
  MaxNetworkTableBytes = 16 * 1024 * 1024;
  MaxNetworkQueryAttempts = 5;
  MaxNetworkEntriesPerTable = 200000;
  TcpListenState = 2;

type
  TNetworkAddress6 = array[0..15] of Byte;

  TMibTcp4OwnerPid = record
    State: Cardinal;
    LocalAddress: Cardinal;
    LocalPort: Cardinal;
    RemoteAddress: Cardinal;
    RemotePort: Cardinal;
    OwningPid: Cardinal;
  end;

  TMibTcp6OwnerPid = record
    LocalAddress: TNetworkAddress6;
    LocalScopeId: Cardinal;
    LocalPort: Cardinal;
    RemoteAddress: TNetworkAddress6;
    RemoteScopeId: Cardinal;
    RemotePort: Cardinal;
    State: Cardinal;
    OwningPid: Cardinal;
  end;

  TMibUdp4OwnerPid = record
    LocalAddress: Cardinal;
    LocalPort: Cardinal;
    OwningPid: Cardinal;
  end;

  TMibUdp6OwnerPid = record
    LocalAddress: TNetworkAddress6;
    LocalScopeId: Cardinal;
    LocalPort: Cardinal;
    OwningPid: Cardinal;
  end;

function ApiGetExtendedTcpTable(ABuffer: Pointer; var ASize: Cardinal; AOrder: BOOL; AFamily, AClass, AReserved: Cardinal): Cardinal; stdcall; external 'iphlpapi.dll' name 'GetExtendedTcpTable';
function ApiGetExtendedUdpTable(ABuffer: Pointer; var ASize: Cardinal; AOrder: BOOL; AFamily, AClass, AReserved: Cardinal): Cardinal; stdcall; external 'iphlpapi.dll' name 'GetExtendedUdpTable';

function NetworkPort(AValue: Cardinal): Word;
begin
  Result := Word(((AValue and $FF) shl 8) or ((AValue shr 8) and $FF));
end;

function NetworkScope(AValue: Cardinal): Cardinal;
begin
  Result := ((AValue and $FF) shl 24) or ((AValue and $FF00) shl 8) or ((AValue shr 8) and $FF00) or (AValue shr 24);
end;

function Address4(AValue: Cardinal): string;
var
  LBytes: PByte;
begin
  LBytes := @AValue;
  Result := Format('%d.%d.%d.%d', [LBytes[0], LBytes[1], LBytes[2], LBytes[3]]);
end;

function Address6(const AValue: TNetworkAddress6): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to 7 do
  begin
    if I <> 0 then Result := Result + ':';
    Result := Result + IntToHex((Cardinal(AValue[I * 2]) shl 8) or AValue[I * 2 + 1], 1);
  end;
end;

function TIpHelperNetworkBackend.QueryTable(AKind: TNativeNetworkTableKind; ABuffer: Pointer; var ASize: Cardinal): Cardinal;
begin
  case AKind of
    nntTcp4: Result := ApiGetExtendedTcpTable(ABuffer, ASize, False, NativeAfInet, TcpTableOwnerPidAll, 0);
    nntTcp6: Result := ApiGetExtendedTcpTable(ABuffer, ASize, False, NativeAfInet6, TcpTableOwnerPidAll, 0);
    nntUdp4: Result := ApiGetExtendedUdpTable(ABuffer, ASize, False, NativeAfInet, UdpTableOwnerPid, 0);
    nntUdp6: Result := ApiGetExtendedUdpTable(ABuffer, ASize, False, NativeAfInet6, UdpTableOwnerPid, 0);
  else
    Result := ERROR_INVALID_PARAMETER;
  end;
end;

constructor TNativeNetworkInspector.Create(const ABackend: INativeNetworkTableBackend);
begin
  inherited Create;
  if ABackend = nil then raise EArgumentNilException.Create('ABackend');
  FBackend := ABackend;
end;

class function TNativeNetworkInspector.ParseTable(const ABuffer: TBytes; AKind: TNativeNetworkTableKind; out AConnections: TArray<TNativeNetworkConnection>): Boolean;
var
  LCount, LRowSize: Cardinal;
  I: Integer;
  LOffset: NativeUInt;
  LTcp4: TMibTcp4OwnerPid;
  LTcp6: TMibTcp6OwnerPid;
  LUdp4: TMibUdp4OwnerPid;
  LUdp6: TMibUdp6OwnerPid;
  LConnection: TNativeNetworkConnection;
begin
  AConnections := nil;
  if Length(ABuffer) < SizeOf(Cardinal) then Exit(False);
  case AKind of
    nntTcp4: LRowSize := SizeOf(TMibTcp4OwnerPid);
    nntTcp6: LRowSize := SizeOf(TMibTcp6OwnerPid);
    nntUdp4: LRowSize := SizeOf(TMibUdp4OwnerPid);
    nntUdp6: LRowSize := SizeOf(TMibUdp6OwnerPid);
  else
    Exit(False);
  end;
  Move(ABuffer[0], LCount, SizeOf(LCount));
  if (LCount > MaxNetworkEntriesPerTable) or
    (LCount > Cardinal((Length(ABuffer) - SizeOf(Cardinal)) div Integer(LRowSize))) then Exit(False);
  SetLength(AConnections, LCount);
  LOffset := SizeOf(Cardinal);
  for I := 0 to Integer(LCount) - 1 do
  begin
    LConnection := Default(TNativeNetworkConnection);
    case AKind of
      nntTcp4:
      begin
        Move(ABuffer[LOffset], LTcp4, SizeOf(LTcp4));
        LConnection.Protocol := nnpTcp;
        LConnection.Family := nnfIPv4;
        LConnection.ProcessId := LTcp4.OwningPid;
        LConnection.TcpState := LTcp4.State;
        LConnection.LocalEndpoint.Address := Address4(LTcp4.LocalAddress);
        LConnection.LocalEndpoint.Port := NetworkPort(LTcp4.LocalPort);
        if LTcp4.State <> TcpListenState then
        begin
          LConnection.RemoteEndpoint.Address := Address4(LTcp4.RemoteAddress);
          LConnection.RemoteEndpoint.Port := NetworkPort(LTcp4.RemotePort);
        end;
      end;
      nntTcp6:
      begin
        Move(ABuffer[LOffset], LTcp6, SizeOf(LTcp6));
        LConnection.Protocol := nnpTcp;
        LConnection.Family := nnfIPv6;
        LConnection.ProcessId := LTcp6.OwningPid;
        LConnection.TcpState := LTcp6.State;
        LConnection.LocalEndpoint.Address := Address6(LTcp6.LocalAddress);
        LConnection.LocalEndpoint.ScopeId := NetworkScope(LTcp6.LocalScopeId);
        LConnection.LocalEndpoint.Port := NetworkPort(LTcp6.LocalPort);
        if LTcp6.State <> TcpListenState then
        begin
          LConnection.RemoteEndpoint.Address := Address6(LTcp6.RemoteAddress);
          LConnection.RemoteEndpoint.ScopeId := NetworkScope(LTcp6.RemoteScopeId);
          LConnection.RemoteEndpoint.Port := NetworkPort(LTcp6.RemotePort);
        end;
      end;
      nntUdp4:
      begin
        Move(ABuffer[LOffset], LUdp4, SizeOf(LUdp4));
        LConnection.Protocol := nnpUdp;
        LConnection.Family := nnfIPv4;
        LConnection.ProcessId := LUdp4.OwningPid;
        LConnection.LocalEndpoint.Address := Address4(LUdp4.LocalAddress);
        LConnection.LocalEndpoint.Port := NetworkPort(LUdp4.LocalPort);
      end;
      nntUdp6:
      begin
        Move(ABuffer[LOffset], LUdp6, SizeOf(LUdp6));
        LConnection.Protocol := nnpUdp;
        LConnection.Family := nnfIPv6;
        LConnection.ProcessId := LUdp6.OwningPid;
        LConnection.LocalEndpoint.Address := Address6(LUdp6.LocalAddress);
        LConnection.LocalEndpoint.ScopeId := NetworkScope(LUdp6.LocalScopeId);
        LConnection.LocalEndpoint.Port := NetworkPort(LUdp6.LocalPort);
      end;
    end;
    AConnections[I] := LConnection;
    Inc(LOffset, LRowSize);
  end;
  Result := True;
end;

function TNativeNetworkInspector.ReadTable(AKind: TNativeNetworkTableKind; out AConnections: TArray<TNativeNetworkConnection>): Cardinal;
var
  LBuffer: TBytes;
  LSize, LReturned: Cardinal;
  I: Integer;
begin
  AConnections := nil;
  LSize := 0;
  Result := FBackend.QueryTable(AKind, nil, LSize);
  if (Result <> ERROR_INSUFFICIENT_BUFFER) and (Result <> ERROR_BUFFER_OVERFLOW) then
  begin
    if Result = ERROR_SUCCESS then Result := ERROR_INVALID_DATA;
    Exit;
  end;
  for I := 1 to MaxNetworkQueryAttempts do
  begin
    if (LSize < SizeOf(Cardinal)) or (LSize > MaxNetworkTableBytes) then Exit(ERROR_BAD_LENGTH);
    SetLength(LBuffer, LSize);
    LReturned := LSize;
    Result := FBackend.QueryTable(AKind, @LBuffer[0], LReturned);
    if Result = ERROR_SUCCESS then
    begin
      if (LReturned < SizeOf(Cardinal)) or (LReturned > LSize) then Exit(ERROR_INVALID_DATA);
      SetLength(LBuffer, LReturned);
      if not ParseTable(LBuffer, AKind, AConnections) then Exit(ERROR_INVALID_DATA);
      Exit(ERROR_SUCCESS);
    end;
    if (Result <> ERROR_INSUFFICIENT_BUFFER) and (Result <> ERROR_BUFFER_OVERFLOW) then Exit;
    if LReturned <= LSize then
    begin
      if LSize > MaxNetworkTableBytes div 2 then Exit(ERROR_BAD_LENGTH);
      LSize := LSize * 2;
    end
    else LSize := LReturned;
  end;
  Result := ERROR_INSUFFICIENT_BUFFER;
end;

function TNativeNetworkInspector.TryCapture(out AConnections: TArray<TNativeNetworkConnection>; out AFailure: TNativeNetworkFailure): Boolean;
var
  LKind: TNativeNetworkTableKind;
  LEntries: TArray<TNativeNetworkConnection>;
  LAll: TArray<TNativeNetworkConnection>;
  LIndex, I: Integer;
begin
  AConnections := nil;
  AFailure := Default(TNativeNetworkFailure);
  LAll := nil;
  for LKind := Low(TNativeNetworkTableKind) to High(TNativeNetworkTableKind) do
  begin
    AFailure.Table := LKind;
    AFailure.ErrorCode := ReadTable(LKind, LEntries);
    if AFailure.ErrorCode <> ERROR_SUCCESS then Exit(False);
    LIndex := Length(LAll);
    SetLength(LAll, LIndex + Length(LEntries));
    for I := 0 to High(LEntries) do LAll[LIndex + I] := LEntries[I];
  end;
  AConnections := LAll;
  Result := True;
end;

end.
