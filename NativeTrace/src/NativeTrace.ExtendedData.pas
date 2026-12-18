// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.ExtendedData;

interface

uses
  NativeTrace.Events;

const
  NativeTraceProcessStartKeyType = $000D;

function TryGetEmitterProcessStartKey(const AEvent: TNativeTraceEvent; out AKey: UInt64): Boolean;

implementation

function TryGetEmitterProcessStartKey(const AEvent: TNativeTraceEvent; out AKey: UInt64): Boolean;
var
  Item: TNativeTraceExtendedItem;
  Candidate: UInt64;
  Found: Boolean;
begin
  AKey := 0;
  Found := False;
  for Item in AEvent.ExtendedData do
  begin
    if Item.ExtType <> NativeTraceProcessStartKeyType then Continue;
    if Length(Item.Data) <> SizeOf(UInt64) then Exit(False);
    Move(Item.Data[0], Candidate, SizeOf(UInt64));
    if Candidate = 0 then Exit(False);
    if Found and (Candidate <> AKey) then Exit(False);
    AKey := Candidate;
    Found := True;
  end;
  Result := Found;
end;

end.
