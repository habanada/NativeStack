// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.RecordView;

interface

uses
  System.SysUtils, NativeTrace.Records, NativeTrace.Events;

type
  TNativeTraceRecordView = class
  private
    FEvent: TNativeTraceEvent;
    FRecord: TTraceEventRecord;
    FExtended: TArray<TTraceExtendedDataItem>;
  public
    constructor Create(const AEvent: TNativeTraceEvent);
    function RecordPointer: PTraceEventRecord;
  end;

implementation

constructor TNativeTraceRecordView.Create(const AEvent: TNativeTraceEvent);
var
  I: Integer;
begin
  inherited Create;
  FEvent := AEvent;
  if (Length(FEvent.UserData) > High(Word)) or (Length(FEvent.ExtendedData) > High(Word)) then
    raise EArgumentOutOfRangeException.Create('ETW record exceeds native field sizes');
  FRecord := Default(TTraceEventRecord);
  FRecord.EventHeader := FEvent.Header;
  FRecord.BufferContext := FEvent.BufferContext;
  FRecord.UserDataLength := Word(Length(FEvent.UserData));
  if FRecord.UserDataLength > 0 then FRecord.UserData := @FEvent.UserData[0];
  SetLength(FExtended, Length(FEvent.ExtendedData));
  FRecord.ExtendedDataCount := Word(Length(FExtended));
  for I := 0 to High(FExtended) do
  begin
    if Length(FEvent.ExtendedData[I].Data) > High(Word) then
      raise EArgumentOutOfRangeException.Create('ETW extended data exceeds native field sizes');
    FExtended[I] := Default(TTraceExtendedDataItem);
    FExtended[I].Reserved1 := FEvent.ExtendedData[I].Reserved1;
    FExtended[I].ExtType := FEvent.ExtendedData[I].ExtType;
    FExtended[I].Linkage := FEvent.ExtendedData[I].Linkage;
    FExtended[I].DataSize := Word(Length(FEvent.ExtendedData[I].Data));
    if FExtended[I].DataSize > 0 then FExtended[I].DataPtr := UInt64(NativeUInt(@FEvent.ExtendedData[I].Data[0]));
  end;
  if Length(FExtended) > 0 then FRecord.ExtendedData := @FExtended[0];
end;

function TNativeTraceRecordView.RecordPointer: PTraceEventRecord;
begin
  Result := @FRecord;
end;

end.
