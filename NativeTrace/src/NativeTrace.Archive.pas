// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.Archive;

interface

{$B-}

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.SyncObjs, System.Generics.Collections, NativeTrace.Events, NativeTrace.Properties;

const
  NativeArchiveVersion = 1;
  NativeArchiveTraceRecord = 1;

type
  ENativeArchive = class(Exception);
  TNativeArchiveFileStream = class(THandleStream)
  private
    FOwnsHandle: Boolean;
  public
    constructor Create(const APath: string; ACreateNew: Boolean);
    destructor Destroy; override;
  end;
  TNativeArchiveClock = (UtcFileTime100ns, RawQpc);
  TNativeArchiveHeader = record
    Clock: TNativeArchiveClock;
    ProducerPointerBytes: Byte;
    QpcFrequency: UInt64;
    RecordingId: TGUID;
    class function Default: TNativeArchiveHeader; static;
  end;
  TNativeArchiveLimits = record
    MaxBytes: UInt64;
    MaxRecords, MaxPayloadBytes: Cardinal;
    class function Default: TNativeArchiveLimits; static;
    procedure Validate;
  end;
  TNativeArchiveFrame = record
    Kind: Word;
    Sequence: UInt64;
    Timestamp: Int64;
    Payload: TBytes;
  end;
  TNativeArchiveQueueStats = record
    Pending: Integer;
    PendingBytes, Accepted, Dropped: UInt64;
  end;
  TNativeArchiveQueue = class
  private
    FLock: TCriticalSection;
    FItems: TQueue<TNativeArchiveFrame>;
    FCapacity: Integer;
    FMaxBytes, FBytes, FAccepted, FDropped: UInt64;
  public
    constructor Create(ACapacity: Integer = 4096; AMaxBytes: UInt64 = 16777216);
    destructor Destroy; override;
    function TryAdd(AKind: Word; ATimestamp: Int64; const APayload: TBytes): Boolean;
    function TryPop(out AFrame: TNativeArchiveFrame): Boolean;
    function Stats: TNativeArchiveQueueStats;
  end;

  // Owned bounded payload buffer. All integers and UTF-16 code units are little-endian.
  TNativeArchiveBuffer = class
  private
    FBytes: TBytes;
    FOffset, FUsed: Integer;
    FReading: Boolean;
    procedure Need(ACount: Integer);
    procedure Space(ACount: Integer);
  public
    constructor Create; overload;
    constructor Create(const ABytes: TBytes); overload;
    procedure PutUInt(AValue: UInt64; ABytes: Integer);
    function GetUInt(ABytes: Integer): UInt64;
    procedure PutInt64(AValue: Int64);
    function GetInt64: Int64;
    procedure PutBool(AValue: Boolean);
    function GetBool: Boolean;
    procedure PutGuid(const AValue: TGUID);
    function GetGuid: TGUID;
    procedure PutBytes(const AValue: TBytes; AMax: Cardinal = 262144);
    function GetBytes(AMax: Cardinal = 262144): TBytes;
    procedure PutText(const AValue: string; AMaxChars: Cardinal = 32768);
    function GetText(AMaxChars: Cardinal = 32768): string;
    function Bytes: TBytes;
    procedure RequireEnd;
  end;

  TNativeArchiveWriter = class
  private
    FStream: TStream;
    FHeader: TNativeArchiveHeader;
    FLimits: TNativeArchiveLimits;
    FBytes, FCount, FPayloadBytes: UInt64;
    FFinished, FFailed: Boolean;
    procedure WriteBlock(const ABytes: TBytes);
    procedure WriteFrame(AKind: Word; ATimestamp: Int64; const APayload: TBytes);
  public
    constructor Create(AStream: TStream; const AHeader: TNativeArchiveHeader;
      const ALimits: TNativeArchiveLimits);
    procedure Append(AKind: Word; ATimestamp: Int64; const APayload: TBytes);
    procedure Finish;
    property Finished: Boolean read FFinished;
    property Header: TNativeArchiveHeader read FHeader;
  end;
  TNativeArchiveReader = class
  private
    FStream: TStream;
    FLimits: TNativeArchiveLimits;
    FHeader: TNativeArchiveHeader;
    FBytes, FCount, FPayloadBytes: UInt64;
    FComplete, FFailed: Boolean;
    function ReadExact(ACount: Cardinal): TBytes;
    function ReadFrame(out AFrame: TNativeArchiveFrame): Boolean;
  public
    constructor Create(AStream: TStream; const ALimits: TNativeArchiveLimits);
    function Next(out AFrame: TNativeArchiveFrame): Boolean;
    property Header: TNativeArchiveHeader read FHeader;
    property Complete: Boolean read FComplete;
  end;

function NativeArchiveCrc32(const ABytes: TBytes): Cardinal;
function NativeArchiveEncodeEvent(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult; AHasProperties: Boolean): TBytes;
procedure NativeArchiveDecodeEvent(const ABytes: TBytes; out AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult; out AHasProperties: Boolean);

implementation

uses NativeTrace.Records;

const
  HeaderSize = 48;
  FrameHeaderSize = 32;
  BufferLimit = 1048576;

var CrcTable: array[0..255] of Cardinal;

procedure InitCrcTable;
var I, J: Integer; Value: Cardinal;
begin
  for I := 0 to 255 do
  begin
    Value := Cardinal(I);
    for J := 1 to 8 do if (Value and 1) <> 0 then Value := (Value shr 1) xor $EDB88320 else Value := Value shr 1;
    CrcTable[I] := Value;
  end;
end;

procedure Require(AValue: Boolean; const AMessage: string);
begin if not AValue then raise ENativeArchive.Create(AMessage); end;

constructor TNativeArchiveFileStream.Create(const APath: string; ACreateNew: Boolean);
var FileHandle: THandle; Access, Mode: Cardinal; Info: TByHandleFileInformation;
begin
  Require((APath <> '') and (Pos(#0, APath) = 0), 'Invalid archive path');
  Access := GENERIC_READ; Mode := OPEN_EXISTING;
  if ACreateNew then begin Access := GENERIC_WRITE; Mode := CREATE_NEW; end;
  FileHandle := CreateFileW(PWideChar(APath), Access, FILE_SHARE_READ, nil, Mode,
    FILE_ATTRIBUTE_NORMAL or FILE_FLAG_OPEN_REPARSE_POINT, 0);
  if FileHandle = INVALID_HANDLE_VALUE then RaiseLastOSError;
  try
    if not GetFileInformationByHandle(FileHandle, Info) then RaiseLastOSError;
    Require((Info.dwFileAttributes and FILE_ATTRIBUTE_REPARSE_POINT) = 0, 'Archive file is a reparse point');
    inherited Create(FileHandle); FOwnsHandle := True;
  except CloseHandle(FileHandle); raise; end;
end;
destructor TNativeArchiveFileStream.Destroy;
begin if FOwnsHandle then CloseHandle(Handle); inherited; end;

class function TNativeArchiveHeader.Default: TNativeArchiveHeader;
begin
  Result.Clock := TNativeArchiveClock.UtcFileTime100ns;
  Result.ProducerPointerBytes := SizeOf(Pointer); Result.QpcFrequency := 0;
  Require(CreateGUID(Result.RecordingId) = 0, 'Cannot create recording ID');
end;
class function TNativeArchiveLimits.Default: TNativeArchiveLimits;
begin Result.MaxBytes := 64 * 1024 * 1024; Result.MaxRecords := 100000; Result.MaxPayloadBytes := BufferLimit; end;
procedure TNativeArchiveLimits.Validate;
begin
  Require((MaxBytes >= HeaderSize + FrameHeaderSize + 16) and (MaxBytes <= UInt64(1024) * 1024 * 1024) and
    (MaxRecords > 0) and (MaxRecords <= 1000000) and (MaxPayloadBytes >= 16) and
    (MaxPayloadBytes <= BufferLimit), 'Invalid archive limits');
end;

constructor TNativeArchiveBuffer.Create;
begin inherited Create; end;
constructor TNativeArchiveBuffer.Create(const ABytes: TBytes);
begin
  inherited Create;
  Require(Length(ABytes) <= BufferLimit, 'Payload exceeds buffer limit');
  FBytes := Copy(ABytes); FUsed := Length(FBytes); FReading := True;
end;
procedure TNativeArchiveBuffer.Need(ACount: Integer);
begin Require(FReading and (ACount >= 0) and (ACount <= FUsed - FOffset), 'Truncated archive payload'); end;
procedure TNativeArchiveBuffer.Space(ACount: Integer);
var Size: Integer;
begin
  Require(not FReading and (ACount >= 0) and (ACount <= BufferLimit - FUsed), 'Archive payload exceeds limit');
  if Length(FBytes) >= FUsed + ACount then Exit;
  Size := Length(FBytes) * 2; if Size < 256 then Size := 256;
  if Size < FUsed + ACount then Size := FUsed + ACount;
  if Size > BufferLimit then Size := BufferLimit;
  SetLength(FBytes, Size);
end;
procedure TNativeArchiveBuffer.PutUInt(AValue: UInt64; ABytes: Integer);
var I: Integer;
begin
  Require(ABytes in [1, 2, 4, 8], 'Integer width');
  if ABytes < 8 then Require((AValue shr (ABytes * 8)) = 0, 'Integer overflow');
  Space(ABytes);
  for I := 0 to ABytes - 1 do FBytes[FUsed + I] := Byte(AValue shr (I * 8));
  Inc(FUsed, ABytes);
end;
function TNativeArchiveBuffer.GetUInt(ABytes: Integer): UInt64;
var I: Integer;
begin
  Require(ABytes in [1, 2, 4, 8], 'Integer width'); Need(ABytes); Result := 0;
  for I := 0 to ABytes - 1 do Result := Result or (UInt64(FBytes[FOffset + I]) shl (I * 8));
  Inc(FOffset, ABytes);
end;
procedure TNativeArchiveBuffer.PutInt64(AValue: Int64);
var Value: UInt64;
begin Move(AValue, Value, 8); PutUInt(Value, 8); end;
function TNativeArchiveBuffer.GetInt64: Int64;
var Value: UInt64;
begin Value := GetUInt(8); Move(Value, Result, 8); end;
procedure TNativeArchiveBuffer.PutBool(AValue: Boolean);
begin PutUInt(Ord(AValue), 1); end;
function TNativeArchiveBuffer.GetBool: Boolean;
var Value: UInt64;
begin Value := GetUInt(1); Require(Value <= 1, 'Invalid Boolean'); Result := Value = 1; end;
procedure TNativeArchiveBuffer.PutGuid(const AValue: TGUID);
var I: Integer;
begin PutUInt(AValue.D1, 4); PutUInt(AValue.D2, 2); PutUInt(AValue.D3, 2); for I := 0 to 7 do PutUInt(AValue.D4[I], 1); end;
function TNativeArchiveBuffer.GetGuid: TGUID;
var I: Integer;
begin Result.D1 := Cardinal(GetUInt(4)); Result.D2 := Word(GetUInt(2)); Result.D3 := Word(GetUInt(2)); for I := 0 to 7 do Result.D4[I] := Byte(GetUInt(1)); end;
procedure TNativeArchiveBuffer.PutBytes(const AValue: TBytes; AMax: Cardinal);
begin
  Require((UInt64(Length(AValue)) <= AMax) and (Length(AValue) <= BufferLimit), 'Byte field exceeds limit'); PutUInt(Length(AValue), 4);
  Space(Length(AValue)); if Length(AValue) > 0 then Move(AValue[0], FBytes[FUsed], Length(AValue)); Inc(FUsed, Length(AValue));
end;
function TNativeArchiveBuffer.GetBytes(AMax: Cardinal): TBytes;
var Size: UInt64;
begin
  Size := GetUInt(4); Require(Size <= AMax, 'Byte field exceeds limit'); Need(Integer(Size));
  Result := Copy(FBytes, FOffset, Integer(Size)); Inc(FOffset, Integer(Size));
end;
procedure TNativeArchiveBuffer.PutText(const AValue: string; AMaxChars: Cardinal);
var Ch: Char;
begin
  Require(Cardinal(Length(AValue)) <= AMaxChars, 'Text field exceeds limit'); PutUInt(Length(AValue), 4);
  for Ch in AValue do PutUInt(Ord(Ch), 2);
end;
function TNativeArchiveBuffer.GetText(AMaxChars: Cardinal): string;
var Size: UInt64; I: Integer;
begin
  Size := GetUInt(4); Require((Size <= AMaxChars) and (Size <= BufferLimit div 2), 'Text field exceeds limit');
  Need(Integer(Size) * 2); SetLength(Result, Integer(Size));
  for I := 1 to Length(Result) do Result[I] := Char(GetUInt(2));
end;
function TNativeArchiveBuffer.Bytes: TBytes;
begin Require(not FReading, 'Read-only payload buffer'); Result := Copy(FBytes, 0, FUsed); end;
procedure TNativeArchiveBuffer.RequireEnd;
begin Require(FReading and (FOffset = FUsed), 'Trailing archive payload data'); end;

function NativeArchiveCrc32(const ABytes: TBytes): Cardinal;
var Value: Cardinal; B: Byte;
begin
  Value := $FFFFFFFF;
  for B in ABytes do Value := CrcTable[(Value xor B) and $FF] xor (Value shr 8);
  Result := not Value;
end;

constructor TNativeArchiveWriter.Create(AStream: TStream; const AHeader: TNativeArchiveHeader;
  const ALimits: TNativeArchiveLimits);
var B: TNativeArchiveBuffer; Data: TBytes; Crc: Cardinal; I: Integer;
begin
  inherited Create; Require(AStream <> nil, 'Archive stream is nil'); ALimits.Validate;
  Require((AStream.Position = 0) and (AStream.Size = 0), 'Archive output stream must be empty');
  Require((AHeader.ProducerPointerBytes in [4, 8]) and
    (((AHeader.Clock = TNativeArchiveClock.UtcFileTime100ns) and (AHeader.QpcFrequency = 0)) or
    ((AHeader.Clock = TNativeArchiveClock.RawQpc) and (AHeader.QpcFrequency > 0))), 'Invalid archive clock');
  FStream := AStream; FHeader := AHeader; FLimits := ALimits; B := TNativeArchiveBuffer.Create;
  try
    B.PutUInt($313043455254534E, 8); B.PutUInt(NativeArchiveVersion, 2); B.PutUInt(HeaderSize, 2);
    B.PutUInt(Ord(AHeader.Clock), 1); B.PutUInt(AHeader.ProducerPointerBytes, 1); B.PutUInt(0, 2);
    B.PutUInt(AHeader.QpcFrequency, 8); B.PutGuid(AHeader.RecordingId); B.PutUInt(0, 8);
    Data := B.Bytes; Crc := NativeArchiveCrc32(Data);
    for I := 0 to 3 do Data[40 + I] := Byte(Crc shr (I * 8));
    WriteBlock(Data);
  finally B.Free; end;
end;
procedure TNativeArchiveWriter.WriteBlock(const ABytes: TBytes);
begin
  Require(not FFailed and not FFinished, 'Archive writer is closed or faulted');
  Require(UInt64(Length(ABytes)) <= FLimits.MaxBytes - FBytes, 'Archive size limit');
  try FStream.WriteBuffer(ABytes[0], Length(ABytes)); Inc(FBytes, UInt64(Length(ABytes)));
  except FFailed := True; raise; end;
end;
procedure TNativeArchiveWriter.WriteFrame(AKind: Word; ATimestamp: Int64; const APayload: TBytes);
var B: TNativeArchiveBuffer; Data: TBytes; Crc: Cardinal; I: Integer;
begin
  Require(Cardinal(Length(APayload)) <= FLimits.MaxPayloadBytes, 'Frame payload limit');
  B := TNativeArchiveBuffer.Create;
  try
    B.PutUInt($3152464E, 4); B.PutUInt(AKind, 2); B.PutUInt(0, 2); B.PutUInt(FCount + 1, 8);
    B.PutInt64(ATimestamp); B.PutUInt(Length(APayload), 4); B.PutUInt(0, 4);
    Data := B.Bytes; SetLength(Data, FrameHeaderSize + Length(APayload));
    if Length(APayload) > 0 then Move(APayload[0], Data[FrameHeaderSize], Length(APayload));
    Crc := NativeArchiveCrc32(Data);
    for I := 0 to 3 do Data[28 + I] := Byte(Crc shr (I * 8));
    WriteBlock(Data);
  finally B.Free; end;
end;
procedure TNativeArchiveWriter.Append(AKind: Word; ATimestamp: Int64; const APayload: TBytes);
begin
  Require(AKind <> 0, 'Record kind zero is reserved'); Require(FCount < FLimits.MaxRecords, 'Archive record limit');
  Require(UInt64(Length(APayload)) + FrameHeaderSize + FrameHeaderSize + 16 <= FLimits.MaxBytes - FBytes,
    'Archive size limit including footer');
  WriteFrame(AKind, ATimestamp, APayload); Inc(FCount); Inc(FPayloadBytes, UInt64(Length(APayload)));
end;
procedure TNativeArchiveWriter.Finish;
var B: TNativeArchiveBuffer;
begin
  if FFinished then Exit;
  B := TNativeArchiveBuffer.Create;
  try B.PutUInt(FCount, 8); B.PutUInt(FPayloadBytes, 8); WriteFrame(0, 0, B.Bytes); FFinished := True;
  finally B.Free; end;
end;

constructor TNativeArchiveReader.Create(AStream: TStream; const ALimits: TNativeArchiveLimits);
var B: TNativeArchiveBuffer; Data: TBytes; Crc, Clock: UInt64; I: Integer;
begin
  inherited Create; Require(AStream <> nil, 'Archive stream is nil'); ALimits.Validate;
  FStream := AStream; FLimits := ALimits; Data := ReadExact(HeaderSize);
  Crc := 0; for I := 0 to 3 do begin Crc := Crc or (UInt64(Data[40 + I]) shl (I * 8)); Data[40 + I] := 0; end;
  Require(NativeArchiveCrc32(Data) = Crc, 'Archive header checksum mismatch');
  B := TNativeArchiveBuffer.Create(Data);
  try
    Require(B.GetUInt(8) = $313043455254534E, 'Unknown archive magic');
    Require(B.GetUInt(2) = NativeArchiveVersion, 'Unsupported archive version');
    Require(B.GetUInt(2) = HeaderSize, 'Unsupported header size');
    Clock := B.GetUInt(1); Require(Clock <= Ord(High(TNativeArchiveClock)), 'Unknown archive clock');
    FHeader.Clock := TNativeArchiveClock(Clock); FHeader.ProducerPointerBytes := Byte(B.GetUInt(1));
    Require((FHeader.ProducerPointerBytes in [4, 8]) and (B.GetUInt(2) = 0), 'Invalid header flags/width');
    FHeader.QpcFrequency := B.GetUInt(8); FHeader.RecordingId := B.GetGuid;
    Require(B.GetUInt(8) = 0, 'Reserved header bytes'); B.RequireEnd;
    Require(((FHeader.Clock = TNativeArchiveClock.UtcFileTime100ns) and (FHeader.QpcFrequency = 0)) or
      ((FHeader.Clock = TNativeArchiveClock.RawQpc) and (FHeader.QpcFrequency > 0)), 'Invalid clock frequency');
  finally B.Free; end;
end;
function TNativeArchiveReader.ReadExact(ACount: Cardinal): TBytes;
var Offset, Count: Integer;
begin
  Require(UInt64(ACount) <= FLimits.MaxBytes - FBytes, 'Archive size limit');
  SetLength(Result, ACount); Offset := 0;
  while Offset < Integer(ACount) do
  begin
    Count := FStream.Read(Result[Offset], Integer(ACount) - Offset);
    Require((Count > 0) and (Count <= Integer(ACount) - Offset), 'Truncated or unfinished archive');
    Inc(Offset, Count); Inc(FBytes, UInt64(Count));
  end;
end;
function TNativeArchiveReader.ReadFrame(out AFrame: TNativeArchiveFrame): Boolean;
var Data, Payload: TBytes; B: TNativeArchiveBuffer; Size, Crc: Cardinal; I, OldSize: Integer; Tail: Byte;
begin
  AFrame := Default(TNativeArchiveFrame); if FComplete then Exit(False);
  Data := ReadExact(FrameHeaderSize); B := TNativeArchiveBuffer.Create(Data);
  try
    Require(B.GetUInt(4) = $3152464E, 'Invalid frame magic'); AFrame.Kind := Word(B.GetUInt(2));
    Require(B.GetUInt(2) = 0, 'Unsupported frame flags'); AFrame.Sequence := B.GetUInt(8);
    Require(AFrame.Sequence = FCount + 1, 'Invalid frame sequence'); AFrame.Timestamp := B.GetInt64;
    Size := Cardinal(B.GetUInt(4)); Crc := Cardinal(B.GetUInt(4)); B.RequireEnd;
  finally B.Free; end;
  Require((AFrame.Kind = 0) or (FCount < FLimits.MaxRecords), 'Archive record limit');
  Require(Size <= FLimits.MaxPayloadBytes, 'Frame payload limit'); Payload := ReadExact(Size);
  OldSize := Length(Data); SetLength(Data, OldSize + Length(Payload));
  if Length(Payload) > 0 then Move(Payload[0], Data[OldSize], Length(Payload));
  for I := 28 to 31 do Data[I] := 0;
  Require(NativeArchiveCrc32(Data) = Crc, 'Frame checksum mismatch');
  if AFrame.Kind = 0 then
  begin
    Require((Size = 16) and (AFrame.Timestamp = 0), 'Invalid archive footer');
    B := TNativeArchiveBuffer.Create(Payload);
    try Require((B.GetUInt(8) = FCount) and (B.GetUInt(8) = FPayloadBytes), 'Footer counts mismatch'); B.RequireEnd;
    finally B.Free; end;
    Require(FStream.Read(Tail, 1) = 0, 'Trailing bytes after archive footer');
    FComplete := True; Exit(False);
  end;
  Require(FCount < FLimits.MaxRecords, 'Archive record limit');
  AFrame.Payload := Payload; Inc(FCount); Inc(FPayloadBytes, UInt64(Size)); Result := True;
end;
function TNativeArchiveReader.Next(out AFrame: TNativeArchiveFrame): Boolean;
begin
  Require(not FFailed, 'Archive reader is faulted');
  try Result := ReadFrame(AFrame); except FFailed := True; raise; end;
end;

procedure PutDescriptor(B: TNativeArchiveBuffer; const D: TTraceEventDescriptor);
begin
  B.PutUInt(D.Id, 2); B.PutUInt(D.Version, 1); B.PutUInt(D.Channel, 1); B.PutUInt(D.Level, 1);
  B.PutUInt(D.Opcode, 1); B.PutUInt(D.Task, 2); B.PutUInt(D.Keyword, 8);
end;
function GetDescriptor(B: TNativeArchiveBuffer): TTraceEventDescriptor;
begin
  Result.Id := Word(B.GetUInt(2)); Result.Version := Byte(B.GetUInt(1)); Result.Channel := Byte(B.GetUInt(1));
  Result.Level := Byte(B.GetUInt(1)); Result.Opcode := Byte(B.GetUInt(1)); Result.Task := Word(B.GetUInt(2)); Result.Keyword := B.GetUInt(8);
end;

function NativeArchiveEncodeEvent(const AEvent: TNativeTraceEvent;
  const AProperties: TNativeTracePropertyResult; AHasProperties: Boolean): TBytes;
var B: TNativeArchiveBuffer; Item: TNativeTraceExtendedItem; Prop: TNativeTraceProperty; Total: UInt64;
begin
  Require((Length(AEvent.UserData) <= High(Word)) and (Length(AEvent.ExtendedData) <= 256), 'Event size/count limit');
  Total := Length(AEvent.UserData);
  for Item in AEvent.ExtendedData do begin Inc(Total, UInt64(Length(Item.Data))); Require((Length(Item.Data) <= High(Word)) and (Total <= 262144), 'Extended data limit'); end;
  B := TNativeArchiveBuffer.Create;
  try
    B.PutUInt(AEvent.Header.Size, 2); B.PutUInt(AEvent.Header.HeaderType, 2); B.PutUInt(AEvent.Header.Flags, 2);
    B.PutUInt(AEvent.Header.EventProperty, 2); B.PutUInt(AEvent.Header.ThreadId, 4); B.PutUInt(AEvent.Header.ProcessId, 4);
    B.PutInt64(AEvent.Header.TimeStamp); B.PutGuid(AEvent.Header.ProviderId); PutDescriptor(B, AEvent.Header.Descriptor);
    B.PutUInt(AEvent.Header.ProcessorTime, 8); B.PutGuid(AEvent.Header.ActivityId);
    B.PutUInt(AEvent.BufferContext.ProcessorIndex, 2); B.PutUInt(AEvent.BufferContext.LoggerId, 2);
    B.PutGuid(AEvent.ProviderId); B.PutGuid(AEvent.ActivityId); PutDescriptor(B, AEvent.Descriptor);
    B.PutUInt(AEvent.ProcessId, 4); B.PutUInt(AEvent.ThreadId, 4); B.PutInt64(AEvent.TimeStamp);
    B.PutUInt(AEvent.HeaderFlags, 2); B.PutUInt(AEvent.ProcessorIndex, 2); B.PutBytes(AEvent.UserData, High(Word));
    B.PutUInt(Length(AEvent.ExtendedData), 2);
    for Item in AEvent.ExtendedData do
    begin B.PutUInt(Item.Reserved1, 2); B.PutUInt(Item.ExtType, 2); B.PutUInt(Item.Linkage, 2); B.PutBytes(Item.Data, High(Word)); end;
    B.PutBool(AHasProperties);
    if AHasProperties then
    begin
      Require(Length(AProperties.Properties) <= 256, 'Property count limit');
      B.PutUInt(AProperties.Status, 4); B.PutText(AProperties.ProviderName, 1024); B.PutText(AProperties.EventName, 1024);
      B.PutUInt(Length(AProperties.Properties), 2); Total := 0;
      for Prop in AProperties.Properties do
      begin
        Inc(Total, UInt64(Length(Prop.Data))); Require(Total <= 262144, 'Property bytes limit');
        B.PutText(Prop.Name, 256); B.PutUInt(Prop.Status, 4); B.PutUInt(Prop.InType, 2); B.PutUInt(Prop.OutType, 2); B.PutBytes(Prop.Data);
      end;
    end;
    Result := B.Bytes;
  finally B.Free; end;
end;

procedure NativeArchiveDecodeEvent(const ABytes: TBytes; out AEvent: TNativeTraceEvent;
  out AProperties: TNativeTracePropertyResult; out AHasProperties: Boolean);
var B: TNativeArchiveBuffer; I, Count: Integer; Total: UInt64;
begin
  AEvent := Default(TNativeTraceEvent); AProperties := Default(TNativeTracePropertyResult); AHasProperties := False;
  B := TNativeArchiveBuffer.Create(ABytes);
  try
    AEvent.Header.Size := Word(B.GetUInt(2)); AEvent.Header.HeaderType := Word(B.GetUInt(2)); AEvent.Header.Flags := Word(B.GetUInt(2));
    AEvent.Header.EventProperty := Word(B.GetUInt(2)); AEvent.Header.ThreadId := Cardinal(B.GetUInt(4)); AEvent.Header.ProcessId := Cardinal(B.GetUInt(4));
    AEvent.Header.TimeStamp := B.GetInt64; AEvent.Header.ProviderId := B.GetGuid; AEvent.Header.Descriptor := GetDescriptor(B);
    AEvent.Header.ProcessorTime := B.GetUInt(8); AEvent.Header.ActivityId := B.GetGuid;
    AEvent.BufferContext.ProcessorIndex := Word(B.GetUInt(2)); AEvent.BufferContext.LoggerId := Word(B.GetUInt(2));
    AEvent.ProviderId := B.GetGuid; AEvent.ActivityId := B.GetGuid; AEvent.Descriptor := GetDescriptor(B);
    AEvent.ProcessId := Cardinal(B.GetUInt(4)); AEvent.ThreadId := Cardinal(B.GetUInt(4)); AEvent.TimeStamp := B.GetInt64;
    AEvent.HeaderFlags := Word(B.GetUInt(2)); AEvent.ProcessorIndex := Word(B.GetUInt(2)); AEvent.UserData := B.GetBytes(High(Word));
    Count := Integer(B.GetUInt(2)); Require(Count <= 256, 'Extended item count limit'); SetLength(AEvent.ExtendedData, Count);
    Total := Length(AEvent.UserData);
    for I := 0 to Count - 1 do
    begin
      AEvent.ExtendedData[I].Reserved1 := Word(B.GetUInt(2)); AEvent.ExtendedData[I].ExtType := Word(B.GetUInt(2));
      AEvent.ExtendedData[I].Linkage := Word(B.GetUInt(2)); AEvent.ExtendedData[I].Data := B.GetBytes(High(Word));
      Inc(Total, UInt64(Length(AEvent.ExtendedData[I].Data))); Require(Total <= 262144, 'Extended data limit');
    end;
    AHasProperties := B.GetBool;
    if AHasProperties then
    begin
      AProperties.Status := Cardinal(B.GetUInt(4)); AProperties.ProviderName := B.GetText(1024); AProperties.EventName := B.GetText(1024);
      Count := Integer(B.GetUInt(2)); Require(Count <= 256, 'Property count limit'); SetLength(AProperties.Properties, Count); Total := 0;
      for I := 0 to Count - 1 do
      begin
        AProperties.Properties[I].Name := B.GetText(256); AProperties.Properties[I].Status := Cardinal(B.GetUInt(4));
        AProperties.Properties[I].InType := Word(B.GetUInt(2)); AProperties.Properties[I].OutType := Word(B.GetUInt(2));
        AProperties.Properties[I].Data := B.GetBytes; Inc(Total, UInt64(Length(AProperties.Properties[I].Data)));
        Require(Total <= 262144, 'Property bytes limit');
      end;
    end;
    B.RequireEnd;
  finally B.Free; end;
end;

constructor TNativeArchiveQueue.Create(ACapacity: Integer; AMaxBytes: UInt64);
begin
  inherited Create; Require((ACapacity > 0) and (ACapacity <= 65536) and
    (AMaxBytes >= 32) and (AMaxBytes <= UInt64(256) * 1024 * 1024), 'Invalid archive queue limits');
  FCapacity := ACapacity; FMaxBytes := AMaxBytes;
  FLock := TCriticalSection.Create; FItems := TQueue<TNativeArchiveFrame>.Create;
end;
destructor TNativeArchiveQueue.Destroy;
begin FItems.Free; FLock.Free; inherited; end;
function TNativeArchiveQueue.TryAdd(AKind: Word; ATimestamp: Int64; const APayload: TBytes): Boolean;
var Frame: TNativeArchiveFrame; Size: UInt64;
begin
  Require((AKind <> 0) and (Length(APayload) <= BufferLimit), 'Invalid queued archive frame');
  Size := UInt64(Length(APayload)) + 32;
  FLock.Acquire;
  try
    Result := (FItems.Count < FCapacity) and (Size <= FMaxBytes - FBytes);
    if not Result then begin Inc(FDropped); Exit; end;
    Frame := Default(TNativeArchiveFrame); Frame.Kind := AKind; Frame.Timestamp := ATimestamp; Frame.Payload := Copy(APayload);
    FItems.Enqueue(Frame); Inc(FBytes, Size); Inc(FAccepted);
  finally FLock.Release; end;
end;
function TNativeArchiveQueue.TryPop(out AFrame: TNativeArchiveFrame): Boolean;
begin
  FLock.Acquire;
  try
    Result := FItems.Count > 0; AFrame := Default(TNativeArchiveFrame);
    if Result then begin AFrame := FItems.Dequeue; Dec(FBytes, UInt64(Length(AFrame.Payload)) + 32); end;
  finally FLock.Release; end;
end;
function TNativeArchiveQueue.Stats: TNativeArchiveQueueStats;
begin
  FLock.Acquire;
  try Result.Pending := FItems.Count; Result.PendingBytes := FBytes; Result.Accepted := FAccepted; Result.Dropped := FDropped;
  finally FLock.Release; end;
end;

initialization
  InitCrcTable;

end.
