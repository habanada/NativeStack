// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
program SchemaCacheTests;

{$APPTYPE CONSOLE}

uses
  NativeTrace.Records in '..\NativeTrace\src\NativeTrace.Records.pas',
  System.SysUtils, NativeTrace.Events in '..\NativeTrace\src\NativeTrace.Events.pas', NativeTrace.SchemaCache in '..\NativeTrace\src\NativeTrace.SchemaCache.pas';

procedure Require(AValue: Boolean; const AMessage: string);
begin
  if not AValue then raise Exception.Create(AMessage);
end;

procedure Check;
var
  Cache: TNativeTraceSchemaCache;
  Event: TNativeTraceEvent;
  Stored, Found: TNativeTraceSchema;
  Stats: TNativeTraceSchemaCacheStats;
begin
  Cache := TNativeTraceSchemaCache.Create(2);
  try
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := StringToGUID('{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}');
    Event.Descriptor.Id := 3;
    Event.Descriptor.Version := 1;
    Stored.ProviderName := 'Provider';
    Stored.EventName := 'ThreadStart';
    SetLength(Stored.Properties, 1);
    Stored.Properties[0].Name := 'ProcessID';
    Require(not Cache.TryGet(Event, Found), 'Cache miss');
    Cache.Put(Event, Stored);
    Stored.Properties[0].Name := 'Overwritten';
    Require(Cache.TryGet(Event, Found) and (Found.Properties[0].Name = 'ProcessID'), 'Cache failed to copy schema');
    Found.Properties[0].Name := 'Mutated';
    Require(Cache.TryGet(Event, Found) and (Found.Properties[0].Name = 'ProcessID'), 'Cache returned writable schema array');
    Event.Descriptor.Version := 2;
    Require(not Cache.TryGet(Event, Found), 'Version mismatch reused schema');
    Cache.Put(Event, Stored);
    Event.Descriptor.Id := 4;
    Cache.Put(Event, Stored);
    Stats := Cache.Snapshot;
    Require((Stats.Entries = 2) and (Stats.Evictions = 1), 'FIFO eviction');
    Event.Descriptor.Id := 3;
    Event.Descriptor.Version := 1;
    Require(not Cache.TryGet(Event, Found), 'Old schema not evicted');
    Event.ExtendedData := Default(TArray<TNativeTraceExtendedItem>);
    SetLength(Event.ExtendedData, 1);
    Event.ExtendedData[0].ExtType := 11;
    Require(not TNativeTraceSchemaCache.Eligible(Event), 'TraceLogging schema must bypass cache');
  finally
    Cache.Free;
  end;
end;

procedure CheckClassicResources;
const
  Providers: array[0..3] of string = (
    '{90CBDC39-4A3E-11D1-84F4-0000F80464E3}',
    '{AE53722E-C863-11D2-8659-00C04FA321A1}',
    '{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}',
    '{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}');
var
  Cache: TNativeTraceSchemaCache;
  Event: TNativeTraceEvent;
  Schema, Found: TNativeTraceSchema;
  I: Integer;
begin
  Cache := TNativeTraceSchemaCache.Create(8);
  try
    Schema := Default(TNativeTraceSchema);
    Schema.EventName := 'Fixture';
    for I := 0 to High(Providers) do
    begin
      Event := Default(TNativeTraceEvent);
      Event.ProviderId := StringToGUID(Providers[I]);
      Event.Descriptor.Version := 2;
      Event.Descriptor.Opcode := 10;
      Event.HeaderFlags := $0100 or $0040;
      Require(TNativeTraceSchemaCache.Eligible(Event), 'Known classic resource schema bypassed');
      Cache.Put(Event, Schema);
      Require(Cache.TryGet(Event, Found) and (Found.EventName = 'Fixture'), 'Classic schema not cached');
      Event.Descriptor.Opcode := 11;
      Require(not Cache.TryGet(Event, Found), 'Classic opcode reused wrong schema');
      Event.Descriptor.Opcode := 10;
      Event.HeaderFlags := $0100 or $0020;
      Require(not Cache.TryGet(Event, Found), '32-bit event reused 64-bit schema');
      Event.HeaderFlags := $0040;
      Require(not Cache.TryGet(Event, Found), 'Classic header distinction lost');
      Event.HeaderFlags := $0100 or $0040;
      Event.Descriptor.Version := 3;
      Require(not TNativeTraceSchemaCache.Eligible(Event), 'Unknown classic version admitted');
      Event.Descriptor.Version := 2;
      Event.HeaderFlags := $0100 or $0008;
      Require(not TNativeTraceSchemaCache.Eligible(Event), 'WPP event admitted to classic cache');
      Event.HeaderFlags := $0100 or $0004;
      Require(not TNativeTraceSchemaCache.Eligible(Event), 'String-only event admitted to classic cache');
      Event.HeaderFlags := $0100;
      SetLength(Event.ExtendedData, 1);
      Event.ExtendedData[0].ExtType := 11;
      Require(not TNativeTraceSchemaCache.Eligible(Event), 'TraceLogging classic event cached');
    end;
    Event := Default(TNativeTraceEvent);
    Event.ProviderId := StringToGUID('{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}');
    Event.Descriptor.Version := 2;
    Event.HeaderFlags := $0100;
    Require(not TNativeTraceSchemaCache.Eligible(Event), 'Unlisted classic provider admitted');
  finally Cache.Free; end;
end;

begin
  try
    Check;
    CheckClassicResources;
    Writeln('PASS: schema keys, classic resource metadata, pointer widths, copy isolation and bypasses');
  except
    on E: Exception do begin Writeln(ErrOutput, 'FAIL: ', E.Message); ExitCode := 1; end;
  end;
end.
