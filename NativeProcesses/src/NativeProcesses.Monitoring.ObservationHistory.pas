// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeProcesses.Monitoring.ObservationHistory;

interface

uses
  NativeProcesses.Monitoring.Observations, NativeProcesses.Monitoring.History;

type
  TNativeProcessObservationHistory = class
  public
    class function Append(const AObservation: TNativeProcessObservation; AHistory: TNativeProcessHistory): Boolean; static;
    class function AppendBatch(const AObservations: TArray<TNativeProcessObservation>; AHistory: TNativeProcessHistory): Integer; static;
  end;

implementation

uses
  System.SysUtils;

class function TNativeProcessObservationHistory.Append(const AObservation: TNativeProcessObservation; AHistory: TNativeProcessHistory): Boolean;
var
  Activity: TNativeProcessActivity;
begin
  if AHistory = nil then raise EArgumentNilException.Create('AHistory');
  Activity := Default(TNativeProcessActivity);
  Activity.Timestamp := AObservation.Timestamp;
  Activity.ThreadId := AObservation.ThreadId;
  Activity.Address := AObservation.Address;
  Activity.Size := AObservation.Size;
  Activity.Description := AObservation.Description;
  case AObservation.Kind of
    TNativeObservationKind.ThreadStart: Activity.Kind := TNativeProcessActivityKind.ThreadStart;
    TNativeObservationKind.ThreadStop: Activity.Kind := TNativeProcessActivityKind.ThreadStop;
    TNativeObservationKind.ImageLoad: Activity.Kind := TNativeProcessActivityKind.ImageLoad;
    TNativeObservationKind.ImageUnload: Activity.Kind := TNativeProcessActivityKind.ImageUnload;
  else Exit(False);
  end;
  Result := AHistory.Append(AObservation.Identity, Activity);
end;

class function TNativeProcessObservationHistory.AppendBatch(const AObservations: TArray<TNativeProcessObservation>; AHistory: TNativeProcessHistory): Integer;
var
  I: Integer;
begin
  if AHistory = nil then raise EArgumentNilException.Create('AHistory');
  Result := 0;
  for I := 0 to High(AObservations) do
    if Append(AObservations[I], AHistory) then Inc(Result);
end;

end.
