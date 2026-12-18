// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
unit NativeTrace.SystemProviders;

interface

uses
  Winapi.Windows;

const
  NativeTraceSystemMemoryProviderGuid: TGUID = '{82958CA9-B6CD-47F8-A3A8-03AE85A4BC24}';
  NativeTraceSystemMemoryKwHardFaults = UInt64($0000000000000002);
  NativeTraceSystemMemoryKwVirtualAlloc = UInt64($0000000000000400);
  NativeTraceSystemProfileProviderGuid: TGUID = '{BFEB0324-1CEE-496F-A409-2AC2B48A6322}';
  NativeTraceSystemProfileKwGeneral = UInt64($0000000000000001);
  NativeTraceSystemProcessProviderGuid: TGUID = '{151F55DC-467D-471F-83B5-5F889D46FF66}';
  NativeTraceSystemProcessKwGeneral = UInt64($0000000000000001);
  NativeTraceSystemProcessKwThread = UInt64($0000000000000800);
  NativeTraceSystemProcessKwLoader = UInt64($0000000000001000);
  NativeTraceSystemIoProviderGuid: TGUID = '{3D5C43E3-0F1C-4202-B817-174C0070DC79}';
  NativeTraceSystemIoKwFileName = UInt64($0000000000000004);
  NativeTraceSystemIoKwFile = UInt64($0000000000000010);
  NativeTraceSystemIoKwNetwork = UInt64($0000000000000200);
  NativeTraceSystemIoKwFileInit = UInt64($0000000000000400);
  NativeTraceSystemRegistryProviderGuid: TGUID = '{16156BD9-FAB4-4CFA-A232-89D1099058E3}';
  NativeTraceSystemRegistryKwGeneral = UInt64($0000000000000001);

implementation

end.
