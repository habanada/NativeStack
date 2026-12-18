# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Packed FileIo lifecycle layouts; optional read-only Win64-to-WoW64 probe."""
import argparse
import ctypes as C
import os
from pathlib import Path
import struct
import subprocess
import time

for width, pointer in ((4, 'I'), (8, 'Q')):
    for version in (2, 3):
        values = (0x1111, 77, 0x33334444) if version == 2 else (0x1111, 0x33334444)
        prefix = struct.pack('<' + pointer * len(values), *values)
        if version == 3:
            prefix += struct.pack('<I', 77)
        prefix += struct.pack('<III', 0, 0, 0)
        assert len(prefix) == (12 + 3 * width if version == 2 else 16 + 2 * width)
        object_at = width * (2 if version == 2 else 1)
        assert struct.unpack_from('<' + pointer, prefix, object_at)[0] == 0x33334444
        payload = prefix + '\\Device\\\u00e4.txt\0'.encode('utf-16-le')
        assert payload[len(prefix):].decode('utf-16-le').endswith('\0')
        close_values = (0x1111, 77, 0x33334444, 0x55556666) if version == 2 else (0x1111, 0x33334444, 0x55556666)
        close = struct.pack('<' + pointer * len(close_values), *close_values)
        if version == 3:
            close += struct.pack('<I', 77)
        assert len(close) == (4 * width if version == 2 else 4 + 3 * width)
print('PASS: FileIo create/close v2/v3 producer widths, object offsets and UTF-16Z tails')

parser = argparse.ArgumentParser()
parser.add_argument('--live-wow64', action='store_true')
args = parser.parse_args()
if args.live_wow64:
    if os.name != 'nt' or C.sizeof(C.c_void_p) != 8:
        parser.error('--live-wow64 requires 64-bit Windows Python')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    native = C.WinDLL('ntdll')
    kernel.OpenProcess.argtypes = [C.c_uint32, C.c_int, C.c_uint32]
    kernel.OpenProcess.restype = C.c_void_p
    kernel.CloseHandle.argtypes = [C.c_void_p]
    kernel.IsWow64Process2.argtypes = [C.c_void_p, C.POINTER(C.c_ushort), C.POINTER(C.c_ushort)]
    kernel.GetProcessTimes.argtypes = [C.c_void_p] * 5
    native.NtQueryInformationProcess.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32, C.POINTER(C.c_uint32)]
    native.NtQueryInformationProcess.restype = C.c_int32

    class UnicodeString(C.Structure):
        _fields_ = [('length', C.c_ushort), ('maximum', C.c_ushort), ('buffer', C.c_void_p)]

    class ModuleEntry(C.Structure):
        _fields_ = [('size', C.c_uint32), ('module_id', C.c_uint32), ('pid', C.c_uint32),
                    ('global_count', C.c_uint32), ('process_count', C.c_uint32),
                    ('base', C.c_void_p), ('image_size', C.c_uint32), ('module', C.c_void_p),
                    ('name', C.c_wchar * 256), ('path', C.c_wchar * 260)]

    assert C.sizeof(UnicodeString) == 16 and C.sizeof(ModuleEntry) == 1080
    kernel.CreateToolhelp32Snapshot.argtypes = [C.c_uint32, C.c_uint32]
    kernel.CreateToolhelp32Snapshot.restype = C.c_void_p
    kernel.Module32FirstW.argtypes = [C.c_void_p, C.POINTER(ModuleEntry)]
    kernel.Module32NextW.argtypes = [C.c_void_p, C.POINTER(ModuleEntry)]

    def creation_time(handle):
        times = [C.c_uint64() for _ in range(4)]
        if not kernel.GetProcessTimes(handle, *(C.byref(value) for value in times)):
            raise C.WinError(C.get_last_error())
        return times[0].value

    def process_text(handle, info_class):
        required = C.c_uint32()
        status = native.NtQueryInformationProcess(handle, info_class, None, 0, C.byref(required))
        assert status < 0 and 16 <= required.value <= 1024 * 1024
        data = C.create_string_buffer(required.value)
        status = native.NtQueryInformationProcess(handle, info_class, data, len(data), C.byref(required))
        assert status >= 0, (info_class, hex(status & 0xFFFFFFFF))
        text = UnicodeString.from_buffer(data)
        assert text.length <= text.maximum and text.length % 2 == 0
        start = C.addressof(data)
        assert text.buffer >= start and text.buffer + text.length <= start + len(data)
        return C.string_at(text.buffer, text.length).decode('utf-16-le')

    executable = Path(os.environ['SystemRoot']) / 'SysWOW64/WindowsPowerShell/v1.0/powershell.exe'
    child = subprocess.Popen([str(executable), '-NoProfile', '-NonInteractive', '-Command', 'Start-Sleep -Seconds 30'],
                             creationflags=subprocess.CREATE_NO_WINDOW, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    handle = None
    snapshot = None
    try:
        time.sleep(1)
        handle = kernel.OpenProcess(0x1000, False, child.pid)
        if not handle:
            raise C.WinError(C.get_last_error())
        machine, host = C.c_ushort(), C.c_ushort()
        assert kernel.IsWow64Process2(handle, C.byref(machine), C.byref(host))
        assert (machine.value, host.value) == (0x014C, 0x8664)
        before = creation_time(handle)
        image = process_text(handle, 27)
        command = process_text(handle, 60)
        assert image.lower().endswith('powershell.exe') and 'syswow64' in image.lower()
        assert 'Start-Sleep' in command
        for _ in range(8):
            snapshot = kernel.CreateToolhelp32Snapshot(0x18, child.pid)
            if snapshot != C.c_void_p(-1).value:
                break
            assert C.get_last_error() == 24
            time.sleep(0.05)
        assert snapshot != C.c_void_p(-1).value
        entry = ModuleEntry()
        entry.size = C.sizeof(entry)
        assert kernel.Module32FirstW(snapshot, C.byref(entry))
        count, found = 0, False
        bases = {}
        duplicates = 0
        while True:
            assert entry.pid == child.pid and entry.base and entry.image_size and entry.path
            row = (entry.image_size, entry.path)
            if entry.base in bases:
                assert bases[entry.base] == row, ('conflicting duplicate base', hex(entry.base), entry.name)
                duplicates += 1
            else:
                bases[entry.base] = row
            raw_path = C.string_at(C.addressof(entry) + ModuleEntry.path.offset, 520)
            assert any(raw_path[i:i + 2] == b'\0\0' for i in range(0, 520, 2)), ('unterminated path', entry.name)
            count += 1
            assert count <= 16384
            if entry.name.lower() == 'powershell.exe' and entry.base <= 0xFFFFFFFF:
                found = True
            entry.size = C.sizeof(entry)
            if not kernel.Module32NextW(snapshot, C.byref(entry)):
                assert C.get_last_error() == 18
                break
        assert found and creation_time(handle) == before and before > 0
        print(f'PASS: controlled WoW64 x86/AMD64, NT image/command line, {len(bases)} unique modules, '
              f'{duplicates} identical Toolhelp duplicates and stable process creation time')
    finally:
        if snapshot and snapshot != C.c_void_p(-1).value:
            kernel.CloseHandle(snapshot)
        if handle:
            kernel.CloseHandle(handle)
        if child.poll() is None:
            child.terminate()
        child.wait(timeout=10)
