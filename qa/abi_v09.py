# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import ctypes

class ModuleEntry32WWin64(ctypes.Structure):
    _fields_ = [('dwSize', ctypes.c_uint32), ('th32ModuleID', ctypes.c_uint32), ('th32ProcessID', ctypes.c_uint32), ('GlblcntUsage', ctypes.c_uint32), ('ProccntUsage', ctypes.c_uint32), ('modBaseAddr', ctypes.c_uint64), ('modBaseSize', ctypes.c_uint32), ('hModule', ctypes.c_uint64), ('szModule', ctypes.c_uint16 * 256), ('szExePath', ctypes.c_uint16 * 260)]

assert ctypes.sizeof(ModuleEntry32WWin64) == 1080
for name, offset in [('modBaseAddr', 24), ('modBaseSize', 32), ('hModule', 40), ('szModule', 48), ('szExePath', 560)]:
    assert getattr(ModuleEntry32WWin64, name).offset == offset
print('PASS: expected Win64 MODULEENTRY32W layout (1080 bytes)')
