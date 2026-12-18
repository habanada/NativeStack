# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import ctypes

class SymbolInfoW(ctypes.Structure):
    _fields_ = [('SizeOfStruct', ctypes.c_uint32), ('TypeIndex', ctypes.c_uint32), ('Reserved', ctypes.c_uint64 * 2),
                ('Index', ctypes.c_uint32), ('Size', ctypes.c_uint32), ('ModBase', ctypes.c_uint64),
                ('Flags', ctypes.c_uint32), ('Value', ctypes.c_uint64), ('Address', ctypes.c_uint64),
                ('Register', ctypes.c_uint32), ('Scope', ctypes.c_uint32), ('Tag', ctypes.c_uint32),
                ('NameLen', ctypes.c_uint32), ('MaxNameLen', ctypes.c_uint32), ('Name', ctypes.c_uint16)]

assert ctypes.sizeof(SymbolInfoW) == 88
for name, offset in [('SizeOfStruct', 0), ('TypeIndex', 4), ('Reserved', 8), ('Index', 24),
                     ('Size', 28), ('ModBase', 32), ('Flags', 40), ('Value', 48), ('Address', 56),
                     ('Register', 64), ('Scope', 68), ('Tag', 72), ('NameLen', 76), ('MaxNameLen', 80), ('Name', 84)]:
    assert getattr(SymbolInfoW, name).offset == offset, name
print('PASS: Win64 SYMBOL_INFOW ABI size and offsets')
