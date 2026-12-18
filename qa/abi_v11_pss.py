# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import ctypes

class PssVaSpaceEntry(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_uint64), ('AllocationBase', ctypes.c_uint64),
        ('AllocationProtect', ctypes.c_uint32), ('RegionSize', ctypes.c_uint64),
        ('State', ctypes.c_uint32), ('Protect', ctypes.c_uint32), ('MemoryType', ctypes.c_uint32),
        ('TimeDateStamp', ctypes.c_uint32), ('SizeOfImage', ctypes.c_uint32),
        ('ImageBase', ctypes.c_uint64), ('CheckSum', ctypes.c_uint32),
        ('MappedFileNameLength', ctypes.c_uint16), ('MappedFileName', ctypes.c_uint64)
    ]

assert ctypes.sizeof(PssVaSpaceEntry) == 80
for name, offset in [('BaseAddress', 0), ('AllocationBase', 8), ('AllocationProtect', 16), ('RegionSize', 24), ('State', 32), ('Protect', 36), ('MemoryType', 40), ('TimeDateStamp', 44), ('SizeOfImage', 48), ('ImageBase', 56), ('CheckSum', 64), ('MappedFileNameLength', 68), ('MappedFileName', 72)]:
    assert getattr(PssVaSpaceEntry, name).offset == offset, name
print('PASS: Win64 PSS_VA_SPACE_ENTRY size and offsets')
