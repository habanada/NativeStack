# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent packed classic performance layouts and installed SDK constants."""
import struct
from pathlib import Path

for width, pointer in ((4, 'I'), (8, 'Q')):
    fault = struct.pack('<qQ' + pointer * 2 + 'II', 900, 0x100000001, 0x10000, 0xABCD, 77, 4096)
    assert len(fault) == 24 + width * 2
    assert struct.unpack_from('<II', fault, 16 + width * 2) == (77, 4096)
    sample = struct.pack('<' + pointer + 'IHBB', 0x10000, 77, 3, 2, 8)
    assert len(sample) == width + 8
    assert struct.unpack_from('<I', sample, width)[0] == 77
    assert sample[width + 6] & 3 == 2
    alloc = struct.pack('<' + pointer * 2 + 'II', 0x10000, 0x20000, 42, 0x3000)
    assert len(alloc) == width * 2 + 8
    assert struct.unpack_from('<II', alloc, width * 2) == (42, 0x3000)

sdk = Path('C:/Program Files (x86)/Windows Kits/10/Include/10.0.26100.0/shared/evntrace.h')
if sdk.exists():
    text = sdk.read_text(encoding='utf-8-sig')
    for name, value in [('SYSTEM_MEMORY_KW_HARD_FAULTS', 2),
                        ('SYSTEM_MEMORY_KW_VIRTUAL_ALLOC', 0x400),
                        ('SYSTEM_PROFILE_KW_GENERAL', 1)]:
        import re
        assert int(re.search(r'#define\s+' + name + r'\s+(0x[0-9a-fA-F]+)', text)[1], 16) == value

print('PASS: packed hard fault, sample and virtual-memory producer widths; SDK keywords')
