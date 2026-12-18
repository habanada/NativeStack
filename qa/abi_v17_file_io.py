# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent packed classic FileIo read/write v2/v3 prefix checks."""
import struct

for width, pointer in ((4, 'I'), (8, 'Q')):
    offset = 0xFEDCBA9876543210
    irp, obj, key, tid = 0x11112222, 0x33334444, 0x55556666, 77
    v2 = struct.pack('<Q' + pointer * 4 + 'II',
                     offset, irp, tid, obj, key, 0xFFFFFFFF, 0xAABBCCDD)
    v3 = struct.pack('<Q' + pointer * 3 + 'III',
                     offset, irp, obj, key, tid, 0xFFFFFFFF, 0xAABBCCDD)
    assert len(v2) == 16 + width * 4
    assert len(v3) == 20 + width * 3
    assert struct.unpack_from('<' + pointer, v2, 8 + width)[0] == tid
    assert struct.unpack_from('<I', v3, 8 + width * 3)[0] == tid
    for payload, obj_at, size_at in ((v2, 8 + width * 2, 8 + width * 4),
                                     (v3, 8 + width, 12 + width * 3)):
        assert struct.unpack_from('<Q', payload)[0] == offset
        assert struct.unpack_from('<' + pointer * 2, payload, obj_at) == (obj, key)
        assert struct.unpack_from('<II', payload, size_at) == (0xFFFFFFFF, 0xAABBCCDD)

print('PASS: classic FileIo v2/v3 32/64-bit issuer, object, key, size and offset layouts')
