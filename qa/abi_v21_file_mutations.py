# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent classic FileIo Info (set/delete/rename) v2/v3 packed layouts."""
import struct

for width, pointer in ((4, 'I'), (8, 'Q')):
    irp, tid, obj, key, extra, info_class = 0x1111, 77, 0x33334444, 0x55556666, 0xDEADBEEF, 10
    v2 = struct.pack('<' + pointer * 5 + 'I', irp, tid, obj, key, extra, info_class)
    v3 = struct.pack('<' + pointer * 4 + 'II', irp, obj, key, extra, tid, info_class)
    assert len(v2) == 5 * width + 4
    assert len(v3) == 4 * width + 8
    for data, object_at, class_at in ((v2, 2 * width, 5 * width),
                                       (v3, width, 4 * width + 4)):
        assert struct.unpack_from('<' + pointer * 2, data, object_at) == (obj, key)
        assert struct.unpack_from('<I', data, class_at)[0] == info_class
    assert struct.unpack_from('<I', v3, 4 * width)[0] == tid
    assert struct.unpack_from('<' + pointer, v3, 3 * width)[0] == extra

print('PASS: classic FileIo Info v2/v3 producer widths, object/key and InfoClass offsets; ExtraInfo stays opaque')
