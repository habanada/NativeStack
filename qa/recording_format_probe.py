# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Independent NSTREC01 framing/CRC fixtures. No tracing or native process queries."""
from pathlib import Path
import io
import struct
import sys
import uuid
import zlib

MAGIC = b'NSTREC01'
FRAME = struct.Struct('<4sHHQqII')
HEADER = struct.Struct('<8sHHBBHQ16sII')
MAX_BYTES = 64 * 1024 * 1024


def header(version=1):
    data = bytearray(HEADER.pack(MAGIC, version, 48, 0, 8, 0, 0,
                                uuid.UUID('01020304-0506-0708-090a-0b0c0d0e0f10').bytes_le, 0, 0))
    struct.pack_into('<I', data, 40, zlib.crc32(data))
    return bytes(data)


def frame(kind, sequence, timestamp, payload):
    data = bytearray(FRAME.pack(b'NFR1', kind, 0, sequence, timestamp, len(payload), 0) + payload)
    struct.pack_into('<I', data, 28, zlib.crc32(data))
    return bytes(data)


def validate(data):
    if len(data) > MAX_BYTES or len(data) < 48:
        raise ValueError('size/header')
    values = HEADER.unpack_from(data)
    if values[:6] != (MAGIC, 1, 48, 0, 8, 0) or values[6] != 0 or values[9] != 0:
        raise ValueError('unsupported header')
    check = bytearray(data[:48]); check[40:44] = bytes(4)
    if zlib.crc32(check) != values[8]:
        raise ValueError('header CRC')
    offset = 48; count = 0; total = 0; kinds = []
    while True:
        if len(data) - offset < 32:
            raise ValueError('missing footer/truncated frame')
        magic, kind, flags, sequence, timestamp, size, crc = FRAME.unpack_from(data, offset)
        if magic != b'NFR1' or flags != 0 or sequence != count + 1 or size > 1048576 or count > 100000:
            raise ValueError('frame fields/limits')
        if size > len(data) - offset - 32:
            raise ValueError('truncated payload')
        check = bytearray(data[offset:offset+32+size]); check[28:32] = bytes(4)
        if zlib.crc32(check) != crc:
            raise ValueError('frame CRC')
        payload = data[offset+32:offset+32+size]; offset += 32 + size
        if kind == 0:
            if size != 16 or timestamp != 0 or struct.unpack('<QQ', payload) != (count, total) or offset != len(data):
                raise ValueError('footer/trailing data')
            return kinds
        kinds.append(kind); count += 1; total += size


def self_test():
    assert zlib.crc32(b'123456789') == 0xCBF43926
    data = header() + frame(0x104, 0+1, 0, bytes(8)) + frame(0, 2, 0, struct.pack('<QQ', 1, 8))
    assert validate(data) == [0x104]
    invalid = [data[:i] for i in range(len(data))]
    invalid += [data + b'\0', header(2) + data[48:]]
    for index in (0, 12, 40, 48+4, 48+16, 48+28, len(data)-1):
        mutated = bytearray(data); mutated[index] ^= 1; invalid.append(mutated)
    for bad in invalid:
        try:
            validate(bad)
        except ValueError:
            continue
        raise AssertionError('invalid stream accepted')
    root = Path(__file__).resolve().parents[1]
    folder = root / 'qa' / 'fixtures' / ('archive-format-' + uuid.uuid4().hex)
    assert folder.resolve().is_relative_to(root)
    folder.mkdir(parents=True)
    output = folder / 'golden.nstr'
    with output.open('xb') as stream:
        stream.write(data)
    print('PASS: independent little-endian header/frames, CRC32, all prefixes, footer and corruption fixtures')
    print('Golden:', output)
    print('Hex:', data.hex().upper())


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--read':
        path = Path(sys.argv[2])
        if path.stat().st_size > MAX_BYTES:
            raise ValueError('file size limit')
        kinds = validate(path.read_bytes())
        print('PASS: independent archive framing; records=', len(kinds))
    else:
        self_test()
