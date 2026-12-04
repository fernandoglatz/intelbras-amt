"""Tests for the firmware updater-image decoder (tools/decode_firmware.py).

Fixtures are real records captured from the official MT1016NE.460 image; the
image files themselves are not in the repository, so these small vectors stand
in for them. They exercise the obfuscation (hex digits << 1, nibble swap) and
the Intel HEX record handling end to end.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "decode_firmware", Path(__file__).resolve().parent.parent / "tools" / "decode_firmware.py"
)
fw = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(fw)


# (obfuscated record body after ':', expected decoded Intel HEX) from MT1016NE.460.
RECORDS = [
    ("646060606060686060606060c2cc", "020000040000fa"),  # extended linear address, base 0x0000
    (
        "6062686060606060cc7072cc626460606060cc6e64646060606062607070606060606060606060607262",
        "100400008ff92100007f2200000188000000000019",  # 16 data bytes at 0x0400
    ),
    ("60606060606062608c8c", "00000001ff"),  # EOF
]


@pytest.mark.parametrize("body, expected", RECORDS)
def test_decode_record_matches_captured_intel_hex(body, expected):
    assert fw.decode_record(bytes.fromhex(body)).hex() == expected


def test_decode_record_rejects_odd_length():
    with pytest.raises(ValueError):
        fw.decode_record(b"\x60")  # one hex char -> cannot form a byte


def _image_bytes(*bodies: str) -> bytes:
    """Build a ';' header + ':' record file from obfuscated record bodies."""
    lines = [b";0100000A07"] + [b":" + bytes.fromhex(b) for b in bodies]
    return b"\r\n".join(lines) + b"\r\n"


# The data record 10 0400 00 <16 bytes> 19 carries this payload at 0x0400.
_PAYLOAD = bytes.fromhex("8ff92100007f22000001880000000000")


def test_load_places_data_at_the_right_address_and_counts_records():
    data = _image_bytes(RECORDS[0][0], RECORDS[1][0], RECORDS[2][0])
    flash, header, stats = fw.load(data)

    assert header == ";0100000A07"
    assert stats == {"valid": 3, "invalid": 0, "types": {0x04: 1, 0x00: 1, 0x01: 1}}
    # The 16 data bytes land at 0x0400 (base 0 from the extended-linear record).
    assert bytes(flash[0x0400 + i] for i in range(len(_PAYLOAD))) == _PAYLOAD
    assert min(flash) == 0x0400 and max(flash) == 0x0400 + len(_PAYLOAD) - 1


def test_to_image_fills_gaps():
    # one byte 0xAB at 0x10, another 0xCD at 0x12 -> gap at 0x11 filled with 0xFF
    flash = {0x10: 0xAB, 0x12: 0xCD}
    image, lo, hi = fw.to_image(flash, fill=0xFF)
    assert (lo, hi) == (0x10, 0x13)
    assert image == bytes.fromhex("ABFFCD")


def test_load_skips_corrupt_records():
    # Flip a bit in the data record's first obfuscated char so its checksum fails.
    corrupt = bytearray(bytes.fromhex(RECORDS[1][0]))
    corrupt[0] ^= 0x02
    data = _image_bytes(corrupt.hex(), RECORDS[2][0])  # corrupt data record + valid EOF
    flash, _, stats = fw.load(data)
    assert stats["invalid"] == 1
    assert stats["valid"] == 1  # only the EOF survived
    assert flash == {}
