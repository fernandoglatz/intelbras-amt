#!/usr/bin/env python3
"""Decode Intelbras AMT firmware updater images (.4xx / .8xx) to a flat binary.

These updater files are an obfuscated Intel HEX stream, as shipped for the
AMT 1016 NET, 2018 family and related panels:

* A leading ``;`` line carries a format/version marker (kept as-is).
* Each ``:`` record is standard Intel HEX, but every ASCII hex-digit character
  is stored left-shifted by one bit (``stored = ord(digit) << 1``), and within
  each byte the two hex nibbles are swapped.

Decoding therefore undoes both transforms and then parses the result as Intel
HEX. The encoding was reverse-engineered from the official images and validated
against all of them (every record passes its own checksum, each file ends in a
single EOF record). This is a read-only analysis helper; it never talks to a
panel.

Usage:
    python3 tools/decode_firmware.py IMAGE [OUT.bin]
"""
from __future__ import annotations

import sys

# Intel HEX record types we handle.
_DATA = 0x00
_EOF = 0x01
_EXT_SEGMENT = 0x02
_EXT_LINEAR = 0x04


def decode_record(body: bytes) -> bytes:
    """Decode one ``:`` record body (the bytes after the colon) to raw bytes.

    ``body`` is the obfuscated hex text; the return value is the decoded Intel
    HEX record (length, address, type, data, checksum).
    """
    hex_chars = "".join(chr(c >> 1) for c in body)
    if len(hex_chars) % 2:
        raise ValueError("record has an odd number of hex characters")
    # Swap the two hex chars of every byte (per-byte nibble swap).
    swapped = "".join(hex_chars[i + 1] + hex_chars[i] for i in range(0, len(hex_chars), 2))
    return bytes.fromhex(swapped)


def _record_is_valid(record: bytes) -> bool:
    if len(record) < 5:
        return False
    length = record[0]
    if len(record) != 5 + length:
        return False
    return (sum(record) & 0xFF) == 0


def load(data: bytes) -> tuple[dict[int, int], str | None, dict]:
    """Parse an updater image.

    Returns ``(flash, header, stats)`` where ``flash`` maps absolute address to
    byte value, ``header`` is the ``;`` marker line (or ``None``), and ``stats``
    reports ``valid``/``invalid`` record counts and a ``types`` histogram.
    """
    flash: dict[int, int] = {}
    header: str | None = None
    segment = 0
    valid = invalid = 0
    types: dict[int, int] = {}
    for line in data.split(b"\n"):
        line = line.rstrip(b"\r")
        if not line:
            continue
        if line.startswith(b";"):
            header = line.decode("latin1")
            continue
        if not line.startswith(b":"):
            continue
        try:
            record = decode_record(line[1:])
            if not _record_is_valid(record):
                raise ValueError("bad length or checksum")
        except ValueError:
            invalid += 1
            continue
        valid += 1
        length, addr, rtype = record[0], (record[1] << 8) | record[2], record[3]
        types[rtype] = types.get(rtype, 0) + 1
        if rtype == _DATA:
            base = segment + addr
            for offset, value in enumerate(record[4 : 4 + length]):
                flash[base + offset] = value
        elif rtype == _EXT_SEGMENT:
            segment = ((record[4] << 8) | record[5]) << 4
        elif rtype == _EXT_LINEAR:
            segment = ((record[4] << 8) | record[5]) << 16
        elif rtype == _EOF:
            break
    return flash, header, {"valid": valid, "invalid": invalid, "types": types}


def load_path(path: str) -> tuple[dict[int, int], str | None, dict]:
    with open(path, "rb") as handle:
        return load(handle.read())


def to_image(flash: dict[int, int], fill: int = 0xFF) -> tuple[bytes, int, int]:
    """Flatten ``flash`` into a contiguous image. Returns ``(bytes, lo, hi)``."""
    if not flash:
        return b"", 0, 0
    lo, hi = min(flash), max(flash) + 1
    image = bytearray([fill]) * (hi - lo)
    for addr, value in flash.items():
        image[addr - lo] = value
    return bytes(image), lo, hi


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    flash, header, stats = load_path(argv[0])
    image, lo, hi = to_image(flash)
    print(f"{argv[0]}: header={header!r} {stats}")
    print(f"  address 0x{lo:X}..0x{hi:X}  {len(flash)} bytes -> image {len(image)} bytes")
    if len(argv) > 1:
        with open(argv[1], "wb") as handle:
            handle.write(image)
        print(f"  wrote {argv[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
