from dataclasses import dataclass
from typing import List

MAX_BYTES = 16777216

class InputError(Exception):
    pass

@dataclass
class Text:
    lines: List[str]
    crlf: int
    lf: int

def read(data: bytes) -> Text:
    if not data:
        raise InputError('empty file')
    if len(data) > MAX_BYTES:
        raise InputError('larger than 16777216 bytes')
    for i, byte in enumerate(data):
        if byte == 13 and (i + 1 == len(data) or data[i + 1] != 10):
            raise InputError('CR not followed by LF at offset %d' % i)
        if byte == 0:
            raise InputError('NUL byte at offset %d' % i)
        if byte not in (9, 10, 13) and not (32 <= byte <= 126 or 160 <= byte <= 255):
            raise InputError('control byte 0x%02x at offset %d' % (byte, i))
    parts = data.decode('latin-1').split('\n')
    ended = data.endswith(b'\n')
    if ended:
        parts.pop()
    crlf = lf = 0
    for i, line in enumerate(parts):
        has_end = i < len(parts) - 1 or ended
        if has_end and line.endswith('\r'):
            parts[i] = line[:-1]; crlf += 1
        elif has_end:
            lf += 1
    return Text(parts, crlf, lf)
