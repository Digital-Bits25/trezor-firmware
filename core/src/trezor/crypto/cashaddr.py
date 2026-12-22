# Copyright (c) 2017 Pieter Wuille
# Copyright (c) 2018 Oskar Hladky
# Copyright (c) 2018 Pavol Rusnak
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in
# all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
# THE SOFTWARE.

from micropython import const

from .bech32 import convertbits

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
ADDRESS_TYPE_P2KH = const(0)  # 0x00 (q, 20 B)
ADDRESS_TYPE_P2SH = const(8)  # 0x08 (p, 20 B)
ADDRESS_TYPE_P2SH32 = const(11)  # 0x0B (p, 32 B, CHIP-2022-05)
ADDRESS_TYPE_P2KH_TOKENS = const(16)  # 0x10 (z, 20 B, CHIP-2022-02)
ADDRESS_TYPE_P2SH_TOKENS = const(24)  # 0x18 (r, 20 B, CHIP-2022-02)
ADDRESS_TYPE_P2SH32_TOKENS = const(27)  # 0x1B (r, 32 B, CHIP-2022-02 + CHIP-2022-05)

ADDRESS_SIZE_20 = const(0)
ADDRESS_SIZE_32 = const(3)
CASHADDR_CHECKSUM_SIZE = const(8)

# CashAddr version byte lower 3 bits -> payload byte length
_PAYLOAD_SIZES = (20, 24, 28, 32, 40, 48, 56, 64)


def is_token_aware_version(version: int) -> bool:
    return version in (
        ADDRESS_TYPE_P2KH_TOKENS,
        ADDRESS_TYPE_P2SH_TOKENS,
        ADDRESS_TYPE_P2SH32_TOKENS,
    )


def _validate_version_and_payload(version: int, payload_len: int) -> None:
    if version < 0 or version > 0x7F:
        raise ValueError  # Reserved bit set or out of range
    expected_size = _PAYLOAD_SIZES[version & 0x07]
    if payload_len != expected_size:
        raise ValueError  # Payload length does not match version size bits
    addr_type = version & 0x78
    if addr_type in (ADDRESS_TYPE_P2KH, ADDRESS_TYPE_P2KH_TOKENS) and payload_len != 20:
        raise ValueError  # P2PKH payload must be 20 bytes
    if addr_type in (ADDRESS_TYPE_P2SH, ADDRESS_TYPE_P2SH_TOKENS) and payload_len not in (
        20,
        32,
    ):
        raise ValueError  # P2SH payload must be 20 or 32 bytes


def cashaddr_polymod(values: list[int]) -> int:
    generator = [
        0x98_F2BC_8E61,
        0x79_B76D_99E2,
        0xF3_3E5F_B3C4,
        0xAE_2EAB_E2A8,
        0x1E_4F43_E470,
    ]
    chk = 1
    for value in values:
        top = chk >> 35
        chk = ((chk & 0x07_FFFF_FFFF) << 5) ^ value
        for i in range(5):
            chk ^= generator[i] if (top & (1 << i)) else 0
    return chk ^ 1


def prefix_expand(prefix: str) -> list[int]:
    return [ord(x) & 0x1F for x in prefix] + [0]


def _calculate_checksum(prefix: str, payload: list[int]) -> list[int]:
    poly = cashaddr_polymod(
        prefix_expand(prefix) + payload + [0] * CASHADDR_CHECKSUM_SIZE
    )
    out = []
    for i in range(CASHADDR_CHECKSUM_SIZE):
        out.append((poly >> 5 * (CASHADDR_CHECKSUM_SIZE - 1 - i)) & 0x1F)
    return out


def _b32decode(inputs: str) -> list[int]:
    out = []
    for letter in inputs:
        idx = CHARSET.find(letter)
        if idx == -1:
            raise ValueError  # Invalid cashaddr character
        out.append(idx)
    return out


def _b32encode(inputs: list[int]) -> str:
    out = ""
    for char_code in inputs:
        out += CHARSET[char_code]
    return out


def encode(prefix: str, version: int, payload_bytes: bytes) -> str:
    if not prefix:
        raise ValueError  # Empty cashaddr prefix
    _validate_version_and_payload(version, len(payload_bytes))
    prefix_lower = prefix.lower()
    payload_bytes = bytes([version]) + payload_bytes
    payload = convertbits(payload_bytes, 8, 5)
    checksum = _calculate_checksum(prefix_lower, payload)
    return prefix_lower + ":" + _b32encode(payload + checksum)


def decode(prefix: str, addr: str) -> tuple[int, bytes]:
    if not prefix or not addr:
        raise ValueError  # Empty cashaddr prefix or payload
    if prefix != prefix.lower() and prefix != prefix.upper():
        raise ValueError  # Mixed-case cashaddr prefix
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError  # Mixed-case cashaddr payload

    prefix_lower = prefix.lower()
    addr_lower = addr.lower()
    decoded = _b32decode(addr_lower)

    # Payload must include the 8-symbol checksum.
    if len(decoded) < CASHADDR_CHECKSUM_SIZE:
        raise ValueError  # Cashaddr payload too short

    # verify_checksum
    checksum_verified = cashaddr_polymod(prefix_expand(prefix_lower) + decoded) == 0
    if not checksum_verified:
        raise ValueError  # Bad cashaddr checksum

    data = bytes(convertbits(decoded[:-CASHADDR_CHECKSUM_SIZE], 5, 8, False))
    if not data:
        raise ValueError  # Empty cashaddr payload
    version, payload = data[0], data[1:]
    _validate_version_and_payload(version, len(payload))
    return version, payload
