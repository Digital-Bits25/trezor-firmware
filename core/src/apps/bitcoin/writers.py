from micropython import const
from typing import TYPE_CHECKING

from trezor.utils import empty_bytearray, ensure
from trezor.wire import DataError

from apps.common.writers import (  # noqa: F401
    write_bytes_fixed,
    write_bytes_prefixed,
    write_bytes_reversed,
    write_bytes_unchecked,
    write_compact_size,
    write_uint8,
    write_uint16_le,
    write_uint32_le,
    write_uint64_le,
)

from .multisig import multisig_fingerprint

if TYPE_CHECKING:
    from buffer_types import AnyBytes

    from trezor.messages import PrevInput, PrevOutput, TxInput, TxOutput
    from trezor.utils import HashWriter

    from apps.common.writers import Writer

write_uint16 = write_uint16_le
write_uint32 = write_uint32_le
write_uint64 = write_uint64_le

TX_HASH_SIZE = const(32)

# CHIP-2022-02 CashTokens constants
BCH_TOKEN_PREFIX = const(0xEF)
BCH_TOKEN_HAS_AMOUNT = const(0x10)
BCH_TOKEN_HAS_NFT = const(0x20)
BCH_TOKEN_HAS_COMMITMENT_LENGTH = const(0x40)
BCH_TOKEN_MAX_COMMITMENT_LEN = const(128)  # May 2026 BCH upgrade (originally 40)
BCH_TOKEN_MAX_AMOUNT = 0x7FFF_FFFF_FFFF_FFFF  # 9223372036854775807


def write_bch_compact_size(w: Writer, n: int) -> None:
    """Minimally-encoded CompactSize supporting 64-bit CashToken FT amounts."""
    ensure(0 <= n <= 0xFFFF_FFFF_FFFF_FFFF)
    if n < 253:
        w.append(n & 0xFF)
    elif n < 0x1_0000:
        w.append(253)
        write_uint16_le(w, n)
    elif n < 0x1_0000_0000:
        w.append(254)
        write_uint32_le(w, n)
    else:
        w.append(255)
        write_uint64_le(w, n)


def bch_token_prefix_bytes(token: object | None) -> bytes:
    """Validate and encode a CashToken prefix (0xEF ...) per CHIP-2022-02."""
    if token is None:
        return b""

    category = getattr(token, "category", None)
    if not category or len(category) != TX_HASH_SIZE:
        raise DataError("Invalid CashToken category")

    amount = getattr(token, "amount", None)
    capability = getattr(token, "capability", None)
    commitment = getattr(token, "commitment", None)

    has_nft = capability is not None
    has_amount = amount is not None

    if not has_nft and not has_amount:
        raise DataError("CashToken must encode an NFT or fungible amount")

    bitfield = 0
    if has_nft:
        if capability not in (0, 1, 2):
            raise DataError("Invalid CashToken NFT capability")
        bitfield |= BCH_TOKEN_HAS_NFT | capability
        if commitment:
            if len(commitment) > BCH_TOKEN_MAX_COMMITMENT_LEN:
                raise DataError("Invalid CashToken NFT commitment length")
            bitfield |= BCH_TOKEN_HAS_COMMITMENT_LENGTH
    elif commitment:
        raise DataError("CashToken commitment requires NFT capability")

    if has_amount:
        if amount < 1 or amount > BCH_TOKEN_MAX_AMOUNT:
            raise DataError("Invalid CashToken fungible amount")
        bitfield |= BCH_TOKEN_HAS_AMOUNT

    # Max prefix size: 1 (0xEF) + 32 (category) + 1 (bitfield) + 1 (len) + 128 (commitment) + 9 (amount) = 172
    buf = empty_bytearray(172)
    write_uint8(buf, BCH_TOKEN_PREFIX)
    write_bytes_reversed(buf, category, TX_HASH_SIZE)
    write_uint8(buf, bitfield)
    if has_nft and commitment:
        write_compact_size(buf, len(commitment))
        write_bytes_unchecked(buf, commitment)
    if has_amount:
        write_bch_compact_size(buf, amount)

    return bytes(buf)


def write_bch_token_prefix(w: Writer, token: object | None) -> None:
    prefix = bch_token_prefix_bytes(token)
    if prefix:
        write_bytes_unchecked(w, prefix)


def write_tx_input(w: Writer, i: TxInput | PrevInput, script: AnyBytes) -> None:
    write_bytes_reversed(w, i.prev_hash, TX_HASH_SIZE)
    write_uint32(w, i.prev_index)
    write_bytes_prefixed(w, script)
    write_uint32(w, i.sequence)


def write_tx_input_check(w: Writer, i: TxInput) -> None:
    write_uint32(w, len(i.address_n))
    for n in i.address_n:
        write_uint32(w, n)
    write_bytes_fixed(w, i.prev_hash, TX_HASH_SIZE)
    write_uint32(w, i.prev_index)
    write_bytes_prefixed(w, i.script_sig or b"")
    write_uint32(w, i.sequence)
    write_uint32(w, i.script_type)
    multisig_fp = multisig_fingerprint(i.multisig) if i.multisig else b""
    write_bytes_prefixed(w, multisig_fp)
    write_uint64(w, i.amount or 0)
    write_bytes_prefixed(w, i.witness or b"")
    write_bytes_prefixed(w, i.ownership_proof or b"")
    write_bytes_prefixed(w, i.orig_hash or b"")
    write_uint32(w, i.orig_index or 0)
    write_bytes_prefixed(w, i.script_pubkey or b"")
    write_bytes_prefixed(w, bch_token_prefix_bytes(getattr(i, "bch_token", None)))
    write_uint32(w, getattr(i, "bch_sighash_type", None) or 0)


def write_tx_output(
    w: Writer, o: TxOutput | PrevOutput, script_pubkey: AnyBytes
) -> None:
    write_uint64(w, o.amount)
    token = getattr(o, "bch_token", None)
    if token is not None:
        token_prefix = bch_token_prefix_bytes(token)
        write_compact_size(w, len(token_prefix) + len(script_pubkey))
        write_bytes_unchecked(w, token_prefix)
        write_bytes_unchecked(w, script_pubkey)
    else:
        write_bytes_prefixed(w, script_pubkey)


def write_tx_utxo(w: Writer, txi: TxInput, script_pubkey: AnyBytes) -> None:
    """Serialize a spent UTXO in P2P CTxOut format for BCH SIGHASH_UTXOS."""
    write_uint64(w, txi.amount)
    token = getattr(txi, "bch_token", None)
    if token is not None:
        token_prefix = bch_token_prefix_bytes(token)
        write_compact_size(w, len(token_prefix) + len(script_pubkey))
        write_bytes_unchecked(w, token_prefix)
        write_bytes_unchecked(w, script_pubkey)
    else:
        write_bytes_prefixed(w, script_pubkey)


def write_op_push(w: Writer, n: int) -> None:
    append = w.append  # local_cache_attribute

    ensure(0 <= n <= 0xFFFF_FFFF)
    if n < 0x4C:
        append(n & 0xFF)
    elif n < 0x100:
        append(0x4C)
        append(n & 0xFF)
    elif n < 0x1_0000:
        append(0x4D)
        append(n & 0xFF)
        append((n >> 8) & 0xFF)
    else:
        append(0x4E)
        append(n & 0xFF)
        append((n >> 8) & 0xFF)
        append((n >> 16) & 0xFF)
        append((n >> 24) & 0xFF)


def op_push_length(n: int) -> int:
    ensure(0 <= n <= 0xFFFF_FFFF)
    if n < 0x4C:
        return 1
    elif n < 0x100:
        return 2
    elif n < 0x1_0000:
        return 3
    else:
        return 4


def get_tx_hash(w: HashWriter, double: bool = False, reverse: bool = False) -> bytes:
    from trezor.crypto.hashlib import sha256

    d = w.get_digest()
    if double:
        d = sha256(d).digest()
    if reverse:
        d = bytes(reversed(d))
    return d
