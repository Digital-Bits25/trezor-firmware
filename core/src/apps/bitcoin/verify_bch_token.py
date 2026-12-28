from micropython import const
from typing import TYPE_CHECKING

from .keychain import with_keychain

if TYPE_CHECKING:
    from buffer_types import AnyBytes

    from trezor.messages import BchVerifiedToken, BchVerifyToken
    from trezor.ui.layouts import StrPropertyType

    from apps.common.coininfo import CoinInfo
    from apps.common.keychain import Keychain

MAX_PREV_TX_SIZE = const(32768)
TX_HASH_SIZE = const(32)
BCH_TOKEN_PREFIX = const(0xEF)
BCH_TOKEN_HAS_AMOUNT = const(0x10)
BCH_TOKEN_HAS_NFT = const(0x20)
BCH_TOKEN_HAS_COMMITMENT_LENGTH = const(0x40)
BCH_TOKEN_MAX_COMMITMENT_LEN = const(128)
BCH_TOKEN_MAX_AMOUNT = 0x7FFF_FFFF_FFFF_FFFF


def _read_varint(view: memoryview, offset: int) -> tuple[int, int]:
    from trezor.wire import DataError

    length = len(view)
    if offset >= length:
        raise DataError("Truncated transaction varint")
    first = view[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > length:
            raise DataError("Truncated transaction varint")
        val = int.from_bytes(view[offset : offset + 2], "little")
        if val < 0xFD:
            raise DataError("Non-minimal transaction varint")
        return val, offset + 2
    if first == 0xFE:
        if offset + 4 > length:
            raise DataError("Truncated transaction varint")
        val = int.from_bytes(view[offset : offset + 4], "little")
        if val < 0x10000:
            raise DataError("Non-minimal transaction varint")
        return val, offset + 4
    if offset + 8 > length:
        raise DataError("Truncated transaction varint")
    val = int.from_bytes(view[offset : offset + 8], "little")
    if val < 0x100000000:
        raise DataError("Non-minimal transaction varint")
    return val, offset + 8


def parse_prev_tx_output(prev_tx: AnyBytes, prev_index: int) -> tuple[bytes, int, bytes]:
    """Strictly parse a raw BCH transaction and return (display_txid, sats, raw_spk)."""
    from trezor.crypto.hashlib import sha256
    from trezor.wire import DataError

    raw_bytes = bytes(prev_tx)
    total_len = len(raw_bytes)
    if total_len == 0 or total_len > MAX_PREV_TX_SIZE:
        raise DataError("Invalid previous transaction size")
    if prev_index < 0:
        raise DataError("Invalid output index")

    view = memoryview(raw_bytes)
    offset = 0

    # nVersion (4 bytes)
    if offset + 4 > total_len:
        raise DataError("Truncated transaction version")
    offset += 4

    # Inputs
    vin_count, offset = _read_varint(view, offset)
    if vin_count == 0:
        raise DataError("Transaction has no inputs")
    for _ in range(vin_count):
        if offset + 36 > total_len:
            raise DataError("Truncated transaction input")
        offset += 36  # prev_hash (32) + prev_index (4)
        script_len, offset = _read_varint(view, offset)
        if offset + script_len + 4 > total_len:
            raise DataError("Truncated transaction input script")
        offset += script_len + 4  # scriptSig + sequence (4)

    # Outputs
    vout_count, offset = _read_varint(view, offset)
    if vout_count == 0:
        raise DataError("Transaction has no outputs")
    target_value: int | None = None
    target_spk: bytes | None = None
    for idx in range(vout_count):
        if offset + 8 > total_len:
            raise DataError("Truncated transaction output value")
        value = int.from_bytes(view[offset : offset + 8], "little")
        offset += 8
        spk_len, offset = _read_varint(view, offset)
        if offset + spk_len > total_len:
            raise DataError("Truncated transaction output script")
        if idx == prev_index:
            target_value = value
            target_spk = bytes(view[offset : offset + spk_len])
        offset += spk_len

    # nLockTime (4 bytes) and exact end of buffer
    if offset + 4 != total_len:
        raise DataError("Invalid trailing transaction bytes")
    if target_value is None or target_spk is None:
        raise DataError("Output index out of range")

    digest = sha256(sha256(raw_bytes).digest()).digest()
    txid_display = bytes(reversed(digest))
    return txid_display, target_value, target_spk


def parse_cash_token_prefix(
    raw_spk: AnyBytes,
) -> tuple[bytes, int | None, int | None, bytes | None, bytes]:
    """Parse a CHIP-2022-02 0xEF prefix from raw_spk.

    Returns (display_category, ft_amount, nft_capability, nft_commitment, locking_script).
    """
    from trezor.wire import DataError

    spk = bytes(raw_spk)
    if len(spk) < 34 or spk[0] != BCH_TOKEN_PREFIX:
        raise DataError("Output does not contain a CashToken prefix")

    category_display = bytes(reversed(spk[1:33]))
    bitfield = spk[33]
    if bitfield & 0x80:
        raise DataError("Invalid CashToken prefix bitfield")

    has_amount = bool(bitfield & BCH_TOKEN_HAS_AMOUNT)
    has_nft = bool(bitfield & BCH_TOKEN_HAS_NFT)
    has_commitment_len = bool(bitfield & BCH_TOKEN_HAS_COMMITMENT_LENGTH)
    cap_bits = bitfield & 0x0F

    if not has_amount and not has_nft:
        raise DataError("CashToken prefix must contain an NFT or fungible amount")

    nft_cap: int | None = None
    nft_comm: bytes | None = None
    pos = 34
    view = memoryview(spk)

    if has_nft:
        if cap_bits not in (0, 1, 2):
            raise DataError("Invalid CashToken NFT capability")
        nft_cap = cap_bits
        if has_commitment_len:
            comm_len, pos = _read_varint(view, pos)
            if comm_len == 0 or comm_len > BCH_TOKEN_MAX_COMMITMENT_LEN:
                raise DataError("Invalid CashToken NFT commitment length")
            if pos + comm_len > len(spk):
                raise DataError("Truncated CashToken NFT commitment")
            nft_comm = spk[pos : pos + comm_len]
            pos += comm_len
    else:
        if cap_bits != 0 or has_commitment_len:
            raise DataError("Invalid CashToken prefix without NFT")

    ft_amount: int | None = None
    if has_amount:
        ft_amount, pos = _read_varint(view, pos)
        if ft_amount < 1 or ft_amount > BCH_TOKEN_MAX_AMOUNT:
            raise DataError("Invalid CashToken fungible amount")

    return category_display, ft_amount, nft_cap, nft_comm, spk[pos:]


@with_keychain
async def verify_bch_token(
    msg: BchVerifyToken, keychain: Keychain, coin: CoinInfo
) -> BchVerifiedToken:
    from trezor.enums import AmountUnit, ButtonRequestType
    from trezor.messages import BchVerifiedToken
    from trezor.strings import format_amount
    from trezor.ui import layouts
    from trezor.wire import DataError

    from apps.common.paths import address_n_to_str, validate_path

    from . import addresses, bch_token_ui, scripts
    from .keychain import validate_path_against_script_type
    from .sign_tx.layout import format_coin_amount

    if coin.cashaddr_prefix is None:
        raise DataError("CashTokens verification not supported on this coin")

    await validate_path(
        keychain,
        msg.address_n,
        validate_path_against_script_type(coin, msg),
    )

    node = keychain.derive(msg.address_n)
    address = addresses.get_address(
        msg.script_type, coin, node, msg.multisig, token_aware=True
    )
    expected_spk = bytes(scripts.output_derive_script(address, coin))

    es = bch_token_ui.is_spanish()
    host_token = msg.token
    host_decimals = bch_token_ui.parse_host_decimals(
        getattr(host_token, "decimals", None) if host_token is not None else None
    )
    host_symbol = (
        bch_token_ui.sanitize_host_text(
            getattr(host_token, "symbol", None), bch_token_ui.MAX_SYMBOL_LEN
        )
        if host_token is not None
        else None
    )

    utxo_verified = False
    txid: bytes | None = None
    output_sats: int | None = None
    category: bytes | None = None
    ft_amount: int | None = None
    nft_cap: int | None = None
    nft_comm: bytes | None = None

    if msg.prev_tx:
        if msg.prev_index is None:
            raise DataError("Missing output index for previous transaction")
        txid, output_sats, raw_spk = parse_prev_tx_output(msg.prev_tx, msg.prev_index)
        if msg.expected_tx_hash is not None and bytes(msg.expected_tx_hash) != txid:
            raise DataError("Transaction hash mismatch")
        category, ft_amount, nft_cap, nft_comm, locking_script = parse_cash_token_prefix(
            raw_spk
        )
        if locking_script != expected_spk:
            raise DataError("Output does not belong to derived address")
        if host_token is not None and bytes(host_token.category) != category:
            raise DataError("Token category mismatch")
        utxo_verified = True
    elif host_token is not None:
        raw_cat = bytes(host_token.category)
        if len(raw_cat) != TX_HASH_SIZE:
            raise DataError("Invalid CashToken category")
        category = raw_cat
        ft_amount = getattr(host_token, "amount", None)
        nft_cap = getattr(host_token, "capability", None)
        raw_comm = getattr(host_token, "commitment", None)
        nft_comm = bytes(raw_comm) if raw_comm else None

    props: list[StrPropertyType] = [
        ("Dirección (verif.)" if es else "Address (verified)", address, True),
        ("Ruta" if es else "Path", address_n_to_str(msg.address_n), True),
    ]

    if utxo_verified and txid is not None and category is not None:
        txid_hex = txid.hex()
        utxo_label = f"{txid_hex[:10]}...{txid_hex[-10:]}:{msg.prev_index}"
        props.append(("UTXO (verif.)" if es else "UTXO (verified)", utxo_label, True))
        props.append(
            (
                "Category ID (verif.)" if es else "Category ID (verified)",
                bch_token_ui.format_category_full(category),
                True,
            )
        )
        if ft_amount is not None:
            host_amt = bch_token_ui.format_host_amount(
                ft_amount, host_decimals, host_symbol
            )
            if host_amt is not None:
                props.append(
                    (
                        "Monto (no verif.)" if es else "Amount (unverified)",
                        host_amt,
                        True,
                    )
                )
            props.append(
                (
                    "Monto exacto (verif.)" if es else "Raw amount (verified)",
                    format_amount(ft_amount, 0),
                    True,
                )
            )
        if nft_cap is not None:
            props.append(
                (
                    "Capacidad NFT (verif.)" if es else "NFT capability (verified)",
                    bch_token_ui.format_capability(nft_cap, es),
                    False,
                )
            )
            if nft_comm:
                props.append(
                    (
                        "Commitment NFT (verif.)" if es else "NFT commitment (verified)",
                        nft_comm.hex(),
                        True,
                    )
                )
        if output_sats is not None:
            props.append(
                (
                    "BCH en UTXO (verif.)" if es else "UTXO BCH (verified)",
                    format_coin_amount(output_sats, coin, AmountUnit.BITCOIN),
                    True,
                )
            )
    else:
        props.append(
            (
                "UTXO",
                "No verificado (sin prev_tx)" if es else "Unverified (no prev_tx)",
                False,
            )
        )
        if category is not None:
            props.append(
                (
                    "Category ID (no verif.)" if es else "Category ID (unverified)",
                    bch_token_ui.format_category_full(category),
                    True,
                )
            )

    await layouts.confirm_properties(
        "bch_verify_token",
        "VERIFICAR TOKEN" if es else "VERIFY TOKEN",
        props,
        br_code=ButtonRequestType.Address,
    )

    host_props = bch_token_ui.build_host_metadata_props(
        host_token, es, mark_unverified=False
    )
    if host_props:
        notice_prop: StrPropertyType = (
            "Aviso" if es else "Notice",
            (
                "Metadatos del cliente (no verificados por Trezor)."
                if es
                else "Client metadata (not verified by Trezor)."
            ),
            False,
        )
        await layouts.confirm_properties(
            "bch_verify_token_bcmr",
            "INFO BCMR (CLIENTE)" if es else "BCMR INFO (CLIENT)",
            [notice_prop] + host_props,
            br_code=ButtonRequestType.Other,
        )

    return BchVerifiedToken(
        address=address,
        category=category,
        tx_hash=txid,
        amount=ft_amount,
        capability=nft_cap,
        commitment=nft_comm,
        utxo_verified=utxo_verified,
    )
