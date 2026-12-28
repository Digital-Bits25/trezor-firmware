from micropython import const
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from buffer_types import AnyBytes

    from trezor.ui.layouts import StrPropertyType

MAX_NAME_LEN = const(40)
MAX_SYMBOL_LEN = const(26)
MAX_DESCRIPTION_LEN = const(140)
MAX_BCMR_STATUS_LEN = const(64)
MAX_DECIMALS = const(18)


def is_spanish() -> bool:
    try:
        from trezor import translations

        lang = translations.get_language()
        return bool(lang and lang.startswith("es"))
    except Exception:
        return False


def sanitize_host_text(value: str | None, max_len: int) -> str | None:
    if not value:
        return None
    # Strip control characters (including CR/LF/TAB) so an untrusted host cannot
    # spoof extra lines or labels on the device screen.
    cleaned = "".join(" " if (ord(ch) < 0x20 or ord(ch) == 0x7F) else ch for ch in value)
    cleaned = cleaned.strip()
    if not cleaned:
        return None
    if len(cleaned) > max_len:
        if max_len > 3:
            return cleaned[: max_len - 3] + "..."
        return cleaned[:max_len]
    return cleaned


def parse_host_decimals(decimals: int | None) -> int | None:
    if decimals is None:
        return None
    if decimals < 0 or decimals > MAX_DECIMALS:
        from trezor.wire import DataError

        raise DataError("Invalid CashToken decimals")
    return int(decimals)


def format_category_short(category: AnyBytes) -> str:
    cat_hex = bytes(category).hex()
    if len(cat_hex) > 27:
        return cat_hex[:12] + "..." + cat_hex[-12:]
    return cat_hex


def format_category_full(category: AnyBytes) -> str:
    return bytes(category).hex()


def format_capability(capability: int, es: bool) -> str:
    if capability == 0:
        return "Inmutable (none)" if es else "None (immutable)"
    if capability == 1:
        return "Mutable"
    if capability == 2:
        return "Emisión (minting)" if es else "Minting"
    return f"Desconocida ({capability})" if es else f"Unknown ({capability})"


def format_host_amount(
    amount: int, decimals: int | None, symbol: str | None
) -> str | None:
    if decimals is None and not symbol:
        return None
    from trezor.strings import format_amount

    dec = decimals if decimals is not None else 0
    num_str = format_amount(amount, dec)
    return f"{num_str} {symbol}" if symbol else num_str


def build_host_metadata_props(
    token: object | None, es: bool, *, mark_unverified: bool = True
) -> list[StrPropertyType]:
    if token is None:
        return []

    props: list[StrPropertyType] = []
    suffix = " (no verif.)" if (es and mark_unverified) else (" (unverified)" if mark_unverified else "")

    name = sanitize_host_text(getattr(token, "name", None), MAX_NAME_LEN)
    if name is not None:
        props.append((("Nombre" if es else "Name") + suffix, name, False))

    symbol = sanitize_host_text(getattr(token, "symbol", None), MAX_SYMBOL_LEN)
    if symbol is not None:
        props.append((("Símbolo" if es else "Symbol") + suffix, symbol, False))

    decimals = parse_host_decimals(getattr(token, "decimals", None))
    if decimals is not None:
        props.append((("Decimales" if es else "Decimals") + suffix, str(decimals), False))

    description = sanitize_host_text(
        getattr(token, "description", None), MAX_DESCRIPTION_LEN
    )
    if description is not None:
        props.append((("Descripción" if es else "Description") + suffix, description, False))

    bcmr_status = sanitize_host_text(
        getattr(token, "bcmr_status", None), MAX_BCMR_STATUS_LEN
    )
    if bcmr_status is not None:
        props.append((("Metadatos BCMR" if es else "BCMR metadata") + suffix, bcmr_status, False))

    return props
