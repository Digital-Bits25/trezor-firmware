from micropython import const
from typing import TYPE_CHECKING

from trezor import TR
from trezor.enums import ButtonRequestType
from trezor.strings import format_amount, format_amount_unit
from trezor.ui import layouts

from apps.common.paths import address_n_to_str

from .. import addresses
from ..common import (
    BIP32_WALLET_DEPTH,
    CHANGE_OUTPUT_TO_INPUT_SCRIPT_TYPES,
    format_fee_rate,
)
from ..keychain import address_n_to_name

if TYPE_CHECKING:
    from buffer_types import AnyBytes
    from collections.abc import Awaitable
    from typing import Any

    from trezor.enums import AmountUnit
    from trezor.messages import PaymentRequest, TxOutput
    from trezor.ui.layouts import StrPropertyType

    from apps.common.coininfo import CoinInfo
    from apps.common.paths import Bip32Path

_LOCKTIME_TIMESTAMP_MIN_VALUE = const(500_000_000)


def format_coin_amount(amount: int, coin: CoinInfo, amount_unit: AmountUnit) -> str:
    from trezor.enums import AmountUnit

    decimals, shortcut = coin.decimals, coin.coin_shortcut
    if amount_unit == AmountUnit.SATOSHI:
        decimals = 0
        shortcut = "sat"
        if coin.coin_shortcut != "BTC":
            shortcut += " " + coin.coin_shortcut
    elif amount_unit == AmountUnit.MICROBITCOIN and decimals >= 6:
        decimals -= 6
        shortcut = "u" + shortcut
    elif amount_unit == AmountUnit.MILLIBITCOIN and decimals >= 3:
        decimals -= 3
        shortcut = "m" + shortcut
    # we don't need to do anything for AmountUnit.BITCOIN
    return format_amount_unit(format_amount(amount, decimals), shortcut)


def account_label(coin: CoinInfo, address_n: Bip32Path | None) -> str:
    if address_n is None:
        return TR.bitcoin__multiple_accounts
    else:
        return address_n_to_name(
            coin, list(address_n) + [0] * BIP32_WALLET_DEPTH
        ) or address_n_to_str(address_n)


async def warn_bch_token_non_token_aware_address(address: str, coin: CoinInfo) -> None:
    from .. import bch_token_ui

    es = bch_token_ui.is_spanish()
    msg = (
        "La dirección no soporta CashTokens. Los tokens podrían perderse."
        if es
        else "Address is not CashTokens-aware. Tokens may be lost."
    )
    await layouts.show_warning(
        "bch_token_non_token_aware",
        msg,
        subheader=addresses.address_short(coin, address),
        br_code=ButtonRequestType.Warning,
    )


async def warn_bch_token_burn(
    category: AnyBytes, burned_ft: int, burned_nft: int
) -> None:
    from .. import bch_token_ui

    es = bch_token_ui.is_spanish()
    parts: list[str] = []
    if burned_ft > 0:
        parts.append(f"{format_amount(burned_ft, 0)} FT")
    if burned_nft > 0:
        parts.append(f"{burned_nft} NFT")
    details = ", ".join(parts)
    msg = (
        f"Se quemarán CashTokens ({details})."
        if es
        else f"CashTokens will be burned ({details})."
    )
    await layouts.show_warning(
        "bch_token_burn",
        msg,
        subheader=bch_token_ui.format_category_short(category),
        br_code=ButtonRequestType.Warning,
    )


async def confirm_bch_token_output(output: TxOutput) -> None:
    token = getattr(output, "bch_token", None)
    if token is None:
        return

    from .. import bch_token_ui

    es = bch_token_ui.is_spanish()
    props: list[StrPropertyType] = [
        (
            "Categoría" if es else "Category",
            bch_token_ui.format_category_short(token.category),
            True,
        ),
    ]
    amount = getattr(token, "amount", None)
    if amount is not None:
        decimals = bch_token_ui.parse_host_decimals(getattr(token, "decimals", None))
        symbol = bch_token_ui.sanitize_host_text(
            getattr(token, "symbol", None), bch_token_ui.MAX_SYMBOL_LEN
        )
        host_amt = bch_token_ui.format_host_amount(amount, decimals, symbol)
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
                    "Monto exacto (raw)" if es else "Raw amount",
                    format_amount(amount, 0),
                    True,
                )
            )
        else:
            props.append(
                (
                    "Monto del token" if es else "Token amount",
                    format_amount(amount, 0),
                    True,
                )
            )

    capability = getattr(token, "capability", None)
    if capability is not None:
        props.append(
            (
                "Capacidad NFT" if es else "NFT capability",
                bch_token_ui.format_capability(capability, es),
                False,
            )
        )
        commitment = getattr(token, "commitment", None)
        if commitment:
            props.append(
                (
                    "Commitment NFT" if es else "NFT commitment",
                    bytes(commitment).hex(),
                    True,
                )
            )

    props.extend(bch_token_ui.build_host_metadata_props(token, es, mark_unverified=True))

    await layouts.confirm_properties(
        "confirm_bch_token",
        "CashToken",
        props,
        br_code=ButtonRequestType.ConfirmOutput,
    )


async def confirm_output(
    output: TxOutput,
    coin: CoinInfo,
    amount_unit: AmountUnit,
    output_index: int,
    chunkify: bool,
    address_n: Bip32Path | None,
) -> None:
    from trezor.enums import OutputScriptType

    if output.script_type == OutputScriptType.PAYTOOPRETURN:
        data = output.op_return_data
        assert data is not None
        # generic OP_RETURN
        await layouts.confirm_blob(
            "op_return",
            "OP_RETURN",
            data,
            br_code=ButtonRequestType.ConfirmOutput,
        )
        return

    assert output.address is not None
    bch_token = getattr(output, "bch_token", None)
    if bch_token is not None and not addresses.cashaddr_is_token_aware(
        output.address, coin
    ):
        await warn_bch_token_non_token_aware_address(output.address, coin)

    address_short = addresses.address_short(coin, output.address)
    if output.payment_req_index is not None:
        title = TR.bitcoin__title_confirm_details
    else:
        title = None

    address_label = None
    if output.address_n and not output.multisig:
        from trezor import utils

        # Showing the account string only for layout Caesar (TS3)
        # TODO expose layout_type so that we can check for it, instead of listing
        # all models that use the layout?
        show_account_str = utils.UI_LAYOUT == "CAESAR"
        script_type = CHANGE_OUTPUT_TO_INPUT_SCRIPT_TYPES[output.script_type]
        address_label = address_n_to_name(
            coin,
            output.address_n,
            script_type,
            show_account_str=show_account_str,
        ) or address_n_to_str(output.address_n)

    await layouts.confirm_output(
        address_short,
        format_coin_amount(output.amount, coin, amount_unit),
        title=title,
        address_label=address_label,
        output_index=output_index,
        chunkify=chunkify,
        source_account=account_label(coin, address_n),
        source_account_path=address_n_to_str(address_n) if address_n else None,
    )

    if bch_token is not None:
        await confirm_bch_token_output(output)


async def confirm_decred_sstx_submission(
    output: TxOutput, coin: CoinInfo, amount_unit: AmountUnit
) -> None:
    assert output.address is not None
    address_short = addresses.address_short(coin, output.address)
    amount = format_coin_amount(output.amount, coin, amount_unit)

    await layouts.confirm_value(
        TR.bitcoin__title_purchase_ticket,
        amount,
        TR.bitcoin__ticket_amount,
        "confirm_decred_sstx_submission",
        ButtonRequestType.ConfirmOutput,
        verb=TR.buttons__confirm,
    )

    await layouts.confirm_value(
        TR.bitcoin__title_purchase_ticket,
        address_short,
        TR.bitcoin__voting_rights,
        "confirm_decred_sstx_submission",
        ButtonRequestType.ConfirmOutput,
        verb=TR.buttons__purchase,
    )


def show_payment_request_details(
    provider_address: str,
    payment_request: PaymentRequest,
    coin: CoinInfo,
    amount_unit: AmountUnit,
    address_n: Bip32Path | None,
) -> Awaitable[None]:
    from trezor import wire
    from trezor.ui.layouts.slip24 import Refund, Trade

    from apps.common.payment_request import parse_amount

    total_amount = format_coin_amount(parse_amount(payment_request), coin, amount_unit)

    texts = []
    refunds = []
    trades = []
    for memo in payment_request.memos:
        if memo.text_memo is not None:
            texts.append((None, memo.text_memo.text))
        elif memo.text_details_memo is not None:
            texts.append((memo.text_details_memo.title, memo.text_details_memo.text))
        elif memo.refund_memo:
            refund_address_n = memo.refund_memo.address_n
            refund_account = account_label(coin, refund_address_n)
            refund_account_path = (
                address_n_to_str(refund_address_n) if refund_address_n else None
            )
            refunds.append(
                Refund(memo.refund_memo.address, refund_account, refund_account_path)
            )
        elif memo.coin_purchase_memo:
            coin_purchase_address_n = memo.coin_purchase_memo.address_n
            coin_purchase_account = account_label(coin, coin_purchase_address_n)
            coin_purchase_account_path = (
                address_n_to_str(coin_purchase_address_n)
                if coin_purchase_address_n
                else None
            )
            trades.append(
                Trade(
                    f"-\u00a0{total_amount}",
                    f"+\u00a0{memo.coin_purchase_memo.amount}",
                    memo.coin_purchase_memo.address,
                    coin_purchase_account,
                    coin_purchase_account_path,
                )
            )
        else:
            raise wire.DataError("Unrecognized memo type in payment request memo.")

    account = account_label(coin, address_n)
    account_path = address_n_to_str(address_n) if address_n else None
    account_items: list[StrPropertyType] = []
    if account:
        account_items.append((TR.words__account, account, True))
    if account_path:
        account_items.append((TR.address_details__derivation_path, account_path, True))

    return layouts.confirm_payment_request(
        payment_request.recipient_name,
        provider_address,
        texts,
        refunds,
        trades,
        account_items,
        None,
        None,
    )


def confirm_replacement(title: str, txid: AnyBytes) -> Awaitable[None]:
    return layouts.confirm_replacement(
        title,
        txid.hex(),
    )


def confirm_modify_output(
    txo: TxOutput,
    orig_txo: TxOutput,
    coin: CoinInfo,
    amount_unit: AmountUnit,
) -> Awaitable[None]:
    assert txo.address is not None
    address_short = addresses.address_short(coin, txo.address)
    amount_change = txo.amount - orig_txo.amount
    return layouts.confirm_modify_output(
        address_short,
        amount_change,
        format_coin_amount(abs(amount_change), coin, amount_unit),
        format_coin_amount(txo.amount, coin, amount_unit),
    )


def confirm_modify_fee(
    title: str,
    user_fee_change: int,
    total_fee_new: int,
    fee_rate: float,
    coin: CoinInfo,
    amount_unit: AmountUnit,
) -> Awaitable[None]:
    return layouts.confirm_modify_fee(
        title,
        user_fee_change,
        format_coin_amount(abs(user_fee_change), coin, amount_unit),
        format_coin_amount(total_fee_new, coin, amount_unit),
        fee_rate_amount=format_fee_rate(fee_rate, coin) if fee_rate >= 0 else None,
    )


def confirm_joint_total(
    spending: int, total: int, coin: CoinInfo, amount_unit: AmountUnit
) -> Awaitable[None]:
    return layouts.confirm_joint_total(
        spending_amount=format_coin_amount(spending, coin, amount_unit),
        total_amount=format_coin_amount(total, coin, amount_unit),
    )


def confirm_total(
    spending: int,
    fee: int,
    fee_rate: float,
    coin: CoinInfo,
    amount_unit: AmountUnit,
    address_n: Bip32Path | None,
) -> Awaitable[Any]:
    account = account_label(coin, address_n)
    account_path = address_n_to_str(address_n) if address_n else None
    account_items: list[StrPropertyType] = [(TR.words__account, account, None)]
    if account_path and account_path != account:
        account_items.append((TR.address_details__derivation_path, account_path, None))

    return layouts.confirm_total(
        format_coin_amount(spending, coin, amount_unit),
        format_coin_amount(fee, coin, amount_unit),
        account_items=account_items,
        fee_items=(
            [(TR.confirm_total__fee_rate, format_fee_rate(fee_rate, coin), None)]
            if fee_rate >= 0
            else None
        ),
    )


def confirm_feeoverthreshold(
    fee: int, coin: CoinInfo, amount_unit: AmountUnit
) -> Awaitable[None]:
    fee_amount = format_coin_amount(fee, coin, amount_unit)
    return layouts.show_warning(
        "fee_over_threshold",
        TR.bitcoin__unusually_high_fee,
        fee_amount,
        br_code=ButtonRequestType.FeeOverThreshold,
    )


def confirm_change_count_over_threshold(change_count: int) -> Awaitable[None]:
    return layouts.show_warning(
        "change_count_over_threshold",
        TR.bitcoin__lot_of_change_outputs,
        f"{str(change_count)} {TR.words__outputs}",
        br_code=ButtonRequestType.SignTx,
    )


def confirm_unverified_external_input() -> Awaitable[None]:
    return layouts.show_warning(
        "unverified_external_input",
        TR.bitcoin__unverified_external_inputs,
        TR.words__continue_anyway_question,
        button=TR.buttons__continue,
        br_code=ButtonRequestType.SignTx,
    )


def confirm_multiple_accounts() -> Awaitable[None]:
    return layouts.confirm_multiple_accounts_warning()


def confirm_nondefault_locktime(
    lock_time: int, lock_time_disabled: bool
) -> Awaitable[None]:
    from trezor.strings import format_timestamp

    if lock_time_disabled:
        return layouts.lock_time_disabled_warning()
    else:
        if lock_time < _LOCKTIME_TIMESTAMP_MIN_VALUE:
            text = TR.bitcoin__locktime_set_to_blockheight
            value = str(lock_time)
            is_data = True
        else:
            text = TR.bitcoin__locktime_set_to
            value = format_timestamp(lock_time)
            is_data = False
        return layouts.confirm_value(
            TR.bitcoin__confirm_locktime,
            value,
            text,
            "nondefault_locktime",
            is_data=is_data,
            br_code=ButtonRequestType.SignTx,
            verb=TR.buttons__confirm,
        )


def confirm_foreign_address(address_n: list) -> Awaitable[None]:
    from apps.common import paths

    return paths.show_path_warning(address_n)
