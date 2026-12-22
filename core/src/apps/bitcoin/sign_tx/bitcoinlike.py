from typing import TYPE_CHECKING

from .. import writers
from . import helpers
from .bitcoin import Bitcoin

if TYPE_CHECKING:
    from buffer_types import AnyBytes
    from collections.abc import Sequence

    from trezor.messages import PrevOutput, PrevTx, SignTx, TxInput, TxOutput

    from apps.common.coininfo import CoinInfo
    from apps.common.keychain import Keychain

    from . import approvers
    from .tx_info import OriginalTxInfo, TxInfo


class Bitcoinlike(Bitcoin):
    def __init__(
        self,
        tx: SignTx,
        keychain: Keychain,
        coin: CoinInfo,
        approver: approvers.Approver | None,
    ) -> None:
        super().__init__(tx, keychain, coin, approver)
        self._prev_tokens: dict[tuple[bytes, int], bytes] = {}
        self._cur_prev_token: bytes = b""

    def _supports_bch_tokens(self) -> bool:
        return self.coin.cashaddr_prefix is not None and self.coin.force_bip143

    def _ensure_bch_token_allowed(self, token: object | None) -> None:
        from trezor import wire

        if token is not None and not self._supports_bch_tokens():
            raise wire.DataError("CashTokens not supported on this coin")

    def check_prevtx_output(self, txo_bin: PrevOutput) -> None:
        token = getattr(txo_bin, "bch_token", None)
        self._ensure_bch_token_allowed(token)
        self._cur_prev_token = writers.bch_token_prefix_bytes(token)

    async def get_prevtx_output(
        self, prev_hash: AnyBytes, prev_index: int
    ) -> tuple[int, AnyBytes]:
        self._cur_prev_token = b""
        amount, script_pubkey = await super().get_prevtx_output(prev_hash, prev_index)
        self._prev_tokens[(bytes(prev_hash), prev_index)] = self._cur_prev_token
        return amount, script_pubkey

    async def approve_output(
        self,
        txo: TxOutput,
        script_pubkey: AnyBytes,
        orig_txo: TxOutput | None,
    ) -> None:
        from trezor import wire
        from trezor.enums import OutputScriptType

        token = getattr(txo, "bch_token", None)
        self._ensure_bch_token_allowed(token)
        if token is not None:
            if txo.script_type == OutputScriptType.PAYTOOPRETURN:
                raise wire.DataError("CashTokens not allowed on OP_RETURN outputs")
            writers.bch_token_prefix_bytes(token)
        await super().approve_output(txo, script_pubkey, orig_txo)

    def output_derive_script(self, txo: TxOutput) -> AnyBytes:
        script_pubkey = super().output_derive_script(txo)
        if (
            txo.address_n
            and txo.address is not None
            and getattr(txo, "bch_token", None) is not None
            and self._supports_bch_tokens()
            and self.coin.cashaddr_prefix is not None
        ):
            from trezor.crypto import cashaddr

            prefix, _, addr = txo.address.partition(":")
            if prefix == self.coin.cashaddr_prefix and addr and ":" not in addr:
                version, payload = cashaddr.decode(prefix, addr)
                if version == cashaddr.ADDRESS_TYPE_P2KH:
                    txo.address = cashaddr.encode(
                        prefix, cashaddr.ADDRESS_TYPE_P2KH_TOKENS, payload
                    )
                elif version == cashaddr.ADDRESS_TYPE_P2SH:
                    txo.address = cashaddr.encode(
                        prefix, cashaddr.ADDRESS_TYPE_P2SH_TOKENS, payload
                    )
        return script_pubkey

    async def sign_nonsegwit_bip143_input(self, i_sign: int) -> None:
        from trezor import wire

        from .. import multisig
        from ..common import NONSEGWIT_INPUT_SCRIPT_TYPES

        txi = await helpers.request_tx_input(self.tx_req, i_sign, self.coin)
        self.tx_info.check_input(txi)
        self.approver.check_internal_input(txi)

        if txi.script_type not in NONSEGWIT_INPUT_SCRIPT_TYPES:
            raise wire.ProcessError("Transaction has changed during signing")

        token = getattr(txi, "bch_token", None)
        self._ensure_bch_token_allowed(token)
        actual_token = writers.bch_token_prefix_bytes(token)
        expected_token = self._prev_tokens.get((bytes(txi.prev_hash), txi.prev_index))
        if expected_token is not None and actual_token != expected_token:
            raise wire.DataError("Input does not match token data")

        public_key, signature = self.sign_bip143_input(i_sign, txi)

        # if multisig, do a sanity check to ensure we are signing with a key that is included in the multisig
        if txi.multisig:
            multisig.multisig_pubkey_index(txi.multisig, public_key)

        # serialize input with correct signature
        if self.serialize:
            self.write_tx_input_derived(self.serialized_tx, txi, public_key, signature)
        self.set_serialized_signature(i_sign, signature)

    async def sign_nonsegwit_input(self, i_sign: int) -> None:
        if self.coin.force_bip143:
            await self.sign_nonsegwit_bip143_input(i_sign)
        else:
            await super().sign_nonsegwit_input(i_sign)

    async def get_tx_digest(
        self,
        i: int,
        txi: TxInput,
        tx_info: TxInfo | OriginalTxInfo,
        public_keys: Sequence[bytes | memoryview],
        threshold: int,
        script_pubkey: bytes,
    ) -> bytes:
        if self.coin.force_bip143:
            return tx_info.sig_hasher.hash143(
                txi,
                public_keys,
                threshold,
                tx_info.tx,
                self.coin,
                self.get_hash_type(txi),
            )
        else:
            return await super().get_tx_digest(
                i, txi, tx_info, public_keys, threshold, script_pubkey
            )

    def get_hash_type(self, txi: TxInput) -> int:
        from trezor import wire

        from ..common import SigHashType

        req_sighash = getattr(txi, "bch_sighash_type", None)
        if req_sighash is not None:
            if self.coin.fork_id is None or not self._supports_bch_tokens():
                raise wire.DataError("Custom BCH sighash not supported on this coin")
            if req_sighash not in (
                SigHashType.SIGHASH_ALL_FORKID,
                SigHashType.SIGHASH_ALL_UTXOS_FORKID,
            ):
                raise wire.DataError("Unsupported BCH sighash type")
            return (self.coin.fork_id << 8) | req_sighash

        hashtype = super().get_hash_type(txi)
        if self.coin.fork_id is not None:
            hashtype |= (self.coin.fork_id << 8) | SigHashType.SIGHASH_FORKID
        return hashtype

    def write_tx_header(
        self,
        w: writers.Writer,
        tx: SignTx | PrevTx,
        witness_marker: bool,
    ) -> None:
        from apps.common.writers import write_compact_size

        writers.write_uint32(w, tx.version)  # nVersion
        if self.coin.timestamp:
            assert tx.timestamp is not None  # checked in sanitize_*
            writers.write_uint32(w, tx.timestamp)
        if witness_marker:
            write_compact_size(w, 0x00)  # segwit witness marker
            write_compact_size(w, 0x01)  # segwit witness flag

    async def write_prev_tx_footer(
        self, w: writers.Writer, tx: PrevTx, prev_hash: bytes
    ) -> None:
        await super().write_prev_tx_footer(w, tx, prev_hash)

        if self.coin.extra_data:
            offset = 0
            while offset < tx.extra_data_len:
                size = min(1024, tx.extra_data_len - offset)
                data = await helpers.request_tx_extra_data(
                    self.tx_req, offset, size, prev_hash
                )
                writers.write_bytes_unchecked(w, data)
                offset += len(data)
