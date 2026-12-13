from __future__ import annotations

from typing import Any, Mapping, Protocol

from eth_account import Account
from eth_account.messages import encode_defunct

from .protocol import canonical_json


class Signable(Protocol):
    def signing_payload(self) -> Mapping[str, Any]: ...


def _payload(value: Signable | Mapping[str, Any]) -> Mapping[str, Any]:
    if hasattr(value, "signing_payload"):
        return value.signing_payload()  # type: ignore[union-attr]
    return value


class EthereumSigner:
    """Small EIP-191 signer used by gateways, the ingress, and the FEP.

    Keys are intentionally injected by callers in deployments.  A random key is
    generated only for local tests and ephemeral prototype processes.
    """

    def __init__(self, private_key: str | bytes | None = None):
        account = Account.create() if private_key is None else Account.from_key(private_key)
        self._private_key = account.key
        self.address = account.address

    @property
    def private_key_hex(self) -> str:
        return "0x" + bytes(self._private_key).hex()

    def sign_payload(self, value: Signable | Mapping[str, Any]) -> str:
        message = encode_defunct(text=canonical_json(_payload(value)))
        signed = Account.sign_message(message, private_key=self._private_key)
        rendered = signed.signature.hex()
        return rendered if rendered.startswith("0x") else "0x" + rendered

    def sign_bytes(self, value: bytes) -> str:
        """Sign raw bytes with personal_sign/EIP-191 semantics."""

        signed = Account.sign_message(encode_defunct(primitive=value), private_key=self._private_key)
        rendered = signed.signature.hex()
        return rendered if rendered.startswith("0x") else "0x" + rendered

    @staticmethod
    def recover_bytes(value: bytes, signature: str) -> str:
        return Account.recover_message(encode_defunct(primitive=value), signature=signature)

    @classmethod
    def verify_bytes(cls, value: bytes, signature: str, expected_address: str) -> bool:
        if not signature or not expected_address:
            return False
        try:
            recovered = cls.recover_bytes(value, signature)
        except (ValueError, TypeError):
            return False
        return recovered.lower() == expected_address.lower()

    @staticmethod
    def recover_payload(value: Signable | Mapping[str, Any], signature: str) -> str:
        message = encode_defunct(text=canonical_json(_payload(value)))
        return Account.recover_message(message, signature=signature)

    @classmethod
    def verify_payload(
        cls,
        value: Signable | Mapping[str, Any],
        signature: str,
        expected_address: str,
    ) -> bool:
        if not signature or not expected_address:
            return False
        try:
            recovered = cls.recover_payload(value, signature)
        except (ValueError, TypeError):
            return False
        return recovered.lower() == expected_address.lower()
