from __future__ import annotations

import asyncio
import json
import ssl
import struct
from datetime import timezone
from typing import Any, Awaitable, Callable, Mapping

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from .crypto import EthereumSigner
from .protocol import AuthenticatedContext, OperationEnvelope, canonical_json, identifier_hash


IngressHandler = Callable[
    ...,
    Mapping[str, Any] | Awaitable[Mapping[str, Any]],
]


class IngressError(RuntimeError):
    pass


def create_server_ssl_context(ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_file, key_file)
    context.load_verify_locations(cafile=ca_file)
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def create_client_ssl_context(ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert_file, key_file)
    context.check_hostname = False  # Local prototype certificates are identity, not DNS, scoped.
    return context


class MTLSIngress:
    """Minimal length-prefixed JSON ingress authenticated by a client certificate."""

    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        context_signer: EthereumSigner,
        handler: IngressHandler,
        *,
        max_message_bytes: int = 1_048_576,
        accept_declared_intent: bool = False,
        require_declared_intent: bool = True,
    ):
        if ssl_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("mTLS ingress requires CERT_REQUIRED")
        self.ssl_context = ssl_context
        self.context_signer = context_signer
        self.handler = handler
        self.max_message_bytes = int(max_message_bytes)
        self.accept_declared_intent = accept_declared_intent
        self.require_declared_intent = require_declared_intent
        self.server: asyncio.AbstractServer | None = None

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> asyncio.AbstractServer:
        self.server = await asyncio.start_server(self._handle, host, port, ssl=self.ssl_context)
        return self.server

    async def close(self) -> None:
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            if ssl_object is None:
                raise IngressError("TLS channel is required")
            certificate_der = ssl_object.getpeercert(binary_form=True)
            if not certificate_der:
                raise IngressError("peer certificate is required")
            context = self._authenticated_context(certificate_der)
            request = await self._read_json(reader)
            envelope_data = dict(request.get("envelope", {}))
            claimed_principal = str(request.get("principal", "")).strip()
            if claimed_principal and claimed_principal.lower() != context.principal.lower():
                raise IngressError("payload identity conflicts with the mTLS certificate")
            expected_hash = identifier_hash(context.principal)
            supplied_hash = str(envelope_data.get("principal_hash", expected_hash))
            if supplied_hash.lower() != expected_hash.lower():
                raise IngressError("envelope principal hash conflicts with the mTLS certificate")
            envelope_data["principal_hash"] = expected_hash
            envelope = OperationEnvelope.from_dict(envelope_data)
            if self.accept_declared_intent:
                declared = request.get("declared_intent")
                if (declared is not None and (not isinstance(declared, str) or not declared)) or (declared is None and self.require_declared_intent):
                    raise IngressError("explicit ingress requires declared_intent")
                result = self.handler(context, envelope, declared)
            else:
                result = self.handler(context, envelope)
            if asyncio.iscoroutine(result):
                result = await result
            response = {"ok": True, "result": result}
        except (IngressError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            response = {"ok": False, "error": str(exc)}
        try:
            await self._write_json(writer, response)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass

    def _authenticated_context(self, certificate_der: bytes) -> AuthenticatedContext:
        certificate = x509.load_der_x509_certificate(certificate_der)
        names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not names or not names[0].value.strip():
            raise IngressError("peer certificate has no common-name principal")
        issuers = certificate.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        issuer = issuers[0].value if issuers else certificate.issuer.rfc4514_string()
        if hasattr(certificate, "not_valid_before_utc"):
            not_before = certificate.not_valid_before_utc
            not_after = certificate.not_valid_after_utc
        else:  # pragma: no cover - compatibility with old cryptography releases.
            not_before = certificate.not_valid_before.replace(tzinfo=timezone.utc)
            not_after = certificate.not_valid_after.replace(tzinfo=timezone.utc)
        context = AuthenticatedContext(
            principal=names[0].value,
            certificate_fingerprint="0x" + certificate.fingerprint(hashes.SHA256()).hex(),
            channel="mtls",
            issuer=issuer,
            not_before=not_before.timestamp(),
            not_after=not_after.timestamp(),
        )
        return context.with_signature(self.context_signer.sign_payload(context))

    async def _read_json(self, reader: asyncio.StreamReader) -> dict[str, Any]:
        length = struct.unpack(">I", await reader.readexactly(4))[0]
        if length <= 0 or length > self.max_message_bytes:
            raise IngressError("invalid ingress message length")
        value = json.loads((await reader.readexactly(length)).decode("utf-8"))
        if not isinstance(value, dict):
            raise IngressError("ingress message must be a JSON object")
        return value

    @staticmethod
    async def _write_json(writer: asyncio.StreamWriter, value: Mapping[str, Any]) -> None:
        encoded = canonical_json(value).encode("utf-8")
        writer.write(struct.pack(">I", len(encoded)) + encoded)
        await writer.drain()


class DeviceAgentClient:
    def __init__(
        self,
        host: str,
        port: int,
        ssl_context: ssl.SSLContext,
        principal: str,
        *,
        max_message_bytes: int = 1_048_576,
    ):
        self.host = host
        self.port = int(port)
        self.ssl_context = ssl_context
        self.principal = principal
        self.max_message_bytes = int(max_message_bytes)

    async def send(self, envelope: OperationEnvelope, *, claimed_principal: str | None = None,
                   declared_intent: str | None = None) -> dict[str, Any]:
        reader, writer = await asyncio.open_connection(self.host, self.port, ssl=self.ssl_context, server_hostname=None)
        request = {
            "principal": self.principal if claimed_principal is None else claimed_principal,
            "envelope": envelope.to_dict(),
        }
        if declared_intent is not None:
            request["declared_intent"] = declared_intent
        encoded = canonical_json(request).encode("utf-8")
        if len(encoded) > self.max_message_bytes:
            raise IngressError("device-agent message is too large")
        writer.write(struct.pack(">I", len(encoded)) + encoded)
        await writer.drain()
        try:
            length = struct.unpack(">I", await reader.readexactly(4))[0]
            if length > self.max_message_bytes:
                raise IngressError("ingress response is too large")
            response = json.loads((await reader.readexactly(length)).decode("utf-8"))
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, ssl.SSLError):
                pass
        return response
