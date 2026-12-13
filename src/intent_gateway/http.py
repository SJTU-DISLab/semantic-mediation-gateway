"""Bounded HTTP/1.1 ingress and a fixed-origin execution adapter.

The listener is a trusted local agent, not an identity provider. Application
credentials are forwarded unchanged; its configured mTLS identity authenticates
the agent to the gateway. Every native request obtains a fresh durable key.
Only retries of that *same envelope* can recover an existing execution receipt.
"""
from __future__ import annotations

import base64
import http.client
import json
import re
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Mapping, Any
from urllib.parse import urlsplit

from .backends import BackendError, BackendResult
from .native_modbus import AgentSequence
from .protocol import IntentAssessment, OperationEnvelope, ProtocolObservation, canonical_json, identifier_hash, sha256_hex


HOP_HEADERS = frozenset({'connection', 'keep-alive', 'proxy-authenticate',
                         'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade'})
INTERNAL_HEADERS = frozenset({'x-intent-declaration', 'x-intent-fep'})
MAX_BODY = 262144  # Encoded envelopes must fit the existing 1 MiB mTLS frame.


def end_to_end_headers(headers, *, request=False):
    pairs = [(str(k), str(v)) for k, v in headers]
    connection = {v.strip().lower() for k, value in pairs if k.lower() == 'connection' for v in value.split(',')}
    excluded = HOP_HEADERS | connection | {'content-length'}
    if request:
        excluded |= INTERNAL_HEADERS
    return [(k, v) for k, v in pairs if k.lower() not in excluded]


def request_target(target: str) -> tuple[str, str]:
    value = urlsplit(target)
    # No alternate origin, fragments, encoded route aliases or path traversal.
    if (not target.startswith('/') or target.startswith('//') or value.scheme or value.netloc
            or value.fragment or '%' in value.path or '\\' in value.path
            or any(p in {'.', '..'} for p in value.path.split('/'))):
        raise ValueError('unsupported HTTP request target')
    return value.path, value.query


@dataclass(frozen=True)
class HTTPRoute:
    method: str
    path_pattern: str
    service: str
    intent: str
    resource_scope: str = ''

    def matches(self, method, path):
        return method.upper() == self.method.upper() and re.fullmatch(self.path_pattern, path) is not None


class HTTPRouteRecognizer:
    """Operator-supplied routes evaluated on observable method and path only."""
    def __init__(self, routes):
        self.routes = tuple(routes)
        self.version = 'http-routes-' + sha256_hex(canonical_json(self.routes))[2:18]

    def assess(self, observation: ProtocolObservation) -> IntentAssessment:
        labels = sorted({r.intent for r in self.routes
                         if observation.protocol.lower() in {'http', 'https'}
                         and r.matches(observation.function, observation.resource)})
        return IntentAssessment(tuple(labels), {label: 1.0 for label in labels},
                                0.0 if labels else 1.0, self.version, 'deterministic', 'http-method-path')


def pack_response(status, reason, headers, body):
    return canonical_json({'status': int(status), 'reason': str(reason),
                           'headers': end_to_end_headers(headers),
                           'body_base64': base64.b64encode(body).decode('ascii')}).encode()


def unpack_response(raw):
    value = json.loads(raw)
    return int(value['status']), str(value['reason']), value['headers'], base64.b64decode(value['body_base64'], validate=True)


class HTTPBackendAdapter:
    """One request to a configured origin; redirects and transport retries are off.

    SUCCESS means a complete HTTP exchange, including an application 4xx/5xx.
    The application status remains in the receipt-bound response. A connection
    failure is uncertain, since the business transaction may already have run.
    """
    def __init__(self, origin: str, *, timeout_s=30, extra_headers: Callable | None = None, max_response_bytes=MAX_BODY):
        parsed = urlsplit(origin)
        if parsed.scheme not in {'http', 'https'} or not parsed.hostname or parsed.path not in {'', '/'} or parsed.query or parsed.fragment or parsed.username:
            raise ValueError('HTTP backend requires a fixed origin without path or credentials')
        self.origin = parsed
        self.timeout_s = timeout_s
        self.extra_headers = extra_headers
        self.max_response_bytes = max_response_bytes

    def execute(self, envelope: OperationEnvelope) -> BackendResult:
        path, _ = request_target(str(envelope.payload.get('path', envelope.resource_scope)))
        query = str(envelope.payload.get('query', ''))
        if any(c in query for c in '\r\n#'):
            raise BackendError('invalid HTTP query')
        target = path + ('?' + query if query else '')
        method = envelope.function.upper()
        if method not in {'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'}:
            raise BackendError('unsupported HTTP method')
        body = base64.b64decode(envelope.payload.get('body_base64', ''), validate=True)
        if len(body) > MAX_BODY:
            raise BackendError('HTTP request body too large')
        headers = end_to_end_headers(envelope.payload.get('headers', []), request=True)
        if self.extra_headers:
            headers.extend(self.extra_headers(method, target, body, headers))
        cls = http.client.HTTPSConnection if self.origin.scheme == 'https' else http.client.HTTPConnection
        connection = cls(self.origin.hostname, self.origin.port, timeout=self.timeout_s)
        try:
            connection.putrequest(method, target, skip_host=any(k.lower() == 'host' for k, _ in headers), skip_accept_encoding=True)
            for key, value in headers:
                connection.putheader(key, value)
            connection.putheader('Content-Length', str(len(body)))
            connection.putheader('Connection', 'close')
            connection.endheaders(body)
            response = connection.getresponse()
            data = response.read(self.max_response_bytes + 1)
            if len(data) > self.max_response_bytes:
                raise BackendError('HTTP response exceeds durable response limit')
            return BackendResult('SUCCESS', pack_response(response.status, response.reason, response.getheaders(), data),
                                 {'adapter': 'http', 'http_status': response.status})
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise BackendError('HTTP exchange failed; execution may be uncertain') from exc
        finally:
            connection.close()


class NativeHTTPAgent(ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, address, send: Callable, sequence: AgentSequence, routes, *,
                 principal='device-alpha', explicit=False, passthrough: HTTPBackendAdapter | None = None,
                 passthrough_mutations=(), on_event: Callable | None = None):
        self.send = send
        self.sequence = sequence
        self.routes = tuple(routes)
        self.principal = principal
        self.explicit = explicit
        self.passthrough = passthrough
        self.passthrough_mutations = tuple(passthrough_mutations)
        self.on_event = on_event
        super().__init__(address, _HTTPHandler)


class _HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass  # Never log credentials, cookies, or query strings.

    def _handle(self):
        self.close_connection = True
        self.connection.settimeout(180)
        server = self.server
        try:
            if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) > 1:
                raise ValueError('chunked or ambiguous request framing is unsupported')
            length = int(self.headers.get('Content-Length', '0'))
            if length < 0 or length > MAX_BODY:
                raise ValueError('HTTP request body too large')
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError('incomplete HTTP request body')
            path, query = request_target(self.path)
            routes = [r for r in server.routes if r.matches(self.command, path)]
            if len(routes) > 1:
                raise ValueError('ambiguous HTTP route')
            route = routes[0] if routes else None
            # Unmapped mutations fail closed. UI/static GETs may use a separate,
            # explicit passthrough; they are outside the evaluated stock routes.
            pass_allowed = self.command in {'GET', 'HEAD', 'OPTIONS'} or any(re.fullmatch(p, path) for p in server.passthrough_mutations)
            if route is None and (server.passthrough is None or not pass_allowed):
                self._reply(403, 'Forbidden', [('Content-Type', 'application/json')], b'{"detail":"unmapped operation"}')
                return
            epoch, counter = server.sequence.next()
            envelope = OperationEnvelope(identifier_hash(server.principal), epoch, counter, 'http',
                route.service if route else 'http-unprotected-read', route.resource_scope or path if route else path, self.command,
                {'path': path, 'query': query, 'headers': end_to_end_headers(self.headers.items(), request=True),
                 'body_base64': base64.b64encode(body).decode('ascii')}, f'http-{epoch}-{counter}')
            if route is None:
                raw = server.passthrough.execute(envelope).response
            else:
                declared = self.headers.get('X-Intent-Declaration') if server.explicit else None
                if server.explicit and not declared:
                    raise ValueError('explicit SDK declaration is required')
                response = server.send(envelope, declared)
                if not response.get('ok'):
                    raise ValueError('gateway rejected ingress')
                result = response['result']
                if server.on_event:
                    server.on_event({'method': self.command, 'path': path,
                                     'body_sha256': sha256_hex(body), **result})
                if not result.get('policy_allowed', result['allowed']):
                    self._reply(403, 'Forbidden', [('Content-Type', 'application/json')], b'{"detail":"gateway policy denied"}')
                    return
                if not result['allowed'] or not result.get('executed') or result.get('backend_response_hex') is None:
                    self._reply(503, 'Service Unavailable', [('Content-Type', 'application/json')], b'{"detail":"execution unavailable or uncertain; do not retry as a new operation"}')
                    return
                raw = bytes.fromhex(result['backend_response_hex'])
            self._reply(*unpack_response(raw))
        except (ValueError, KeyError, TypeError):
            self._reply(400, 'Bad Request', [('Content-Type', 'application/json')], b'{"detail":"invalid gateway request"}')
        except Exception:
            self._reply(503, 'Service Unavailable', [('Content-Type', 'application/json')], b'{"detail":"transport unavailable or uncertain"}')

    def _reply(self, status, reason, headers, body):
        try:
            self.send_response_only(status, reason)
            for key, value in end_to_end_headers(headers):
                self.send_header(key, value)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)
        except OSError:
            # A caller disconnect is not permission to resend a business POST.
            self.close_connection = True

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _handle
