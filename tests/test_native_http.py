import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from intent_gateway.http import HTTPBackendAdapter, HTTPRoute, HTTPRouteRecognizer, NativeHTTPAgent, pack_response, unpack_response, request_target
from intent_gateway.native_modbus import AgentSequence
from intent_gateway.protocol import OperationEnvelope, ProtocolObservation, identifier_hash, sha256_hex
from intent_gateway.gateway import Gateway
from intent_gateway.intent import DeclaredIntentRecognizer


def envelope(method='POST', path='/api/stock/add/', body=None):
    return OperationEnvelope(identifier_hash('device-alpha'), 1, 1, 'http', 'stock-write', path, method,
                             {'headers': [['Authorization', 'Token test-secret']],
                              'body_base64': base64.b64encode(json.dumps(body or {'items': []}).encode()).decode()})


def test_http_observation_excludes_transport_credentials_and_declared_labels():
    obs = ProtocolObservation.from_envelope(envelope(body={'intent': 'SERVICE_ACCESS', 'quantity': 3}))
    assert obs.payload_fields == ('quantity',)
    assert obs.payload_values == ('3',)
    routes = [HTTPRoute('POST', '/api/stock/add/', 'stock-write', 'COMMAND_EXECUTION')]
    assert HTTPRouteRecognizer(routes).assess(obs).label == 'COMMAND_EXECUTION'
    assert Gateway._is_high_risk(envelope(), DeclaredIntentRecognizer('SERVICE_ACCESS').assess(obs))


@pytest.mark.parametrize('path', ['https://example.org/', '//example.org/', '/a/../b', '/api/%73tock/', '/a\\b', '/a#b'])
def test_http_rejects_alternate_origins_and_route_aliases(path):
    with pytest.raises(ValueError):
        request_target(path)


def test_http_receipt_bytes_bind_status_headers_body_and_preserve_duplicate_headers():
    raw = pack_response(422, 'Unprocessable Entity', [('Set-Cookie', 'a=1'), ('Set-Cookie', 'b=2')], b'error')
    status, _, headers, body = unpack_response(raw)
    assert (status, headers, body) == (422, [['Set-Cookie', 'a=1'], ['Set-Cookie', 'b=2']], b'error')
    altered = pack_response(200, 'OK', headers, body)
    assert sha256_hex(raw) != sha256_hex(altered)


def test_http_native_return_denial_and_fresh_operation_keys(tmp_path):
    sent = []
    def send(env, declared):
        sent.append((env, declared))
        allowed = len(sent) == 1
        return {'ok': True, 'result': {'allowed': allowed, 'policy_allowed': len(sent) != 2, 'executed': allowed,
            'backend_response_hex': pack_response(201, 'Created', [('Content-Type', 'application/json')], b'{"quantity":7}').hex()}}
    seq = AgentSequence(tmp_path/'sequence.sqlite')
    server = NativeHTTPAgent(('127.0.0.1', 0), send, seq,
        [HTTPRoute('POST', '/api/stock/add/', 'stock-write', 'COMMAND_EXECUTION')])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{server.server_port}/api/stock/add/'
    try:
        one = requests.post(url, json={'quantity': 2}, timeout=5)
        two = requests.post(url, json={'quantity': 2}, timeout=5)
        unavailable = requests.post(url, json={'quantity': 2}, timeout=5)
        denied = requests.post(url.replace('add', 'unknown'), json={}, timeout=5)
        assert (one.status_code, two.status_code, denied.status_code) == (201, 403, 403)
        assert unavailable.status_code == 503
        assert one.json() == {'quantity': 7}
        assert sent[0][0].operation_key() != sent[1][0].operation_key()
        assert len(sent) == 3
    finally:
        server.shutdown()
        server.server_close()
        seq.close()


def test_http_backend_does_not_follow_redirect_or_retry_and_preserves_auth():
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_POST(self):
            seen.append((self.path, self.headers.get('Authorization'), self.headers.get('X-Intent-Fep')))
            self.send_response(307)
            self.send_header('Location', 'http://127.0.0.1:1/never')
            self.end_headers()
            self.wfile.write(b'redirect')
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = HTTPBackendAdapter(f'http://127.0.0.1:{server.server_port}').execute(envelope())
        assert result.status == 'SUCCESS'
        assert unpack_response(result.response)[0] == 307
        assert seen == [('/api/stock/add/', 'Token test-secret', None)]
    finally:
        server.shutdown()
        server.server_close()
