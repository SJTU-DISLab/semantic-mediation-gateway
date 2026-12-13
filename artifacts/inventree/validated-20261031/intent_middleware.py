"""Application-side Django integration for the controlled local experiment.

The FEP re-enters the same application with a short-lived, request-bound HMAC.
Only the FEP and this module possess its key. Native users still authenticate
through InvenTree; an unsigned bypass header never bypasses the gateway.
"""
import hashlib
import hmac
import json
import os
import time
import requests
from django.http import HttpResponse

OPERATIONS = {'add': 'COMMAND_EXECUTION', 'remove': 'COMMAND_EXECUTION',
              'count': 'COMMAND_EXECUTION', 'transfer': 'ASSET_TRANSFER'}


def signature(key, stamp, method, target, body, authorization, cookie):
    value = json.dumps([stamp, method, target, hashlib.sha256(body).hexdigest(),
                        authorization, cookie], separators=(',', ':')).encode()
    return hmac.new(key.encode(), value, hashlib.sha256).hexdigest()


class IntentMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response
        self.bridge = os.environ['INTENT_BRIDGE'].rstrip('/')
        self.key = os.environ['INTENT_FEP_KEY']

    def __call__(self, request):
        parts = request.path.strip('/').split('/')
        protected = request.method == 'POST' and len(parts) == 3 and parts[:2] == ['api', 'stock'] and parts[2] in OPERATIONS
        if not protected:
            return self.get_response(request)
        body = request.body
        target = request.get_full_path()
        auth = request.headers.get('Authorization', '')
        cookie = request.headers.get('Cookie', '')
        bypass = request.headers.get('X-Intent-Fep', '')
        try:
            stamp, digest = bypass.split(':', 1)
            valid = abs(time.time() - float(stamp)) < 30 and hmac.compare_digest(
                digest, signature(self.key, stamp, request.method, target, body, auth, cookie))
        except (ValueError, TypeError):
            valid = False
        if valid:
            return self.get_response(request)
        headers = {k: v for k, v in request.headers.items()
                   if k.lower() not in {'content-length', 'connection', 'transfer-encoding', 'x-intent-fep', 'x-intent-declaration'}}
        headers['X-Intent-Declaration'] = OPERATIONS[parts[2]]
        try:
            result = requests.post(self.bridge + target, data=body, headers=headers,
                                   timeout=180, allow_redirects=False)
            response = HttpResponse(result.content, status=result.status_code)
            for key, value in result.headers.items():
                if key.lower() not in {'content-length', 'connection', 'transfer-encoding', 'content-encoding'}:
                    response[key] = value
            return response
        except requests.RequestException:
            return HttpResponse('{"detail":"execution unavailable or uncertain"}', status=503, content_type='application/json')
