"""Check the dedicated local PLC without recording its admin credentials."""
import json
from pathlib import Path
import requests
import urllib3


def require_running(root: Path):
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    with requests.Session() as session:
        session.trust_env = False
        session.verify = False  # Dedicated loopback container, self-signed certificate.
        base = 'https://127.0.0.1:18443/api/'
        account = json.loads((root/'tmp/openplc-local-credentials.json').read_text(encoding='utf8'))
        login = session.post(base+'login', json=account, timeout=15)
        login.raise_for_status()
        token = login.json().get('access_token') or login.json().get('token')
        session.headers['Authorization'] = 'Bearer '+token
        response = session.get(base+'status', timeout=15)
        response.raise_for_status()
        status = response.json()
        if status.get('status') != 'STATUS:RUNNING':
            raise RuntimeError('OpenPLC is not running: '+str(status.get('status')))
        return status
