"""Build and upload the pinned, local OpenPLC example; credentials stay in tmp/."""
from __future__ import annotations
import json
import secrets
import subprocess
import time
import zipfile
from pathlib import Path
import requests
import urllib3

ROOT = Path(__file__).resolve().parents[1]


def main():
    subprocess.run(['node', 'experiments/opensource/compile_program.mjs', str(ROOT)], cwd=ROOT, check=True)
    source = ROOT / 'tmp/opensource-program'
    archive = ROOT / 'tmp/opensource-program.zip'
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as output:
        for path in sorted(source.rglob('*')):
            if path.is_file():
                output.write(path, path.relative_to(source).as_posix())
    # Only the dedicated loopback development container has a self-signed cert.
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    base = 'https://127.0.0.1:18443/api/'
    session = requests.Session()
    session.trust_env = False
    session.verify = False
    credentials = ROOT / 'tmp/openplc-local-credentials.json'
    if not credentials.exists():
        account = {'username':'local-experiment', 'password':secrets.token_urlsafe(28), 'role':'admin'}
        response = session.post(base+'create-user', json=account, timeout=30)
        response.raise_for_status()
        credentials.write_text(json.dumps(account), encoding='utf8')
    account = json.loads(credentials.read_text(encoding='utf8'))
    response = session.post(base+'login', json=account, timeout=30)
    response.raise_for_status()
    token = response.json().get('access_token') or response.json().get('token')
    if not token:
        raise RuntimeError('login returned no access token')
    session.headers['Authorization'] = 'Bearer '+token
    with archive.open('rb') as stream:
        response = session.post(base+'upload-file', files={'file':('program.zip',stream,'application/zip')}, timeout=60)
    response.raise_for_status()
    print(json.dumps({'upload':response.json()}), flush=True)
    final = None
    for _ in range(240):
        response = session.get(base+'compilation-status', timeout=15)
        response.raise_for_status()
        final = response.json()
        status = str(final.get('status','')).lower()
        if status in {'success','completed','failed','error'}:
            break
        time.sleep(1)
    (ROOT/'tmp/openplc-compilation.json').write_text(json.dumps(final,indent=2),encoding='utf8')
    print(json.dumps(final), flush=True)
    if str(final.get('status','')).lower() not in {'success','completed'}:
        raise RuntimeError('OpenPLC compilation did not succeed')
    response = session.get(base+'start-plc', timeout=45)
    response.raise_for_status()
    print(json.dumps({'start':response.json()}), flush=True)


if __name__ == '__main__':
    main()
