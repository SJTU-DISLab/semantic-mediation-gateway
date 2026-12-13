"""Initialize only the labeled local InvenTree experiment; secrets stay in tmp."""
import json
import subprocess
import time
from pathlib import Path
import requests

ROOT = Path(__file__).resolve().parents[1]
work = ROOT/'tmp/inventree'
work.mkdir(parents=True, exist_ok=True)
deadline = time.monotonic() + 900
while time.monotonic() < deadline:
    try:
        result = requests.get('http://127.0.0.1:18080/api/', timeout=3)
        if result.status_code == 200:
            break
    except requests.RequestException:
        pass
    time.sleep(3)
else:
    raise RuntimeError('InvenTree did not become ready')
subprocess.run(['docker', 'cp', str(ROOT/'experiments/inventree/seed.py'), 'intent-inventree-app-1:/tmp/intent-seed.py'], check=True)
subprocess.run(['docker', 'exec', '-w', '/home/inventree/src/backend/InvenTree', 'intent-inventree-app-1',
                'python', 'manage.py', 'shell', '-c', "exec(open('/tmp/intent-seed.py').read())"], check=True)
for name in ['credentials.json', 'fixture.json']:
    subprocess.run(['docker', 'cp', f'intent-inventree-app-1:/home/inventree/data/intent-experiment/{name}', str(work/name)], check=True)
credentials = json.loads((work/'credentials.json').read_text())
response = requests.get('http://127.0.0.1:18080/api/user/me/', headers={'Authorization': 'Token '+credentials['token']}, timeout=10)
assert response.status_code == 200, response.status_code
print(json.dumps({'ready': True, 'api_version': result.json().get('apiVersion'), 'credentials': 'saved under ignored tmp/inventree'}))
