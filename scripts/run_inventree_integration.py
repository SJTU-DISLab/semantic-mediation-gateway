"""Real InvenTree HTTP integration; all state assertions read its database API."""
from __future__ import annotations
import argparse
import asyncio
import base64
import concurrent.futures
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import zipfile

import requests

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'src')]
from experiments.opensource.runtime import Runtime
from intent_gateway.http import HTTPBackendAdapter, HTTPRoute, HTTPRouteRecognizer, NativeHTTPAgent, unpack_response
from intent_gateway.models import ServicePolicy
from intent_gateway.native_modbus import AgentSequence
from intent_gateway.policy import DeviceProfile
from intent_gateway.protocol import sha256_hex

FIXTURES = ROOT/'experiments/inventree'
WORK = ROOT/'tmp/inventree'
CLIENT_PYTHON = WORK/'client-env/Scripts/python.exe'


def chain_health():
    def read(port):
        value = requests.post(f'http://127.0.0.1:{port}', json={'jsonrpc': '2.0', 'id': 1,
            'method': 'eth_getBlockByNumber', 'params': ['latest', False]}, timeout=5).json()['result']
        return {'port': port, 'number': int(value['number'], 16), 'age_s': time.time()-int(value['timestamp'], 16)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        heads = list(pool.map(read, range(18545,18549)))
    if max(h['number'] for h in heads)-min(h['number'] for h in heads)>2 or max(h['age_s'] for h in heads)>10:
        raise RuntimeError('validator readiness failed: '+json.dumps(heads))
    return heads


def run_command(args, log, **kwargs):
    process = subprocess.run(args, capture_output=True, text=True, **kwargs)
    log.write_text(process.stdout + process.stderr, encoding='utf-8')
    if process.returncode:
        raise RuntimeError(f'command failed; see {log}')
    return process.stdout


def deploy(middleware, directory, key, sdk_web=False, collect_static=False):
    override = {'services': {'app': {'image': 'intent-inventree-middleware:1.6.3' if middleware else 'intent-inventree-sdk:1.6.3' if sdk_web else 'inventree/inventree:1.6.3',
        'environment': {'INVENTREE_AUTO_UPDATE': 'False',
                        'INTENT_BRIDGE': 'http://host.docker.internal:18084', 'INTENT_FEP_KEY': key if middleware else ''}}}}
    config = directory/'compose-runtime.json'
    config.write_text(json.dumps(override))
    run_command(['docker', 'compose', '-f', str(FIXTURES/'compose.yaml'), '-f', str(config), 'up', '-d', 'app'], directory/'deploy.log')
    deadline = time.monotonic() + 150
    while time.monotonic() < deadline:
        try:
            response = requests.get('http://127.0.0.1:18080/api/', timeout=3)
            if response.status_code == 200:
                if collect_static:
                    # Common static assets are collected once during setup. Each
                    # arm deploys the web assets shipped in its selected image.
                    run_command(['docker', 'exec', 'intent-inventree-app-1', 'python', '-c',
                        "import shutil; shutil.copytree('/home/inventree/src/backend/InvenTree/web/static/web', '/home/inventree/data/static/web', dirs_exist_ok=True)"], directory/'static.log')
                return response.json()
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError('application startup timed out')


def native_client_copy():
    path = WORK/'native-python'
    if not path.exists():
        data = subprocess.check_output(['git', '-C', str(ROOT/'tmp/external/inventree-python'), 'archive', '--format=zip', 'HEAD'])
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            archive.extractall(path)
    return path


def api_request(method, path, token, **kwargs):
    response = requests.request(method, 'http://127.0.0.1:18080/api/' + path,
                                headers={'Authorization': 'Token '+token}, timeout=30, **kwargs)
    if response.status_code >= 400:
        raise RuntimeError(f'fixture/readback {path}: {response.status_code} {response.text[:300]}')
    return response.json()


def state(items, token):
    result = []
    for pk in items:
        item = api_request('GET', f'stock/{pk}/', token)
        tracking = api_request('GET', 'stock/track/', token, params={'item': pk, 'limit': 1000})
        if isinstance(tracking, dict):
            tracking = tracking.get('results', [])
        result.append({'pk': pk, 'quantity': str(item['quantity']), 'location': item['location'],
                       'tracking_count': len(tracking),
                       'tracking_ids': sorted(t['pk'] for t in tracking)})
    return result


def create_items(token, fixture):
    items = []
    for quantity in [10, 5]:
        result = api_request('POST', 'stock/', token, json={'part': fixture['part'], 'location': fixture['locations'][0],
                            'quantity': quantity, 'notes': 'Synthetic local integration fixture'})
        items.append((result[0] if isinstance(result, list) else result)['pk'])
    return items


def audit_event(event):
    result = {key: value for key, value in event.items() if key != 'backend_response_hex'}
    raw = event.get('backend_response_hex')
    if raw:
        response = bytes.fromhex(raw)
        status, _, headers, body = unpack_response(response)
        result.update(http_status=status, http_body_sha256=sha256_hex(body), durable_response_sha256=sha256_hex(response))
        if event.get('receipt'):
            assert event['receipt']['response_hash'] == sha256_hex(response)
    return result


async def run_arm(mode, args, artifact, run_dir, credentials, fixture):
    directory = run_dir/mode
    directory.mkdir()
    key = secrets.token_hex(32)
    version = await asyncio.to_thread(deploy, mode == 'middleware', directory, key, args.web and mode == 'sdk', args.web)
    if args.chain == 'qbft' and mode != 'native':
        (artifact/f'{mode}-chain-start.json').write_text(json.dumps(await asyncio.to_thread(chain_health), indent=2))
    token = credentials['token']
    routes = [HTTPRoute(**r) for r in json.loads((FIXTURES/'routes.json').read_text())]
    runtime = None
    listener = None
    sequence = None
    events = []
    sent = []
    def save_event(event):
        record = audit_event(event)
        events.append(record)
        with (artifact/f'{mode}-gateway.jsonl').open('a', encoding='utf-8') as stream:
            stream.write(json.dumps(record)+'\n')
    try:
        if mode != 'native':
            policies = {r.service: ServicePolicy(r.service, 3, frozenset({r.intent})) for r in routes}
            def extra_headers(method, target, body, headers):
                pairs = {k.lower(): v for k, v in headers}
                stamp = str(time.time())
                value = json.dumps([stamp, method, target, hashlib.sha256(body).hexdigest(),
                    pairs.get('authorization', ''), pairs.get('cookie', '')], separators=(',', ':')).encode()
                digest = hmac.new(key.encode(), value, hashlib.sha256).hexdigest()
                return [('X-Intent-Fep', stamp+':'+digest)]
            backend = HTTPBackendAdapter('http://127.0.0.1:18080', timeout_s=160,
                                          extra_headers=extra_headers if mode == 'middleware' else None)
            runtime = Runtime(directory/'runtime', chain=args.chain, backend=backend, policies=policies,
                              recognizer=HTTPRouteRecognizer(routes))
            runtime.metadata.update(backend='InvenTree 1.6.3 HTTP stock API')
            (artifact/f'{mode}-runtime.json').write_text(json.dumps(runtime.metadata, indent=2))
            ingress_mode = 'sdk' if mode in {'sdk', 'middleware'} else 'rules'
            await runtime.start((ingress_mode,))
            loop = asyncio.get_running_loop()
            def send(env, declared):
                sent.append((env, declared))
                return asyncio.run_coroutine_threadsafe(runtime.clients[ingress_mode].send(env, declared_intent=declared), loop).result(180)
            sequence = AgentSequence(directory/'agent.sqlite')
            listener = NativeHTTPAgent(('127.0.0.1', 18084), send, sequence, routes,
                explicit=mode in {'sdk', 'middleware'},
                passthrough=HTTPBackendAdapter('http://127.0.0.1:18086' if args.web else 'http://127.0.0.1:18080', max_response_bytes=16*1024*1024),
                passthrough_mutations=(r'/api/auth/.*', r'/api/user/.*', r'/api/settings/user/.*',
                                       r'/api/system-internal/observability/end'),
                on_event=save_event)
            threading.Thread(target=listener.serve_forever, daemon=True).start()
        base = 'http://127.0.0.1:18080' if mode in {'native', 'middleware'} else 'http://127.0.0.1:18084'
        items = await asyncio.to_thread(create_items, token, fixture)
        before = await asyncio.to_thread(state, items, token)
        config = {'credentials': str(WORK/'credentials.json'), 'url': base, 'items': items,
                  'location': fixture['locations'][1], 'output': str(directory/'python-records.json')}
        (directory/'client-config.json').write_text(json.dumps(config))
        env = dict(os.environ)
        env['PYTHONPATH'] = str(ROOT/'tmp/external/inventree-python' if mode == 'sdk' else native_client_copy())
        await asyncio.to_thread(run_command, [str(CLIENT_PYTHON), str(FIXTURES/'client_workflow.py'), str(directory/'client-config.json')], directory/'python.log', env=env)
        records = json.loads((directory/'python-records.json').read_text())
        expected = [(17, 5), (14, 5), (19, 5), (19, 5), (21, 7)]
        for record, quantities in zip(records, expected, strict=True):
            assert [float(s['quantity']) for s in record['state']] == list(quantities), record
        assert records[3]['state'][0]['location'] == fixture['locations'][1]
        after = await asyncio.to_thread(state, items, token)
        assert [s['tracking_count']-b['tracking_count'] for s, b in zip(after, before)] == [5, 1], (before, after)
        checks = [{'check': 'python_workflow', 'passed': True, 'operations': 5, 'rows_in_batch': 2, 'before': before, 'after': after}]
        web_records = []
        if args.web:
            web_items = await asyncio.to_thread(create_items, token, fixture)
            web_before = await asyncio.to_thread(state, web_items, token)
            web_config = {**config, 'items': web_items,
                'web_url': 'http://127.0.0.1:18086' if mode in {'native', 'middleware'} else base,
                'web_output': str(directory/'web-records.json'), 'web_screenshot': str(directory/'web.png')}
            (directory/'web-config.json').write_text(json.dumps(web_config))
            await asyncio.to_thread(run_command, ['node', str(FIXTURES/'web_workflow.cjs'), str(directory/'web-config.json')], directory/'web.log')
            web_records = json.loads((directory/'web-records.json').read_text())
            web_after = await asyncio.to_thread(state, web_items, token)
            assert [s['tracking_count']-b['tracking_count'] for s,b in zip(web_after,web_before)] == [4,0]
            for row in web_records:
                assert bool(row['declared_intent']) == (mode == 'sdk'), row
            checks.append({'check': 'web_ui_workflow', 'passed': True, 'operations': 4,
                           'before': web_before, 'after': web_after})
        headers = {'Authorization': 'Token '+token}
        if mode == 'sdk':
            headers['X-Intent-Declaration'] = 'COMMAND_EXECUTION'
        for check, bad_headers, payload, expected_status in [
            ('business_validation', headers, {'items': [{'pk': items[0], 'quantity': 'not-a-number'}]}, 400),
            ('application_authentication', {**headers, 'Authorization': 'Token invalid-experiment-token'}, {'items': [{'pk': items[0], 'quantity': 1}]}, 401),
        ]:
            before = await asyncio.to_thread(state, items, token)
            result = await asyncio.to_thread(requests.post, base+'/api/stock/add/', headers=bad_headers, json=payload, timeout=180)
            after = await asyncio.to_thread(state, items, token)
            assert result.status_code == expected_status and before == after, (check, result.status_code, result.text)
            checks.append({'check': check, 'passed': True, 'http_status': result.status_code, 'state_unchanged': before == after})
        if runtime:
            profile = runtime.policy.devices['device-alpha']
            runtime.policy.devices['device-alpha'] = DeviceProfile(0, frozenset())
            before = await asyncio.to_thread(state, items, token)
            result = await asyncio.to_thread(requests.post, base+'/api/stock/add/', headers=headers,
                            json={'items': [{'pk': items[0], 'quantity': 1}]}, timeout=180)
            after = await asyncio.to_thread(state, items, token)
            assert result.status_code == 403 and before == after, (result.status_code, result.text)
            runtime.policy.devices['device-alpha'] = profile
            checks.append({'check': 'gateway_policy_denial', 'passed': True, 'http_status': 403, 'state_unchanged': True})
            # Replay the first successful envelope through the actual mTLS ingress.
            env0, intent0 = sent[0]
            replay = await runtime.clients[ingress_mode].send(env0, declared_intent=intent0)
            after_replay = await asyncio.to_thread(state, items, token)
            assert replay['ok'] and replay['result']['reason'] == 'already_finalized' and after_replay == after
            checks.append({'check': 'same_envelope_recovery', 'passed': True, 'reason': replay['result']['reason'],
                           'state_unchanged': True, 'response_sha256': sha256_hex(bytes.fromhex(replay['result']['backend_response_hex']))})
            # Same body as two NEW requests must execute twice, not be guessed duplicates.
            new_keys = []
            for _ in range(2):
                result = await asyncio.to_thread(requests.post, base+'/api/stock/add/', headers=headers,
                    json={'items': [{'pk': items[0], 'quantity': 1}]}, timeout=180)
                assert result.status_code in {200, 201}, result.text
                new_keys.append(sent[-1][0].operation_key())
            final = await asyncio.to_thread(state, items, token)
            assert float(final[0]['quantity']) == float(after[0]['quantity'])+2 and final[0]['tracking_count'] == after[0]['tracking_count']+2
            assert len(set(new_keys)) == 2
            checks.append({'check': 'identical_new_requests', 'passed': True, 'new_operations': 2, 'keys': new_keys, 'after': final})
            before_onboard = await asyncio.to_thread(state, items, token)
            config['onboard_output'] = str(directory/'onboard.json')
            (directory/'client-config.json').write_text(json.dumps(config))
            unchanged_env = {**os.environ, 'PYTHONPATH': str(native_client_copy())}
            await asyncio.to_thread(run_command, [str(CLIENT_PYTHON), str(FIXTURES/'onboard_client.py'), str(directory/'client-config.json')],
                                    directory/'onboard.log', env=unchanged_env)
            onboard = json.loads((directory/'onboard.json').read_text())
            after_onboard = await asyncio.to_thread(state, items, token)
            expected_accept = mode != 'sdk'
            assert onboard['accepted'] == expected_accept
            assert float(after_onboard[0]['quantity']) == float(before_onboard[0]['quantity']) + int(expected_accept)
            assert after_onboard[0]['tracking_count'] == before_onboard[0]['tracking_count'] + int(expected_accept)
            checks.append({'check': 'unchanged_consumer_onboarding', 'passed': True, **onboard,
                           'adaptation_required': not expected_accept, 'before': before_onboard, 'after': after_onboard})
        result = {'mode': mode, 'chain': args.chain if runtime else 'none', 'server_version': version,
                  'client': 'official-python-and-web' if args.web else 'official-python',
                  'records': records, 'web_records': web_records, 'checks': checks, 'events': events,
                  'runtime': runtime.metadata if runtime else None}
        (artifact/f'{mode}.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
        if args.chain == 'qbft' and runtime:
            (artifact/f'{mode}-chain-end.json').write_text(json.dumps(await asyncio.to_thread(chain_health), indent=2))
        print(json.dumps({'mode': mode, 'checks': len(checks), 'gateway_events': len(events), 'passed': True}), flush=True)
    finally:
        if listener:
            await asyncio.to_thread(listener.shutdown)
            listener.server_close()
        if sequence:
            sequence.close()
        if runtime:
            await runtime.close()


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--chain', choices=['memory', 'qbft'], default='memory')
    parser.add_argument('--modes', nargs='+', default=['native', 'sdk', 'middleware', 'transparent'])
    parser.add_argument('--tag', required=True)
    parser.add_argument('--web', action='store_true')
    args = parser.parse_args()
    artifact = ROOT/'artifacts/inventree'/args.tag
    run_dir = WORK/'runs'/args.tag
    artifact.mkdir(parents=True, exist_ok=False)
    run_dir.mkdir(parents=True, exist_ok=False)
    credentials = json.loads((WORK/'credentials.json').read_text())
    fixture = json.loads((WORK/'fixture.json').read_text())
    (artifact/'run.json').write_text(json.dumps({'arguments': vars(args), 'started_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'source_base_commit': subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip()}, indent=2))
    sources = sorted(set((ROOT/'src/intent_gateway').glob('*.py')) | {p for p in FIXTURES.iterdir() if p.is_file()} |
                     {Path(__file__), ROOT/'experiments/opensource/runtime.py', ROOT/'scripts/run_cloud_role.py'})
    with zipfile.ZipFile(artifact/'source-at-start.zip', 'w', zipfile.ZIP_DEFLATED) as archive:
        hashes = {}
        for source in sources:
            data = source.read_bytes()
            name = source.relative_to(ROOT).as_posix()
            archive.writestr(name, data)
            hashes[name] = hashlib.sha256(data).hexdigest()
    (artifact/'source-at-start.json').write_text(json.dumps(hashes, indent=2))
    try:
        for mode in args.modes:
            assert all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
                       for name, digest in hashes.items()), 'experiment source changed after snapshot'
            await run_arm(mode, args, artifact, run_dir, credentials, fixture)
            assert all(hashlib.sha256((ROOT/name).read_bytes()).hexdigest() == digest
                       for name, digest in hashes.items()), 'experiment source changed during arm'
        (artifact/'source-verified-at-end.json').write_text(json.dumps(hashes, indent=2))
    except Exception as exc:
        (artifact/'failure.json').write_text(json.dumps({'type': type(exc).__name__, 'message': str(exc)}, indent=2))
        raise


if __name__ == '__main__':
    asyncio.run(main())
