"""Counterbalanced complete-path performance of the three frozen RQ1 integrations."""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import hmac
import itertools
import json
import os
from pathlib import Path
import platform
import random
import secrets
import subprocess
import sys
import threading
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'src')]
from scripts.run_inventree_integration import (
    WORK, FIXTURES, CLIENT_PYTHON, Runtime, HTTPBackendAdapter, HTTPRoute,
    HTTPRouteRecognizer, NativeHTTPAgent, AgentSequence, ServicePolicy,
    api_request, state, audit_event, chain_health, deploy, native_client_copy, run_command)
import requests

MODES = ('sdk', 'middleware', 'transparent')
PORTS = dict(zip(MODES, (18084, 18085, 18087)))


def dump(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')


def sources():
    paths = list((ROOT/'src/intent_gateway').glob('*.py')) + [
        Path(__file__), FIXTURES/'performance_client.py', FIXTURES/'intent_middleware.py',
        FIXTURES/'intent_gateway_sdk.py', FIXTURES/'routes.json', FIXTURES/'compose.yaml',
        ROOT/'scripts/run_inventree_integration.py', ROOT/'scripts/run_cloud_role.py',
        ROOT/'experiments/opensource/runtime.py',
        ROOT/'tmp/external/inventree-python/inventree/stock.py',
        ROOT/'tmp/external/inventree-python/inventree/api.py',
        ROOT/'tmp/external/inventree-python/inventree/intent_gateway_sdk.py',
        WORK/'native-python/inventree/stock.py', WORK/'native-python/inventree/api.py']
    return {str(p.relative_to(ROOT)).replace('\\', '/'): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def deploy_pair(directory, key):
    version = deploy(False, directory, '')
    # Same database, stock implementation, worker allocation and image lineage.
    # Idle servers stay resident so changing the measured arm requires no restart.
    service = {'extends': {'file': str(FIXTURES/'compose.yaml'), 'service': 'app'},
        'image': 'intent-inventree-middleware:1.6.3',
        'ports': ['127.0.0.1:18081:8000'],
        'environment': {'INVENTREE_AUTO_UPDATE': 'False',
                        'INTENT_BRIDGE': 'http://host.docker.internal:18085', 'INTENT_FEP_KEY': key}}
    # An extends merge would also retain port 18080. Materialize the resolved
    # base service first and replace its published port before starting it.
    base = json.loads(subprocess.check_output(['docker', 'compose', '-f', str(FIXTURES/'compose.yaml'),
                                               'config', '--format', 'json'], text=True))
    service = {**base['services']['app'], 'image': service['image'], 'ports': service['ports'],
               'environment': {**base['services']['app']['environment'], **service['environment']}}
    service.pop('container_name', None)
    override = directory/'compose-performance.json'
    dump(override, {'services': {'perf-middleware': service}})
    run_command(['docker', 'compose', '-f', str(FIXTURES/'compose.yaml'), '-f', str(override),
                 'up', '-d', '--no-deps', 'perf-middleware'], directory/'middleware-deploy.log')
    deadline = time.monotonic()+150
    while time.monotonic() < deadline:
        try:
            if requests.get('http://127.0.0.1:18081/api/', timeout=3).status_code == 200:
                return version
        except requests.RequestException:
            pass
        time.sleep(1)
    raise RuntimeError('middleware application startup timed out')


async def run(args):
    artifact = ROOT/'artifacts/inventree-performance'/args.tag
    directory = WORK/'performance'/args.tag
    artifact.mkdir(parents=True, exist_ok=False)
    directory.mkdir(parents=True, exist_ok=False)
    hashes = sources()
    dump(artifact/'source-at-start.json', hashes)
    with zipfile.ZipFile(artifact/'source-at-start.zip', 'w', zipfile.ZIP_DEFLATED) as bundle:
        for name in hashes:
            bundle.write(ROOT/name, name)
    plan = {**vars(args), 'host': platform.platform(), 'seed': 20261031,
        'workload': 'Official Python StockItem.addStockItems; one item and quantity +1 per request',
        'boundary': 'Stock method call through full HTTP response, including ledger finalization',
        'exclusions': 'client construction, deployment, fixture creation, warmup and state readback',
        'controls': 'Fixed RQ1 SDK helper and Django middleware; common policy, HTTP adapter, mTLS, PostgreSQL FEP and SQLite gateway',
        'workers_per_app': 2, 'threads_per_worker': 4,
        'statistics': 'Median paired block-p50 differences; 10000 block-bootstrap resamples, seed 20261031',
        'load': 'Serial closed-loop finite batches; one active integration at a time on one physical host',
        'scope': 'Frozen inventory-wide fencing scope; concurrency 1 measures admitted completion without competing fences'}
    dump(artifact/'plan.json', plan)
    credentials = json.loads((WORK/'credentials.json').read_text())
    fixture = json.loads((WORK/'fixture.json').read_text())
    key = secrets.token_hex(32)
    runtimes, listeners, sequences = {}, [], []
    active = {}
    events = {mode: [] for mode in MODES}
    totals = {mode: [0]*4 for mode in MODES}
    items, before = {}, {}
    try:
        version = await asyncio.to_thread(deploy_pair, directory, key)
        dump(artifact/'application-version.json', version)
        images = subprocess.check_output(['docker', 'image', 'inspect', 'inventree/inventree:1.6.3',
            'intent-inventree-middleware:1.6.3', '--format', '{{.Id}}'], text=True).splitlines()
        dump(artifact/'images.json', dict(zip(('original', 'middleware'), images)))
        if args.chain == 'qbft':
            dump(artifact/'chain-start.json', await asyncio.to_thread(chain_health))
        routes = [HTTPRoute(**r) for r in json.loads((FIXTURES/'routes.json').read_text())]
        for mode in MODES:
            arm = directory/mode
            arm.mkdir()
            def extra_headers(method, target, body, headers):
                pairs = {k.lower(): v for k, v in headers}
                stamp = str(time.time())
                payload = json.dumps([stamp, method, target, hashlib.sha256(body).hexdigest(),
                    pairs.get('authorization', ''), pairs.get('cookie', '')], separators=(',', ':')).encode()
                return [('X-Intent-Fep', stamp+':'+hmac.new(key.encode(), payload, hashlib.sha256).hexdigest())]
            origin = 'http://127.0.0.1:'+('18081' if mode == 'middleware' else '18080')
            backend = HTTPBackendAdapter(origin, timeout_s=160,
                extra_headers=extra_headers if mode == 'middleware' else None)
            policies = {r.service: ServicePolicy(r.service, 3, frozenset({r.intent})) for r in routes}
            runtime = await asyncio.to_thread(Runtime, arm/'runtime', chain=args.chain,
                backend=backend, policies=policies, recognizer=HTTPRouteRecognizer(routes))
            runtimes[mode] = runtime
            runtime.metadata.update(backend='InvenTree 1.6.3 HTTP stock API')
            dump(artifact/f'{mode}-runtime.json', runtime.metadata)
            ingress = 'rules' if mode == 'transparent' else 'sdk'
            await runtime.start((ingress,))
            loop = asyncio.get_running_loop()
            def send(envelope, declared, client=runtime.clients[ingress]):
                return asyncio.run_coroutine_threadsafe(client.send(envelope, declared_intent=declared), loop).result(180)
            def save_event(event, selected=mode):
                row = {**active, 'mode': selected, **audit_event(event)}
                events[selected].append(row)
                with (artifact/'gateway.jsonl').open('a', encoding='utf-8') as stream:
                    stream.write(json.dumps(row)+'\n')
            sequence = AgentSequence(arm/'agent.sqlite')
            sequences.append(sequence)
            listener = NativeHTTPAgent(('0.0.0.0' if mode == 'middleware' else '127.0.0.1', PORTS[mode]),
                send, sequence, routes, explicit=mode != 'transparent',
                passthrough=HTTPBackendAdapter(origin), on_event=save_event)
            listeners.append(listener)
            threading.Thread(target=listener.serve_forever, daemon=True).start()
            items[mode] = []
            for _ in range(4):
                result = await asyncio.to_thread(api_request, 'POST', 'stock/', credentials['token'],
                    json={'part': fixture['part'], 'location': fixture['locations'][0], 'quantity': 10,
                          'notes': 'Synthetic integration performance fixture'})
                items[mode].append((result[0] if isinstance(result, list) else result)['pk'])
            before[mode] = await asyncio.to_thread(state, items[mode], credentials['token'])
        dump(artifact/'fixtures-before.json', before)

        async def batch(mode, concurrency, block, count, warmup=False):
            active.clear()
            active.update(block=block, concurrency=concurrency, warmup=warmup)
            start_events = len(events[mode])
            label = f'{args.chain}-{concurrency}-{block}-{mode}'
            config = {'credentials': str(WORK/'credentials.json'), 'items': items[mode],
                'url': 'http://127.0.0.1:'+str(18081 if mode == 'middleware' else PORTS[mode]),
                'concurrency': concurrency, 'requests': count, 'label': label,
                'output': str(directory/(label+'.json'))}
            private_config = directory/'client-config.json'
            dump(private_config, config)
            env = {**os.environ, 'PYTHONPATH': str(ROOT/'tmp/external/inventree-python' if mode == 'sdk' else native_client_copy())}
            await asyncio.to_thread(run_command, [str(CLIENT_PYTHON), str(FIXTURES/'performance_client.py'),
                str(private_config)], directory/(label+'.log'), env=env)
            data = json.loads(Path(config['output']).read_text())
            records = [{**active, 'mode': mode, **r} for r in data['records']]
            with (artifact/'requests.jsonl').open('a', encoding='utf-8') as stream:
                for row in records:
                    stream.write(json.dumps(row)+'\n')
            current = events[mode][start_events:]
            assert len(records) == count and all(r['success'] for r in records), 'client operation failed'
            assert len(current) == count and all(e.get('reservation_state') == 'FINALIZED_SUCCESS' and
                e.get('http_status') == 201 and e.get('executed') for e in current), 'gateway completion failed'
            for r in records:
                totals[mode][r['worker']] += 1
            observed = await asyncio.to_thread(state, items[mode], credentials['token'])
            assert all(float(s['quantity']) == 10+totals[mode][i] and
                s['tracking_count']-before[mode][i]['tracking_count'] == totals[mode][i]
                for i, s in enumerate(observed)), 'inventory quantity or effect-count mismatch'
            summary = {**active, 'mode': mode, 'requests': count, 'elapsed_s': data['elapsed_s'],
                'quantities': [s['quantity'] for s in observed],
                'tracking_count': [s['tracking_count'] for s in observed], 'state_verified': True}
            if args.chain == 'qbft':
                summary['chain_health'] = await asyncio.to_thread(chain_health)
            with (artifact/'blocks.jsonl').open('a', encoding='utf-8') as stream:
                stream.write(json.dumps(summary)+'\n')
            print(json.dumps({'chain': args.chain, **active, 'mode': mode, 'requests': count,
                              'elapsed_s': round(data['elapsed_s'], 2), 'state_verified': True}), flush=True)

        for mode in MODES:
            await batch(mode, 1, -1, 4, True)
        # Every six blocks contain each possible arm order exactly once.
        randomizer = random.Random(20261031)
        orders = list(itertools.permutations(MODES))
        schedule = []
        for concurrency in args.concurrency:
            ordered = []
            while len(ordered) < args.blocks:
                cycle = orders.copy()
                randomizer.shuffle(cycle)
                ordered.extend(cycle)
            schedule.extend({'concurrency': concurrency, 'block': block, 'order': list(order)}
                            for block, order in enumerate(ordered[:args.blocks]))
        randomizer.shuffle(schedule)
        dump(artifact/'schedule.json', schedule)
        for block in schedule:
            for mode in block['order']:
                await batch(mode, block['concurrency'], block['block'], args.requests)
        assert sources() == hashes, 'measurement source changed during run'
        dump(artifact/'source-verified-at-end.json', sources())
        dump(artifact/'completion.json', {'passed': True, 'measured_requests': 3*args.blocks*len(args.concurrency)*args.requests,
            'warmup_requests': 12, 'source_unchanged': True, 'effect_counts': totals})
    except Exception as error:
        dump(artifact/'failure.json', {'type': type(error).__name__, 'reason': str(error), 'active': active})
        raise
    finally:
        for listener in listeners:
            await asyncio.to_thread(listener.shutdown)
            listener.server_close()
        for runtime in runtimes.values():
            await runtime.close()
        for sequence in sequences:
            sequence.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--tag', required=True)
    parser.add_argument('--chain', choices=['memory', 'qbft'], required=True)
    parser.add_argument('--blocks', type=int, default=12)
    parser.add_argument('--requests', type=int, default=8)
    parser.add_argument('--concurrency', nargs='+', type=int, default=[1])
    args = parser.parse_args()
    if args.concurrency != [1] or args.requests <= 0 or args.blocks <= 0:
        parser.error('the frozen inventory-wide scope requires concurrency 1 for admitted-completion timing')
    asyncio.run(run(args))
