"""Validate saved InvenTree evidence, count real patches, and export RQ1 macros."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'src')]
from intent_gateway.crypto import EthereumSigner
from intent_gateway.protocol import ExecutionReceipt


def nonblank(path):
    return sum(bool(line.strip()) for line in path.read_text(encoding='utf-8').splitlines())


def check_run(directory, modes, web):
    counts = {'business_requests': 0, 'batch_items': 0, 'receipts_verified': 0, 'policy_denials': 0,
              'recovery_checks': 0, 'new_request_effects': 0, 'checks': 0, 'application_error_checks': 0,
              'unchanged_consumers_accepted': 0, 'unchanged_consumers_require_adaptation': 0}
    with zipfile.ZipFile(directory/'source-at-start.zip') as archive:
        source_hashes = json.loads((directory/'source-at-start.json').read_text())
        assert source_hashes == json.loads((directory/'source-verified-at-end.json').read_text())
        for name, digest in source_hashes.items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest, name
    for mode in modes:
        data = json.loads((directory/f'{mode}.json').read_text())
        assert len(data['records']) == 5 and all(c['passed'] for c in data['checks'])
        assert len(data['web_records']) == (4 if web else 0)
        assert not (directory/'failure.json').exists(), directory
        for row in data['web_records']:
            assert row['http_status'] == 201 and bool(row['declared_intent']) == (mode == 'sdk')
        counts['business_requests'] += len(data['records']) + len(data['web_records'])
        counts['batch_items'] += 2
        for event in data['events']:
            if event.get('receipt'):
                receipt = ExecutionReceipt.from_dict(event['receipt'])
                assert receipt.computed_receipt_hash() == receipt.receipt_hash
                assert receipt.response_hash == event['durable_response_sha256']
                assert EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, receipt.fep_address)
                assert event['reservation_state'] == 'FINALIZED_SUCCESS'
                counts['receipts_verified'] += 1
            else:
                assert event['reason'] == 'service_not_authorized', event
        for c in data['checks']:
            counts['checks'] += 1
            if c['check'] == 'gateway_policy_denial': counts['policy_denials'] += 1
            if c['check'] == 'same_envelope_recovery': counts['recovery_checks'] += 1
            if c['check'] == 'identical_new_requests': counts['new_request_effects'] += c['new_operations']
            if c['check'] in {'business_validation','application_authentication'}: counts['application_error_checks'] += 1
            if c['check'] == 'unchanged_consumer_onboarding':
                counts['unchanged_consumers_accepted' if c['accepted'] else 'unchanged_consumers_require_adaptation'] += 1
        if data['chain'] == 'qbft':
            for state in ['start', 'end']:
                heads = json.loads((directory/f'{mode}-chain-{state}.json').read_text())
                assert max(x['number'] for x in heads)-min(x['number'] for x in heads) <= 2
                assert max(x['age_s'] for x in heads) <= 10
    return counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--memory', required=True)
    parser.add_argument('--qbft', required=True)
    parser.add_argument('--output', default='validated-20261031')
    args = parser.parse_args()
    base = ROOT/'artifacts/inventree'
    result = {'memory': check_run(base/args.memory, ['native','sdk','middleware','transparent'], True),
              'qbft': check_run(base/args.qbft, ['sdk','middleware','transparent'], False),
              'runs': vars(args)}
    output = base/args.output
    output.mkdir(exist_ok=True)
    fixtures = ROOT/'experiments/inventree'
    patches = ROOT/'tmp/inventree/build'
    totals = {'files': 0, 'added': 0, 'removed': 0}
    per_client = {}
    for name in ['web-sdk', 'python-sdk']:
        patch = patches/(name+'.patch')
        shutil.copyfile(patch, output/patch.name)
        stats = subprocess.check_output(['git','apply','--numstat',str(patch)],text=True)
        rows = [row.split('\t',2) for row in stats.splitlines()]
        per_client[name] = {'files': len(rows), 'added': sum(int(r[0]) for r in rows), 'removed': sum(int(r[1]) for r in rows), 'paths': [r[2] for r in rows]}
        for k in totals: totals[k] += per_client[name][k]
    app_files = ['intentGateway.ts','intent_gateway_sdk.py','intent_middleware.py','Dockerfile.middleware','Dockerfile.sdk','routes.json']
    for name in app_files:
        shutil.copyfile(fixtures/name, output/name)
    shutil.copyfile(ROOT/'tmp/external/inventree/LICENSE', output/'LICENSE.InvenTree')
    shutil.copyfile(ROOT/'tmp/external/inventree-python/LICENSE', output/'LICENSE.inventree-python')
    shutil.copyfile(patches/'middleware-config.json', output/'middleware-config.json')
    implementation = {name: nonblank(fixtures/name) for name in app_files}
    result['effort'] = {'sdk_existing_source': totals, 'sdk_per_client': per_client,
        'added_nonblank_lines': implementation,
        'shared_http_module_nonblank_lines': nonblank(ROOT/'src/intent_gateway/http.py'),
        'application_release_artifacts': {'sdk': 2, 'middleware': 1, 'transparent': 0},
        'application_intent_code_languages': {'sdk': ['TypeScript','Python'], 'middleware': ['Python'], 'transparent': []},
        'middleware_existing_source_edits': 0,
        'middleware_installation': 'One new Django module through supported middleware configuration and one custom application image',
        'transparent_existing_source_edits': 0,
        'transparent_added_in_application_modules': 0,
        'routes': 4,
        'definition': 'Existing-source churn = additions + removals. New module counts include all nonblank physical lines. Shared external HTTP/gateway/FEP code and deployment configuration are separate. No measured developer hours.'}
    result['images'] = json.loads(subprocess.check_output(['docker','image','inspect','inventree/inventree:1.6.3','intent-inventree-sdk:1.6.3','intent-inventree-middleware:1.6.3','caddy:2.10.2-alpine'],text=True))
    result['images'] = [{'id':i['Id'],'tags':i['RepoTags'],'digests':i.get('RepoDigests'), 'size':i['Size']} for i in result['images']]
    result['upstream'] = {name: subprocess.check_output(['git','-C',str(ROOT/'tmp/external'/name),'rev-parse','HEAD'],text=True).strip()
                          for name in ['inventree','inventree-python']}
    build_logs = {'web-compile.log': 'Done in', 'web-build.log': 'built in',
                  'python-wheel.log': 'Successfully built inventree'}
    for name, marker in build_logs.items():
        log = ROOT/'tmp/inventree'/name
        assert marker in log.read_text(encoding='utf-8', errors='replace'), name
        shutil.copyfile(log, output/name)
    wheel = ROOT/'tmp/inventree/wheels/inventree-0.25.0-py3-none-any.whl'
    with zipfile.ZipFile(wheel) as archive:
        wheel_modules = {}
        for name in ['inventree/stock.py','inventree/intent_gateway_sdk.py']:
            content = archive.read(name)
            assert content == (ROOT/'tmp/external/inventree-python'/name).read_bytes(), name
            wheel_modules[name] = hashlib.sha256(content).hexdigest()
    result['sdk_builds'] = {'python_wheel': {'filename':wheel.name, 'sha256':hashlib.sha256(wheel.read_bytes()).hexdigest(),
                                            'verified_module_sha256':wheel_modules},
                           'web': {'commands':['yarn compile','yarn build'], 'typescript_and_vite_build':'passed'},
                           'runtime_validation':'Web SDK requests carry the expected declaration; the Python workflow imports the same modules verified in the wheel.'}
    (output/'summary.json').write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    macros = {'InvenTreeSdkFiles':totals['files'], 'InvenTreeSdkChurn':totals['added']+totals['removed'],
              'InvenTreeSdkHelperLines':implementation['intentGateway.ts']+implementation['intent_gateway_sdk.py'],
              'InvenTreeMiddlewareLines':implementation['intent_middleware.py'],
              'InvenTreeHttpLines':result['effort']['shared_http_module_nonblank_lines'],
              'InvenTreeMemoryBusiness':result['memory']['business_requests'],
              'InvenTreeQbftBusiness':result['qbft']['business_requests'],
              'InvenTreeVerifiedReceipts':result['memory']['receipts_verified']+result['qbft']['receipts_verified'],
              'InvenTreePolicyChecks':result['memory']['policy_denials']+result['qbft']['policy_denials'],
              'InvenTreeRecoveryChecks':result['memory']['recovery_checks']+result['qbft']['recovery_checks']}
    (ROOT/'paper/inventree-results.tex').write_text('% Generated from validated InvenTree application evidence.\n'+''.join(
        '\\newcommand{\\'+k+'}{'+str(v)+'}\n' for k,v in macros.items()),encoding='utf-8')
    files = sorted(p for run in [base/args.memory,base/args.qbft,output] for p in run.rglob('*') if p.is_file() and p.name != 'manifest.json')
    manifest = {p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'counts':{k:result[k] for k in ['memory','qbft']},'effort':result['effort']},ensure_ascii=False,indent=2))


if __name__ == '__main__':
    main()
