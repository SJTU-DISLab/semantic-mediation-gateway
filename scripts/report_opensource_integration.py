"""Validate complete FUXA and OpenPLC runs for RQ1 before exporting results."""
from __future__ import annotations
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'src'))
from intent_gateway.crypto import EthereumSigner
from intent_gateway.protocol import ExecutionReceipt, OperationEnvelope, sha256_hex


def validate(directory, *, qbft_supplement=False):
    summary=json.loads((directory/'summary.json').read_text(encoding='utf8'))
    modes=('rules',) if qbft_supplement else ('native','sdk','rules','learned')
    integrated=set(modes)-{'native'}
    business_count=12*len(modes)
    success_count=12*len(integrated)
    check_count=business_count+len(integrated)
    plan=json.loads((directory/'plan.json').read_text(encoding='utf8'))
    if set(plan['modes'])!=set(modes) or (qbft_supplement and plan['pipeline']['chain']!='qbft'):
        raise ValueError('The run plan does not match the requested full comparison or QBFT supplement')
    for name in ('plc-status-start.json','plc-status-end.json'):
        if json.loads((directory/name).read_text(encoding='utf8'))['status']!='STATUS:RUNNING':
            raise ValueError('OpenPLC was not running at a status check')
    rows=json.loads((directory/'checks.json').read_text(encoding='utf8'))
    expected={(mode,state,value) for mode in modes
              for state in ('initial','register_change','bulk_write','endpoint_change') for value in (29,71,113)}
    business=[r for r in rows if r['state']!='policy_update']
    if len(business)!=business_count or {(r['mode'],r['state'],r['value']) for r in business}!=expected:
        raise ValueError('Application checks are missing or duplicated')
    policy=[r for r in rows if r['state']=='policy_update']
    if len(policy)!=len(integrated) or {r['mode'] for r in policy}!=integrated:
        raise ValueError('Missing a policy restriction check for a managed configuration')
    for row in policy:
        if not row.get('fresh_readback') or any(item['ts']<=row['denial_completed_at_ms'] for item in row['readback']):
            raise ValueError('Missing a fresh PLC readback after policy denial')
        if {item['id']:item['value'] for item in row['readback']}!={'setpoint':113,'observed':226}:
            raise ValueError('PLC values changed after policy denial')
    if not all(r['passed'] for r in rows) or summary['passed']!=check_count or summary['checks']!=check_count:
        raise ValueError('The run failed an acceptance check or has an unexpected check count')
    for row in business:
        if row['observed']!={'setpoint':row['value'],'observed':row['value']*2}:
            raise ValueError('The PLC readback differs from the expected computation')
        if row['mode']!='native' and row['gateway_writes']!=1:
            raise ValueError('The application call must correspond to exactly one gateway write')
    events=[json.loads(line) for line in (directory/'gateway-events.jsonl').read_text(encoding='utf8').splitlines()]
    for row in policy:
        matching=[event for event in events if event['operation_key']==row['readback_operation_key']]
        if len(matching)!=1 or not matching[0]['executed'] or matching[0]['envelope']['function']!='FC03' or bytes.fromhex(matching[0]['backend_response_hex'])[9:]!=struct.pack('>HH',113,226):
            raise ValueError('Missing protocol response for the readback after policy denial')
    writes=[e for e in events if e['envelope']['function'] in {'FC06','FC16'}]
    if sum(e['executed'] for e in writes)!=success_count or sum(not e['executed'] for e in writes)!=len(integrated):
        raise ValueError('Raw gateway events disagree with the write and denial counts')
    if len({e['operation_key'] for e in writes})!=success_count+len(integrated):
        raise ValueError('A native request reused an operation key')
    successful={event['operation_key']:event for event in writes if event['executed']}
    for row in business:
        if row['mode']=='native':
            continue
        event=successful.get(row.get('operation_key'))
        if event is None or event['mode']!=row['mode']:
            raise ValueError('The operation key does not match the application check for this configuration')
        payload=event['envelope']['payload']
        value=payload.get('value',payload.get('values'))
        if value not in (row['value'],[row['value']]) or payload['address']!=(1030 if row['state']=='register_change' else 1028):
            raise ValueError('The written register or setpoint differs from the requested value')
    for event in writes:
        envelope=OperationEnvelope.from_dict(event['envelope'])
        if event['operation_key']!=envelope.operation_key() or event['request_hash']!=envelope.request_hash():
            raise ValueError('Operation key or request hash mismatch')
        if not event['executed']:
            continue
        receipt=ExecutionReceipt.from_dict(event['receipt'])
        if receipt.receipt_hash!=receipt.computed_receipt_hash():
            raise ValueError('Invalid receipt content digest')
        if not EthereumSigner.verify_bytes(receipt.contract_payload_hash(),receipt.signature,receipt.fep_address):
            raise ValueError('Invalid FEP receipt signature')
        if sha256_hex(bytes.fromhex(event['backend_response_hex']))!=receipt.response_hash:
            raise ValueError('The native response hash differs from the signed receipt')
    return summary


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    parser.add_argument('--write-paper',action='store_true')
    parser.add_argument('--qbft-supplement',action='store_true',help='Verify the rules-only QBFT supplement separately from the full application comparison.')
    args=parser.parse_args()
    directory=ROOT/args.directory
    if args.qbft_supplement and args.write_paper:
        parser.error('Generating the full RQ1 paper macros requires the complete comparison')
    summary=validate(directory,qbft_supplement=args.qbft_supplement)
    helpers=summary['additional_implementation_nonblank_lines']
    values={'OpenSourceChecks':51,'OpenSourceBusinessChecks':48,'OpenSourceIntegratedBusinessChecks':36,'OpenSourcePolicyChecks':3,
            'OpenSourceSdkDriverChurn':summary['application_source_churn']['sdk'],
            'OpenSourceSdkCallSites':summary['sdk_call_sites'],'OpenSourceTraining':summary['training']['training'],
            'OpenSourceCalibration':summary['training']['calibration']}
    for path,count in helpers.items():
        key='OpenSourceSdkHelperLines' if path.endswith('fuxa-sdk.js') else 'OpenSourceExplicitBridgeLines' if path.endswith('explicit_bridge.py') else 'OpenSourceNativeAgentLines'
        values[key]=count
    if args.write_paper:
        source='% Generated from validated FUXA/OpenPLC acceptance and source snapshots.\n'
        source+=''.join(f'\\newcommand{{\\{key}}}{{{value}}}\n' for key,value in values.items())
        (ROOT/'paper/opensource-results.tex').write_text(source,encoding='utf8')
    codefiles=[p for base in ('src/intent_gateway','experiments/opensource') for p in (ROOT/base).rglob('*')
               if p.is_file() and '__pycache__' not in p.parts]
    codefiles += [ROOT/'scripts'/name for name in ('run_opensource_integration.py','run_matched_integration.py',
                  'prepare_local_supplement.py','prepare_openplc_program.py','report_opensource_integration.py')]
    manifest={'validated_checks':summary['checks'],'source_capture':'final validated source, not a process-start snapshot; response-lookup error classification additionally covered by regression tests',
              'code_sha256':{p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(codefiles)},
              'evidence_sha256':{p.relative_to(directory).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(directory.rglob('*')) if p.is_file() and p.name!='manifest.json'}}
    (directory/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8')
    print(json.dumps({'validated':True,'checks':summary['checks'],'source_metrics':values if not args.qbft_supplement else None},ensure_ascii=False))


if __name__=='__main__':
    main()
