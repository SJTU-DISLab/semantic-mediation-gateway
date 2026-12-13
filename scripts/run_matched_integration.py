"""Paired explicit/transparent comparison with an identical admission pipeline.

Local mode uses fixed closed-loop batches, not a steady-state cloud estimate.
Remote mode reuses already provisioned endpoints; it never creates cloud hosts.
"""
from __future__ import annotations
import argparse
import asyncio
import hashlib
import json
import platform
import random
import statistics
import sys
import time
from pathlib import Path
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT),str(ROOT/'src')]
from intent_gateway.ingress import DeviceAgentClient, create_client_ssl_context
from intent_gateway.models import COMMAND_EXECUTION, SERVICE_ACCESS
from intent_gateway.protocol import OperationEnvelope, identifier_hash


def dump(path, data):
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf8')


def endpoint_configuration(path):
    cfg = json.loads(Path(path).read_text(encoding='utf8'))
    if any(not isinstance(cfg.get(key),str) or not cfg[key] for key in ('principal','ca','cert','key')):
        raise ValueError('endpoint configuration requires principal and certificate paths')
    if set(cfg.get('endpoints',{})) != {'sdk','rules'} or cfg['endpoints']['sdk'] != cfg['endpoints']['rules']:
        raise ValueError('matched remote modes must use the same comparison-mode gateway endpoints')
    items = cfg['endpoints']['sdk']
    items = items if isinstance(items,list) else [items]
    if not items or any(not isinstance(item,dict) or not isinstance(item.get('host'),str) or not item['host'].strip() or not isinstance(item.get('port'),int)
                        or not 1 <= item['port'] <= 65535 for item in items):
        raise ValueError('invalid gateway endpoint')
    return cfg


def summarize(rows, blocks, seed):
    result = []
    generator = np.random.default_rng(seed)
    for concurrency in sorted({r['concurrency'] for r in rows if not r['warmup']}):
        cell = {'concurrency':concurrency, 'modes':{}}
        paired = {}
        for mode in ('sdk','rules'):
            selected = [r for r in rows if r['mode']==mode and r['concurrency']==concurrency and not r['warmup']]
            summaries = [b for b in blocks if b['mode']==mode and b['concurrency']==concurrency]
            medians = [statistics.median([r['client_ms'] for r in selected if r['block']==b['block']]) for b in summaries]
            paired[mode] = {b['block']:m for b,m in zip(summaries,medians)}
            metrics = {}
            for key in ('recognition','policy','decision_certificate','reservation_submit_and_wait',
                        'gateway_to_fep','finalize','fep_receipt_ready_gateway','end_to_end_gateway'):
                values = [r['timings_ms'][key] for r in selected if key in r['timings_ms']]
                metrics[key] = statistics.median(values) if values else None
            cell['modes'][mode] = {'requests':len(selected),'successes':sum(r['success'] for r in selected),
                'client_p50_ms':statistics.median(medians),
                'client_p95_ms':statistics.median([float(np.percentile([r['client_ms'] for r in selected if r['block']==b['block']],95)) for b in summaries]),
                'median_batch_throughput_ops_s':statistics.median(b['requests']/b['elapsed_s'] for b in summaries),
                'component_median_ms':metrics}
        ids = sorted(set(paired['rules']) & set(paired['sdk']))
        delta = np.array([paired['rules'][i]-paired['sdk'][i] for i in ids])
        bootstrap = np.median(generator.choice(delta,(10000,len(delta)),replace=True),axis=1)
        cell['paired_block_p50_difference_ms'] = {'rules_minus_sdk':float(np.median(delta)),
            'bootstrap_95_percent_interval':np.percentile(bootstrap,[2.5,97.5]).tolist(),'paired_blocks':len(ids)}
        result.append(cell)
    return result


async def run(args):
    output = ROOT/args.output
    output.mkdir(parents=True,exist_ok=False)
    plan = vars(args).copy()
    plan.update(seed=20261031,environment=platform.platform(),
                estimand='rules minus caller-declared intent under the same complete workflow',
                timing='client send through complete gateway JSON response; FEP receipt-ready is internal, not an early client acknowledgement',
                aggregation='paired block medians; percentile bootstrap over paired blocks; throughput includes batch drain',
                warmup='per-arm timed warmup before each block when specified; otherwise one global serial request per mode',
                local_limit='single physical host; fixed finite batches are not cloud steady-state throughput')
    dump(output/'plan.json',plan)
    cfg = endpoint_configuration(args.endpoints) if args.endpoints else None
    if args.validate_only:
        print(json.dumps({'plan_validated':True,'endpoint_schema_validated':cfg is not None,
                          'certificates_and_connectivity_checked':False,'output':str(output),'cloud_resources_created':0}),flush=True)
        return
    runtime = None
    if args.endpoints:
        clients = {mode:[DeviceAgentClient(item['host'],item['port'],
                    create_client_ssl_context(cfg['ca'],cfg['cert'],cfg['key']),cfg['principal'])
                   for item in (items if isinstance(items,list) else [items])]
                   for mode,items in cfg['endpoints'].items()}
        principal = cfg['principal']
        dump(output/'runtime.json',{'scope':'remote-existing-endpoints','configuration_sha256':hashlib.sha256(Path(args.endpoints).read_bytes()).hexdigest()})
    else:
        # Remote controllers do not need local fixture code or development keys.
        from experiments.opensource.runtime import Runtime
        from experiments.opensource.plc_status import require_running
        dump(output/'plc-status-start.json',await asyncio.to_thread(require_running,ROOT))
        runtime = await asyncio.to_thread(Runtime,ROOT/'tmp'/('matched-'+output.name),chain=args.chain,serialization_retries=64)
        await runtime.start()
        clients = {mode:[client] for mode,client in runtime.clients.items()}
        principal = 'device-alpha'
        dump(output/'runtime.json',runtime.metadata)
    epoch = time.time_ns()
    counter = 0
    rows,blocks = [],[]
    randomizer = random.Random(20261031)

    async def batch(mode,concurrency,block,warmup=False):
        nonlocal counter
        started = time.perf_counter()
        stop = started + (args.warmup_seconds if warmup else args.seconds)
        per_worker = 1 if warmup else max(1,args.requests//concurrency) if args.requests else 1
        expected = {}
        async def worker(worker_id):
            nonlocal counter
            made = 0
            while (time.perf_counter()<stop if (args.warmup_seconds if warmup else args.seconds) else made<per_worker):
                counter += 1
                serial = counter
                value = (made+17) % 20000
                address = 1100+worker_id
                envelope = OperationEnvelope(identifier_hash(principal),epoch,serial,'MODBUS_TCP','plc-command',
                    f'openplc/unit:1/holding:{address}','FC06',{'unit_id':1,'address':address,'value':value})
                before = time.perf_counter()
                response = await asyncio.wait_for(clients[mode][worker_id % len(clients[mode])].send(
                    envelope,declared_intent=COMMAND_EXECUTION if mode=='sdk' else None),args.request_timeout)
                elapsed = (time.perf_counter()-before)*1000
                result = response.get('result',{})
                raw = bytes.fromhex(result.get('backend_response_hex') or '')
                import struct
                success = (response.get('ok') and result.get('reason')=='finalized_success'
                           and result.get('executed') and raw[7:]==struct.pack('>BHH',6,address,value))
                row = {'mode':mode,'concurrency':concurrency,'block':block,'warmup':warmup,'sequence':serial,
                    'operation_key':envelope.operation_key(),'client_ms':elapsed,'success':bool(success),
                    'reason':result.get('reason',response.get('error')),'timings_ms':result.get('timings_ms',{})}
                rows.append(row)
                if not success:
                    raise RuntimeError(json.dumps(row))
                made += 1
                expected[worker_id] = value
        outcomes = await asyncio.gather(*(worker(i) for i in range(concurrency)),return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome,BaseException):
                raise outcome
        measured = [r for r in rows if r['mode']==mode and r['concurrency']==concurrency and r['block']==block and r['warmup']==warmup]
        elapsed_s = time.perf_counter()-started
        import struct
        for _ in range(50):
            counter += 1
            read = OperationEnvelope(identifier_hash(principal),epoch,counter,'MODBUS_TCP','plc-read',
                'openplc/readback','FC03',{'unit_id':1,'address':1100,'quantity':concurrency})
            response = await asyncio.wait_for(clients[mode][0].send(read,declared_intent=SERVICE_ACCESS if mode=='sdk' else None),args.request_timeout)
            raw = bytes.fromhex(response.get('result',{}).get('backend_response_hex') or '')
            actual = list(struct.unpack('>'+'H'*concurrency,raw[9:])) if len(raw)==9+2*concurrency else []
            if actual == [expected[i] for i in range(concurrency)]:
                break
            await asyncio.sleep(.1)
        else:
            raise RuntimeError('backend readback differs from submitted writes')
        if not warmup:
            blocks.append({'mode':mode,'concurrency':concurrency,'block':block,'requests':len(measured),'elapsed_s':elapsed_s,'backend_readback_passed':True})

    try:
        if not args.warmup_seconds:
            for mode in ('sdk','rules'):
                await batch(mode,1,-1,True)
        for concurrency in map(int,args.concurrency.split(',')):
            for block in range(args.blocks):
                modes = ['sdk','rules']
                randomizer.shuffle(modes)
                for mode in modes:
                    if args.warmup_seconds:
                        await batch(mode,concurrency,block,True)
                    await batch(mode,concurrency,block)
                    with (output/'requests.jsonl').open('w',encoding='utf8') as stream:
                        stream.writelines(json.dumps(row,separators=(',',':'))+'\n' for row in rows)
                    dump(output/'blocks.json',blocks)
                    print(json.dumps({'concurrency':concurrency,'block':block,'mode':mode,'completed_requests':len(rows)}),flush=True)
        dump(output/'summary.json',summarize(rows,blocks,20261031))
        if runtime:
            dump(output/'plc-status-end.json',await asyncio.to_thread(require_running,ROOT))
        dump(output/'status.json',{'complete':True,'measured_requests':sum(not r['warmup'] for r in rows),
                                  'successful_measured_requests':sum(r['success'] and not r['warmup'] for r in rows)})
    except BaseException as error:
        dump(output/'status.json',{'complete':False,'error':str(error)})
        raise
    finally:
        with (output/'requests.jsonl').open('w',encoding='utf8') as stream:
            stream.writelines(json.dumps(row,separators=(',',':'))+'\n' for row in rows)
        dump(output/'blocks.json',blocks)
        if runtime:
            await runtime.close()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True)
    parser.add_argument('--chain',choices=('memory','qbft'),default='memory')
    parser.add_argument('--endpoints',help='existing remote endpoint/certificate JSON; never provision hosts')
    parser.add_argument('--concurrency',default='1,8,32')
    parser.add_argument('--blocks',type=int,default=10)
    parser.add_argument('--requests',type=int,default=0,help='0: one request per worker; otherwise rounded down per worker')
    parser.add_argument('--seconds',type=float,default=0,help='time-based closed-loop measurement for cloud supplement')
    parser.add_argument('--warmup-seconds',type=float,default=0)
    parser.add_argument('--request-timeout',type=float,default=240)
    parser.add_argument('--validate-only',action='store_true',help='write and validate the run plan without executing or provisioning')
    args=parser.parse_args()
    if args.blocks<1 or args.requests<0 or args.seconds<0 or args.warmup_seconds<0 or args.request_timeout<=0 or any(not 1<=int(c)<=125 for c in args.concurrency.split(',')):
        parser.error('invalid experiment size')
    asyncio.run(run(args))


if __name__=='__main__':
    main()
