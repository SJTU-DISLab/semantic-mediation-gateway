"""Validate complete-path InvenTree runs and export paired RQ4 estimates."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys
import zipfile
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'src'))
from intent_gateway.crypto import EthereumSigner
from intent_gateway.protocol import ExecutionReceipt

MODES = ('sdk', 'middleware', 'transparent')
PAIRS = (('transparent', 'sdk'), ('transparent', 'middleware'), ('middleware', 'sdk'))


def readlines(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def validate(directory):
    assert not (directory/'failure.json').exists(), directory
    plan = json.loads((directory/'plan.json').read_text())
    completion = json.loads((directory/'completion.json').read_text())
    assert completion['passed'] and completion['source_unchanged']
    hashes = json.loads((directory/'source-at-start.json').read_text())
    assert hashes == json.loads((directory/'source-verified-at-end.json').read_text())
    with zipfile.ZipFile(directory/'source-at-start.zip') as bundle:
        for name, digest in hashes.items():
            assert hashlib.sha256(bundle.read(name)).hexdigest() == digest
    baseline_path = ROOT/'artifacts/inventree/validated-20261031/summary.json'
    baseline = json.loads(baseline_path.read_text())
    for name, digest in baseline['sdk_builds']['python_wheel']['verified_module_sha256'].items():
        assert hashes['tmp/external/inventree-python/'+name] == digest, 'RQ1 SDK baseline changed'
    image_ids = json.loads((directory/'images.json').read_text())
    for mode, tag in [('original', 'inventree/inventree:1.6.3'), ('middleware', 'intent-inventree-middleware:1.6.3')]:
        assert image_ids[mode] == next(i['id'] for i in baseline['images'] if tag in i['tags']), 'RQ1 image changed'
    records = readlines(directory/'requests.jsonl')
    events = readlines(directory/'gateway.jsonl')
    blocks = readlines(directory/'blocks.jsonl')
    assert all(r['success'] for r in records) and len({r['id'] for r in records}) == len(records)
    assert len(records) == len(events) == completion['measured_requests']+completion['warmup_requests']
    keys = set()
    for event in events:
        receipt = ExecutionReceipt.from_dict(event['receipt'])
        assert receipt.computed_receipt_hash() == receipt.receipt_hash
        assert receipt.response_hash == event['durable_response_sha256']
        assert EthereumSigner.verify_bytes(receipt.contract_payload_hash(), receipt.signature, receipt.fep_address)
        assert event['reservation_state'] == 'FINALIZED_SUCCESS' and event['http_status'] == 201
        identity = (event['mode'], receipt.operation_key)
        assert identity not in keys
        keys.add(identity)
    before = json.loads((directory/'fixtures-before.json').read_text())
    totals = {mode: [0]*4 for mode in MODES}
    seen = set()
    for block in blocks:
        identity = (block['mode'], block['concurrency'], block['block'], block['warmup'])
        assert identity not in seen
        seen.add(identity)
        selected = [r for r in records if (r['mode'], r['concurrency'], r['block'], r['warmup']) == identity]
        selected_events = [r for r in events if (r['mode'], r['concurrency'], r['block'], r['warmup']) == identity]
        assert len(selected) == len(selected_events) == block['requests'] and block['state_verified']
        for row in selected:
            totals[block['mode']][row['worker']] += 1
        for i, count in enumerate(totals[block['mode']]):
            assert float(block['quantities'][i]) == 10+count
            assert block['tracking_count'][i] == before[block['mode']][i]['tracking_count']+count
        if plan['chain'] == 'qbft':
            heads = block['chain_health']
            assert max(h['number'] for h in heads)-min(h['number'] for h in heads) <= 2
            assert max(h['age_s'] for h in heads) <= 10
    assert totals == completion['effect_counts']
    rows = [r for r in records if not r['warmup']]
    assert len(rows) == 3*plan['blocks']*len(plan['concurrency'])*plan['requests']
    schedule = json.loads((directory/'schedule.json').read_text())
    assert len(schedule) == plan['blocks']*len(plan['concurrency'])
    actual_order = [(b['concurrency'], b['block'], b['mode']) for b in blocks if not b['warmup']]
    assert actual_order == [(b['concurrency'], b['block'], mode) for b in schedule for mode in b['order']]
    if plan['blocks'] % 6 == 0:
        from collections import Counter
        for concurrency in plan['concurrency']:
            counts = Counter(tuple(b['order']) for b in schedule if b['concurrency'] == concurrency)
            assert len(counts) == 6 and set(counts.values()) == {plan['blocks']//6}
    generator = np.random.default_rng(20261031)
    cells = []
    for concurrency in plan['concurrency']:
        cell = {'chain': plan['chain'], 'concurrency': concurrency, 'modes': {}, 'differences': {}}
        medians = {}
        for mode in MODES:
            group = [b for b in blocks if b['concurrency'] == concurrency and b['mode'] == mode and not b['warmup']]
            assert len(group) == plan['blocks'] and {b['block'] for b in group} == set(range(plan['blocks']))
            medians[mode] = np.array([statistics.median(r['client_ms'] for r in rows if
                r['concurrency'] == concurrency and r['mode'] == mode and r['block'] == i) for i in range(plan['blocks'])])
            component = [e for e in events if e['mode'] == mode and e['concurrency'] == concurrency and not e['warmup']]
            stages = {name: statistics.median(e['timings_ms'][name] for e in component if name in e['timings_ms'])
                      for name in ('recognition', 'policy', 'reservation_submit_and_wait', 'finalize')}
            cell['modes'][mode] = {'requests': plan['requests']*plan['blocks'],
                'client_p50_ms': float(np.median(medians[mode])), 'block_medians_ms': medians[mode].tolist(),
                'median_batch_throughput_ops_s': statistics.median(b['requests']/b['elapsed_s'] for b in group),
                'component_median_ms': stages}
        for first, second in PAIRS:
            delta = medians[first]-medians[second]
            samples = np.median(generator.choice(delta, (10000, len(delta)), replace=True), axis=1)
            cell['differences'][first+'_minus_'+second] = {'median_ms': float(np.median(delta)),
                'ci95_ms': np.percentile(samples, [2.5, 97.5]).tolist(),
                'median_percent': float(np.median(delta/medians[second]*100)),
                'paired_blocks': len(delta), 'block_differences_ms': delta.tolist()}
        cells.append(cell)
    return {'run': str(directory.relative_to(ROOT)).replace('\\', '/'), 'plan': plan,
            'rq1_baselines_verified': True, 'rq1_summary_sha256': hashlib.sha256(baseline_path.read_bytes()).hexdigest(),
            'measured_requests': len(rows), 'verified_receipts': len(events),
            'measurement_blocks': len(blocks)-3, 'cells': cells}


def write_paper(results):
    lines = ['% Generated from validated complete-path InvenTree performance runs.']
    for result in results:
        chain = result['plan']['chain'].capitalize()
        lines.append(r'\newcommand{\InvPerf'+chain+'Requests}{'+f"{result['measured_requests']:,}"+'}')
        for cell in result['cells']:
            prefix = 'InvPerf'+chain+{1: 'One', 4: 'Four'}[cell['concurrency']]
            for mode, metrics in cell['modes'].items():
                lines.append('\\newcommand{\\'+prefix+mode.capitalize()+'}{'+f"{metrics['client_p50_ms']:,.2f}"+'}')
            for pair, abbreviation in [('transparent_minus_sdk', 'VsSdk'), ('transparent_minus_middleware', 'VsMiddleware')]:
                delta = cell['differences'][pair]
                for suffix, value in [('Delta', delta['median_ms']), ('Low', delta['ci95_ms'][0]), ('High', delta['ci95_ms'][1])]:
                    lines.append('\\newcommand{\\'+prefix+abbreviation+suffix+'}{'+f'{value:,.2f}'+'}')
    (ROOT/'paper/inventree-performance-results.tex').write_text('\n'.join(lines)+'\n')
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 9, 'pdf.fonttype': 42})
    fig, axes = plt.subplots(1, 2, figsize=(6.4, 2.45), sharey=True)
    colors = ['#176b87', '#b54a26']
    for ax, result in zip(axes, results):
        for j, (pair, label) in enumerate([('transparent_minus_sdk', 'Gateway minus SDK'),
                                          ('transparent_minus_middleware', 'Gateway minus middleware')]):
            for cell in result['cells']:
                delta = cell['differences'][pair]
                y = j
                ax.plot(delta['ci95_ms'], [y, y], color=colors[j], lw=2)
                ax.plot(delta['median_ms'], y, 'o' if j == 0 else 's', color=colors[j],
                        markersize=5)
        ax.axvline(0, color='#777777', linestyle='--', lw=0.8)
        ax.set_yticks([0, 1], ['SDK', 'Middleware'])
        ax.set_ylim(1.4, -0.4)
        ax.set_title('In-memory reservations' if result['plan']['chain'] == 'memory' else 'Four-validator QBFT')
        ax.set_xlabel('Gateway minus baseline (ms)')
        ax.grid(axis='x', alpha=.2)
    axes[0].set_ylabel('Baseline')
    fig.tight_layout()
    fig.savefig(ROOT/'paper/figures/inventree_incremental.pdf', bbox_inches='tight')
    plt.close(fig)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('memory')
    parser.add_argument('qbft')
    parser.add_argument('--output', required=True)
    parser.add_argument('--write-paper', action='store_true')
    args = parser.parse_args()
    results = [validate(ROOT/path) for path in (args.memory, args.qbft)]
    assert [r['plan']['chain'] for r in results] == ['memory', 'qbft']
    assert (ROOT/args.memory/'source-at-start.json').read_bytes() == (ROOT/args.qbft/'source-at-start.json').read_bytes()
    assert (ROOT/args.memory/'images.json').read_bytes() == (ROOT/args.qbft/'images.json').read_bytes()
    for field in ('blocks', 'requests', 'concurrency', 'workers_per_app', 'threads_per_worker'):
        assert results[0]['plan'][field] == results[1]['plan'][field]
    output = ROOT/args.output
    output.mkdir(parents=True, exist_ok=True)
    (output/'summary.json').write_text(json.dumps(results, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    manifest = {str(p.relative_to(ROOT)).replace('\\', '/'): hashlib.sha256(p.read_bytes()).hexdigest()
                for result in results for p in (ROOT/result['run']).iterdir() if p.is_file()}
    for path in (Path(__file__), ROOT/'artifacts/inventree/validated-20261031/summary.json', output/'summary.json'):
        manifest[str(path.relative_to(ROOT)).replace('\\', '/')] = hashlib.sha256(path.read_bytes()).hexdigest()
    (output/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    if args.write_paper:
        write_paper(results)
    print(json.dumps({'validated': True, 'measured_requests': sum(r['measured_requests'] for r in results),
                      'receipts': sum(r['verified_receipts'] for r in results), 'output': str(output)}))
