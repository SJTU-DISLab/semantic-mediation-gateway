"""Check paired runs, recompute statistics from raw records, and export the paper table."""
from __future__ import annotations
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT/'src')]
from scripts.run_matched_integration import summarize


def validate(directory):
    read = lambda name: json.loads((directory/name).read_text(encoding='utf8'))
    plan, status, blocks = read('plan.json'), read('status.json'), read('blocks.json')
    rows = [json.loads(line) for line in (directory/'requests.jsonl').read_text(encoding='utf8').splitlines()]
    if not status.get('complete') or not all(r['success'] for r in rows):
        raise ValueError('The run did not complete successfully')
    expected = {(mode, c, b) for mode in ('sdk','rules') for c in map(int, plan['concurrency'].split(',')) for b in range(plan['blocks'])}
    actual = {(b['mode'], b['concurrency'], b['block']) for b in blocks}
    if len(blocks) != len(expected) or actual != expected or not all(b['backend_readback_passed'] for b in blocks):
        raise ValueError('A paired block is missing, duplicated, or failed readback')
    if len({r['operation_key'] for r in rows}) != len(rows):
        raise ValueError('Duplicate operation key')
    measured = [r for r in rows if not r['warmup']]
    if len(measured) != sum(block['requests'] for block in blocks):
        raise ValueError('Some requests do not belong to a measurement block')
    if status['measured_requests'] != len(measured) or status['successful_measured_requests'] != len(measured):
        raise ValueError('Inconsistent request counts')
    for block in blocks:
        selected = [r for r in measured if (r['mode'], r['concurrency'], r['block']) == (block['mode'], block['concurrency'], block['block'])]
        if len(selected) != block['requests'] or not selected or block['elapsed_s'] <= 0:
            raise ValueError('Block records disagree with the request records')
        if not plan['seconds']:
            expected_count = max(1, plan['requests']//block['concurrency'])*block['concurrency'] if plan['requests'] else block['concurrency']
            if len(selected) != expected_count:
                raise ValueError('Unexpected request count in a fixed-size batch')
    if not plan.get('endpoints'):
        for name in ('plc-status-start.json','plc-status-end.json'):
            if read(name)['status'] != 'STATUS:RUNNING':
                raise ValueError('The local PLC state check failed')
    summary = summarize(rows, blocks, plan['seed'])
    if summary != read('summary.json'):
        raise ValueError('Recomputed statistics differ from the saved summary')
    manifest = {'measured_requests':len(measured), 'blocks':len(blocks),
        'sha256':{p.relative_to(directory).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in sorted(directory.rglob('*')) if p.is_file() and p.name != 'manifest.json'},
        'source_sha256':{name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in
                        ('scripts/run_matched_integration.py','scripts/report_matched_integration.py','experiments/opensource/runtime.py')}}
    (directory/'manifest.json').write_text(json.dumps(manifest, indent=2)+'\n', encoding='utf8')
    return plan, summary, status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directories', nargs='+')
    parser.add_argument('--write-paper', action='store_true')
    parser.add_argument('--memory-only', action='store_true', help='Report only the validated in-memory pairs and omit unfinished QBFT results.')
    args = parser.parse_args()
    validated = [validate(ROOT/d) for d in args.directories]
    if args.write_paper:
        by_chain = {plan['chain']:(plan, result, status) for plan, result, status in validated}
        chains=('memory',) if args.memory_only else ('memory','qbft')
        if set(by_chain) != set(chains) or len(validated) != len(chains):
            raise ValueError('The paper table requires a complete comparison for the selected paths')
        lines = ['% Generated from independently validated paired local runs.']
        for chain, (_, _, status) in by_chain.items():
            prefix = 'MatchedMemory' if chain == 'memory' else 'MatchedQbft'
            lines.append('\\newcommand{\\'+prefix+'Requests}{'+str(status['measured_requests'])+'}')
        table_rows=[]
        for chain in chains:
            plan, summary, _ = by_chain[chain]
            if plan['blocks'] != 10 or plan['endpoints'] or plan['seconds'] or {cell['concurrency'] for cell in summary}!={1,8,32}:
                raise ValueError('The paper table requires the local ten-block finite-batch experiment')
            prefix='MatchedMemory' if chain=='memory' else 'MatchedQbft'
            recognition=[cell['modes']['rules']['component_median_ms']['recognition'] for cell in summary]
            for suffix,value in (('RuleRecognitionMin',min(recognition)),('RuleRecognitionMax',max(recognition))):
                lines.append('\\newcommand{\\'+prefix+suffix+'}{'+f'{value:.3f}'+'}')
            for cell in summary:
                sdk, rules = (cell['modes'][mode] for mode in ('sdk','rules'))
                delta = cell['paired_block_p50_difference_ms']
                lo, hi = delta['bootstrap_95_percent_interval']
                label = 'In-memory' if chain == 'memory' else 'QBFT'
                table_rows.append(f"{label} & {cell['concurrency']} & {sdk['requests']} & {sdk['client_p50_ms']:.2f} & {rules['client_p50_ms']:.2f} & {delta['rules_minus_sdk']:.2f} [{lo:.2f}, {hi:.2f}] "+r'\\')
                name=prefix+{1:'One',8:'Eight',32:'ThirtyTwo'}[cell['concurrency']]
                for suffix,value in (('SdkMedian',sdk['client_p50_ms']),('RulesMedian',rules['client_p50_ms']),('Difference',delta['rules_minus_sdk']),('Low',lo),('High',hi)):
                    lines.append('\\newcommand{\\'+name+suffix+'}{'+f'{value:.2f}'+'}')
        lines += [r'\newcommand{\matchedintegrationrows}{%',*table_rows,'}']
        (ROOT/'paper/matched-results.tex').write_text('\n'.join(lines)+'\n', encoding='utf8')
    print(json.dumps([{'chain':p['chain'], **s} for p, _, s in validated]))


if __name__ == '__main__':
    main()
