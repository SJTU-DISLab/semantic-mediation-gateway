"""Time the actual upstream stock method, including the selected HTTP path."""
import concurrent.futures
import json
from pathlib import Path
import sys
import threading
import time

from inventree.api import InvenTreeAPI
from inventree.stock import StockItem


def main():
    config = json.loads(Path(sys.argv[1]).read_text())
    token = json.loads(Path(config['credentials']).read_text())['token']
    barrier = threading.Barrier(config['concurrency'] + 1)

    def worker(worker_id):
        api = InvenTreeAPI(config['url'], token=token, timeout=180)
        # Establish and validate each client before the measured stock calls.
        api.get(f"stock/{config['items'][worker_id]}/")
        barrier.wait(timeout=60)
        records = []
        for index in range(config['requests'] // config['concurrency']):
            identifier = f"{config['label']}-{worker_id}-{index}"
            start = time.perf_counter()
            try:
                StockItem.addStockItems(api, [{'pk': config['items'][worker_id], 'quantity': 1}],
                                       notes=identifier)
                result = {'success': True}
            except Exception as error:
                result = {'success': False, 'error_type': type(error).__name__}
            records.append({'id': identifier, 'worker': worker_id,
                            'client_ms': (time.perf_counter() - start) * 1000, **result})
            if not result['success']:
                break  # Never resend an uncertain non-idempotent stock mutation.
        return records

    with concurrent.futures.ThreadPoolExecutor(max_workers=config['concurrency']) as pool:
        futures = [pool.submit(worker, i) for i in range(config['concurrency'])]
        barrier.wait(timeout=60)
        started = time.perf_counter()
        records = [record for future in futures for record in future.result()]
        elapsed = time.perf_counter() - started
    Path(config['output']).write_text(json.dumps({'records': records, 'elapsed_s': elapsed}, indent=2))
    print(json.dumps({'requests': len(records), 'successes': sum(r['success'] for r in records)}))


if __name__ == '__main__':
    main()
