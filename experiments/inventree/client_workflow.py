"""Exercise the real upstream Python StockItem API; no gateway-aware driver calls."""
import json
import os
import sys
import time
from pathlib import Path
from inventree.api import InvenTreeAPI
from inventree.stock import StockItem

config = json.loads(Path(sys.argv[1]).read_text())
credentials = json.loads(Path(config['credentials']).read_text())
api = InvenTreeAPI(config['url'], token=credentials['token'], timeout=180)
items = config['items']
operations = [
    ('add', lambda: StockItem.addStockItems(api, [{'pk': items[0], 'quantity': 7}], notes='intent experiment add')),
    ('remove', lambda: StockItem.removeStockItems(api, [{'pk': items[0], 'quantity': 3}], notes='intent experiment remove')),
    ('count', lambda: StockItem.countStockItems(api, [{'pk': items[0], 'quantity': 19}], notes='intent experiment count')),
    ('transfer', lambda: StockItem.transferStockItems(api, [{'pk': items[0], 'quantity': 19}], config['location'], notes='intent experiment transfer')),
    ('batch_add', lambda: StockItem.addStockItems(api, [{'pk': pk, 'quantity': 2} for pk in items], notes='intent experiment batch')),
]
records = []
for name, execute in operations:
    start = time.perf_counter()
    response = execute()
    elapsed = (time.perf_counter()-start)*1000
    state = [api.get(f'stock/{pk}/') for pk in items]
    records.append({'operation': name, 'response': response, 'client_ms': elapsed,
                    'state': [{'pk': s['pk'], 'quantity': str(s['quantity']), 'location': s['location']} for s in state]})
Path(config['output']).write_text(json.dumps(records, indent=2))
print(json.dumps({'client': 'official-python', 'operations': len(records)}))
