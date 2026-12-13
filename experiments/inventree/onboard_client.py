"""An unchanged inventory consumer using the official upstream client."""
import json
import sys
from pathlib import Path
from inventree.api import InvenTreeAPI
from inventree.stock import StockItem

config = json.loads(Path(sys.argv[1]).read_text())
credentials = json.loads(Path(config['credentials']).read_text())
api = InvenTreeAPI(config['url'], token=credentials['token'], timeout=180)
try:
    response = StockItem.addStockItems(api, [{'pk': config['items'][0], 'quantity': 1}], notes='new unchanged consumer')
    result = {'accepted': response is not None}
except Exception as exc:
    response = getattr(exc, 'response', None)
    detail = exc.args[0] if exc.args and isinstance(exc.args[0], dict) else {}
    result = {'accepted': False, 'error_type': type(exc).__name__,
              'http_status': response.status_code if response is not None else detail.get('status_code')}
Path(config['onboard_output']).write_text(json.dumps(result, indent=2))
