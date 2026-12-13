"""Prepare reproducible SDK patches and application middleware build context."""
from __future__ import annotations
import ast
import json
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT/'tmp/external/inventree'
CLIENT = ROOT/'tmp/external/inventree-python'
FIXTURES = ROOT/'experiments/inventree'
BUILD = ROOT/'tmp/inventree/build'


def replace_once(path, old, new):
    value = path.read_text(encoding='utf-8')
    if new in value:
        return
    if value.count(old) != 1:
        raise ValueError(f'unexpected upstream hook in {path}')
    path.write_text(value.replace(old, new), encoding='utf-8', newline='\n')


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    front = APP/'src/frontend'
    shutil.copyfile(FIXTURES/'intentGateway.ts', front/'src/intentGateway.ts')
    replace_once(front/'lib/types/Forms.tsx', 'export interface ApiFormProps {',
                 "export interface ApiFormProps {\n  gatewayIntent?: 'COMMAND_EXECUTION' | 'ASSET_TRANSFER';")
    form = front/'src/components/forms/ApiForm.tsx'
    replace_once(form, "import { useApi } from '../../contexts/ApiContext';",
                 "import { gatewayHeaders } from '../../intentGateway';\nimport { useApi } from '../../contexts/ApiContext';")
    replace_once(form, "'Content-Type': hasFiles ? 'multipart/form-data' : 'application/json'",
                 "...gatewayHeaders(props.gatewayIntent),\n        'Content-Type': hasFiles ? 'multipart/form-data' : 'application/json'")
    # A workflow's consensus timeout is explicit SDK configuration, not a
    # transparent speedup. Native clients keep their own existing timeouts.
    replace_once(form, 'timeout: timeout,', 'timeout: props.gatewayIntent ? 180000 : timeout,')
    stock = front/'src/forms/StockForms.tsx'
    replace_once(stock, "import { api } from '../App';", "import { stockIntent } from '../intentGateway';\nimport { api } from '../App';")
    replace_once(stock, '    url: endpoint,\n    fields: fields,',
                 '    url: endpoint,\n    gatewayIntent: stockIntent(endpoint),\n    fields: fields,')
    shutil.copyfile(FIXTURES/'intent_gateway_sdk.py', CLIENT/'inventree/intent_gateway_sdk.py')
    py = CLIENT/'inventree/stock.py'
    replace_once(py, '        return api.post(url, data=data)',
                 "        from .intent_gateway_sdk import stock_post\n        intent = 'ASSET_TRANSFER' if method == 'transfer' else 'COMMAND_EXECUTION'\n        return stock_post(api, url, data, intent=intent)")
    for name, path, files in [('web-sdk', APP, ['src/frontend/lib/types/Forms.tsx',
            'src/frontend/src/components/forms/ApiForm.tsx', 'src/frontend/src/forms/StockForms.tsx']),
            ('python-sdk', CLIENT, ['inventree/stock.py'])]:
        diff = subprocess.check_output(['git', '-C', str(path), 'diff', '--no-ext-diff', '--', *files])
        (BUILD/(name+'.patch')).write_bytes(diff)
    settings = ast.parse((APP/'src/backend/InvenTree/InvenTree/settings.py').read_text(encoding='utf-8'))
    middleware = next(ast.literal_eval(node.value.args[1]) for node in settings.body
                      if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'MIDDLEWARE' for t in node.targets))
    (BUILD/'middleware-config.json').write_text(json.dumps({'middleware': ['intent_middleware.IntentMiddleware'] + middleware}, indent=2), encoding='utf-8')
    for name in ['intent_middleware.py', 'Dockerfile.middleware']:
        shutil.copyfile(FIXTURES/name, BUILD/name)
    print(json.dumps({'web_patch': str(BUILD/'web-sdk.patch'), 'python_patch': str(BUILD/'python-sdk.patch'), 'middleware_hook': 'supported CONFIG.middleware'}, indent=2))


if __name__ == '__main__':
    main()
