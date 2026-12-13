"""Prepare the local FUXA and OpenPLC tests with pinned sources and images. No cloud APIs are used."""
from __future__ import annotations
import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
import requests

ROOT=Path(__file__).resolve().parents[1]
VERSIONS=json.loads((ROOT/'experiments/opensource/versions.json').read_text(encoding='utf8'))


def command(*args,cwd=ROOT):
    return subprocess.check_output(list(map(str,args)),cwd=cwd,text=True,encoding='utf8',stderr=subprocess.STDOUT).strip()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-only',action='store_true')
    args=parser.parse_args()
    if args.check_only:
        print(json.dumps({'docker':command('docker','version','--format','{{.Server.Version}}'),
            'repositories':{name:(ROOT/'tmp/external'/name).exists() for name in VERSIONS},
            'contract_artifact':(ROOT/'artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json').exists()},indent=2))
        return
    (ROOT/'tmp/external').mkdir(parents=True,exist_ok=True)
    for name,version in VERSIONS.items():
        directory=ROOT/'tmp/external'/name
        if not directory.exists():
            command('git','clone','--depth','1','--branch',version['tag'],version['repository'],directory)
        if command('git','rev-parse','HEAD',cwd=directory)!=version['commit']:
            raise RuntimeError('Unexpected source revision for '+name)
    compiler=ROOT/'tmp/external/strucpp'
    if not (compiler/'dist/index.js').exists():
        npm='npm.cmd' if os.name=='nt' else 'npm'
        command(npm,'ci','--ignore-scripts','--no-audit','--no-fund',cwd=compiler)
        command(npm,'run','build:tsc-only',cwd=compiler)
    for name,ports,extras in (
        ('fuxa',['127.0.0.1:18811:1881'],[]),
        ('openplc',['127.0.0.1:18443:8443','127.0.0.1:15022:502'],['--cap-add=SYS_NICE','--cap-add=SYS_RESOURCE'])):
        container='intent-local-'+name
        existing=command('docker','ps','-a','--filter','name=^/'+container+'$','--format','{{.Names}}')
        if not existing:
            image=VERSIONS[name]['image']
            command('docker','pull',image)
            bindings=[token for port in ports for token in ['-p',port]]
            command('docker','run','-d','--name',container,'--label','intent-gateway.experiment=local-supplement',*extras,*bindings,image)
        else:
            inspected=json.loads(command('docker','inspect',container))[0]
            if inspected['Config'].get('Labels',{}).get('intent-gateway.experiment')!='local-supplement':
                raise RuntimeError('An unrelated container already uses the name '+container)
            if inspected['Config']['Image']!=VERSIONS[name]['image']:
                raise RuntimeError('The image differs from the pinned version for '+container)
            command('docker','start',container)
    command('docker','compose','-f','deploy/local/docker-compose.dependencies.yml','-f','deploy/local/docker-compose.qbft.yml','up','-d')
    session=requests.Session()
    session.trust_env=False
    for _ in range(90):
        try:
            plugins=session.get('http://127.0.0.1:18811/api/plugins',timeout=3)
            plugins.raise_for_status()
            break
        except requests.RequestException:
            time.sleep(1)
    plugin=next(item for item in plugins.json() if item['name']=='modbus-serial')
    if not plugin['current']:
        installed=session.post('http://127.0.0.1:18811/api/plugins',json={'params':{**plugin,'version':'8.0.19'}},timeout=180)
        installed.raise_for_status()
    elif plugin['current']!='8.0.19':
        raise RuntimeError('Unexpected FUXA Modbus plugin version')
    command('docker','cp','intent-local-fuxa:/usr/src/app/FUXA/server/runtime/devices/modbus/index.js',ROOT/'tmp/fuxa-image-modbus.js')
    native=(ROOT/'tmp/fuxa-image-modbus.js').read_text(encoding='utf8')
    if native!=(ROOT/'tmp/external/fuxa/server/runtime/devices/modbus/index.js').read_text(encoding='utf8'):
        raise RuntimeError('The installed FUXA driver differs from the pinned upstream source')
    subprocess.run([sys.executable,'scripts/prepare_openplc_program.py'],cwd=ROOT,check=True)
    print('Local dependencies, pinned versions, and the PLC program are ready. Test keys and credentials stay in tmp/.')


if __name__=='__main__':
    main()
