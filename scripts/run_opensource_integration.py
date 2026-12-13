"""Execute FUXA's real Modbus driver against OpenPLC in four integrations."""
from __future__ import annotations
import argparse
import asyncio
import difflib
import hashlib
import json
import subprocess
import struct
import sys
import time
from pathlib import Path
import requests

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'src')]
from experiments.opensource.runtime import Runtime
from experiments.opensource.plc_status import require_running
from experiments.opensource.explicit_bridge import ExplicitBridge
from experiments.integration.metrics import churn, leaves, object_changes
from intent_gateway.intent import LogisticMondrianConformal
from intent_gateway.models import COMMAND_EXECUTION,SERVICE_ACCESS
from intent_gateway.native_modbus import AgentSequence,NativeModbusAgent
from intent_gateway.policy import DeviceProfile
from intent_gateway.protocol import OperationEnvelope,ProtocolObservation,identifier_hash
from intent_gateway.protocol import canonical_json
from dataclasses import asdict

FUXA='/usr/src/app/FUXA/server/runtime/devices/modbus/'
STATES=('initial','register_change','bulk_write','endpoint_change')
VALUES=(29,71,113)


def dump(path,value):
    path.write_text(json.dumps(value,ensure_ascii=False,indent=2)+'\n',encoding='utf8')


def docker(*args):
    return subprocess.check_output(['docker',*map(str,args)],text=True,encoding='utf8',stderr=subprocess.STDOUT).strip()


def model_assets(output):
    rows=[]
    def samples(units,phase):
        observations,labels=[],[]
        for unit in units:
            for fc in (3,6,16):
                for index in range(16):
                    payload={'unit_id':unit,'address':unit*16+index}
                    # Calibration covers the configured 0..200 operating range;
                    # the final confirmation values remain withheld.
                    value=(unit*97+index*17)%201
                    while value in VALUES:
                        value=(value+1)%201
                    payload['quantity' if fc==3 else 'value' if fc==6 else 'values']=2 if fc==3 else value if fc==6 else [value]
                    resource=f'openplc/unit:{unit}/holding:{payload["address"]}'
                    envelope=OperationEnvelope(identifier_hash('training'),1,index+1,'modbus/tcp','excluded',resource,f'FC{fc:02d}',payload)
                    observation=ProtocolObservation.from_envelope(envelope)
                    label=SERVICE_ACCESS if fc==3 else COMMAND_EXECUTION
                    observations.append(observation)
                    labels.append(label)
                    rows.append({'phase':phase,'unit':unit,'function':fc,'resource':resource,'payload':payload,'label':label})
        return observations,labels
    training,training_labels=samples(range(10,18),'training')
    calibration,calibration_labels=samples(range(30,34),'calibration')
    model=LogisticMondrianConformal(alpha=.025,epochs=250,learning_rate=.25,l2=.0001,model_version='fuxa-protocol-v1')
    model.fit(training,training_labels)
    model.calibrate(calibration,calibration_labels,version='fuxa-protocol-v1')
    dump(output/'recognition-data.json',rows)
    dump(output/'model.json',{'version':model.model_version,'labels':model.labels,'vocabulary':model.vocabulary,
                             'weights':model.weights.tolist(),'bias':model.bias.tolist(),'thresholds':model.thresholds})
    return model,{'training':len(training),'calibration':len(calibration),'test_unit':1,
                  'separation':'training units 10..17, calibration 30..33; OpenPLC exposes unit 1 only. Confirmation registers 1028..1031 and values 29/71/113 are disjoint from diagnostic registers 1024..1027/values 13/47/101; confirmation values excluded from generated training/calibration writes',
                  'scope':'generated protocol training; independent real FUXA driver evaluation, not industrial-trace learning'}


def project(mode,state):
    port=15022 if mode in {'native','sdk'} else 15021 if state=='endpoint_change' else 15020
    address=1030 if state=='register_change' else 1028
    property={'address':f'host.docker.internal:{port}','slaveid':'1','timeout':120000 if mode!='native' else 2000,
              'forceFC16':state=='bulk_write','connectionOption':'TcpPort'}
    if mode=='sdk':
        property['integrationEndpoint']=f"http://host.docker.internal:{19021 if state=='endpoint_change' else 19020}/invoke"
    tags={}
    for offset,name in enumerate(('setpoint','observed')):
        tags[name]={'id':name,'name':name,'type':'UInt16','address':str(address+offset+1),
                    'memaddress':'400000','value':0}
    return {'version':'1.00','devices':{'openplc':{'id':'openplc','name':'OpenPLC setpoint','type':'ModbusTCP',
                  'enabled':True,'polling':1000 if mode=='native' else 5000,'property':property,'tags':tags}},
            'server':{'id':'0','name':'FUXA Server','type':'FuxaServer','property':{},'polling':1000},
            'hmi':{'views':[]},'recipes':[],'ar':{'enabled':False,'markers':[]}}


async def run(args):
    output=ROOT/args.output
    output.mkdir(parents=True,exist_ok=False)
    dump(output/'plc-status-start.json',await asyncio.to_thread(require_running,ROOT))
    original=(ROOT/'tmp/fuxa-image-modbus.js').read_text(encoding='utf8')
    upstream=(ROOT/'tmp/external/fuxa/server/runtime/devices/modbus/index.js').read_text(encoding='utf8')
    if original!=upstream:
        raise RuntimeError('FUXA image source does not match pinned upstream source after newline normalization')
    modified=original.replace("var ModbusRTU;","var ModbusRTU;\nconst integrationSdk = require('./fuxa-sdk');",1)
    replacements={
        'client.readHoldingRegisters(start, size)':"integrationSdk.invoke(data.property.integrationEndpoint, 'SERVICE_ACCESS', 3, data.property.slaveid, start, size)",
        'client.writeRegister(start, value)':"integrationSdk.invoke(data.property.integrationEndpoint, 'COMMAND_EXECUTION', 6, data.property.slaveid, start, value)",
        'client.writeRegisters(start, value)':"integrationSdk.invoke(data.property.integrationEndpoint, 'COMMAND_EXECUTION', 16, data.property.slaveid, start, value)"}
    for old,new in replacements.items():
        if modified.count(old)!=1:
            raise RuntimeError('upstream SDK patch precondition changed: '+old)
        modified=modified.replace(old,new,1)
    patched=ROOT/'tmp/fuxa-sdk-driver.js'
    patched.write_text(modified,encoding='utf8',newline='\n')
    patch=''.join(difflib.unified_diff(original.splitlines(True),modified.splitlines(True),
                fromfile='upstream/server/runtime/devices/modbus/index.js',tofile='sdk/server/runtime/devices/modbus/index.js'))
    (output/'fuxa-sdk.patch').write_text(patch,encoding='utf8')
    model,training=model_assets(output)
    runtime=await asyncio.to_thread(Runtime,ROOT/'tmp'/('opensource-'+output.name),chain=args.chain,learned=model)
    await runtime.start(('sdk','rules','learned'))
    dump(output/'versions.json',json.loads((ROOT/'experiments/opensource/versions.json').read_text(encoding='utf8')))
    dump(output/'policy-initial.json',json.loads(canonical_json({'devices':{name:asdict(profile) for name,profile in runtime.policy.devices.items()},
         'services':{name:asdict(policy) for name,policy in runtime.policy.service_policies.items()}})))
    sequence=AgentSequence(runtime.directory/'agent.sqlite')
    dump(output/'plan.json',{'modes':args.modes.split(','),'states':STATES,'writes_per_state':3,'values':VALUES,'phase':'independent confirmation',
         'diagnostic_reference':'artifacts/local_supplement/development/fuxa-openplc-20261031',
         'source':'FUXA 1.3.5 + OpenPLC v4.3.1',
         'comparison':'typed SDK against the same gateway/FEP control service; not direct in-process Web3 contract integration',
         'acceptance':'HTTP driver invocation, PLC doubled readback, one FEP write for each integrated call, expected type and finalization',
         'counts':'application call-site line additions+removals; SDK/helper/agent implementation separate; JSON leaf changes versus native task',
         'training':training,'pipeline':runtime.metadata})
    session=requests.Session()
    session.trust_env=False
    base='http://127.0.0.1:18811/api/'
    async def api(method,path,**kwargs):
        response=await asyncio.to_thread(session.request,method,base+path,timeout=180,**kwargs)
        response.raise_for_status()
        return response.json() if response.content else None
    rows=[]
    configurations={}
    agents=[]
    bridges=[]
    try:
        for mode in args.modes.split(','):
            source=patched if mode=='sdk' else ROOT/'tmp/fuxa-image-modbus.js'
            await asyncio.to_thread(docker,'cp',source,'intent-local-fuxa:'+FUXA+'index.js')
            if mode=='sdk':
                await asyncio.to_thread(docker,'cp',ROOT/'experiments/opensource/fuxa-sdk.js','intent-local-fuxa:'+FUXA+'fuxa-sdk.js')
            else:
                await asyncio.to_thread(docker,'exec','intent-local-fuxa','sh','-c','rm -f /usr/src/app/FUXA/server/runtime/devices/modbus/fuxa-sdk.js')
            await asyncio.to_thread(docker,'restart','intent-local-fuxa')
            for _ in range(90):
                try:
                    await api('GET','project')
                    break
                except requests.RequestException:
                    await asyncio.sleep(.5)
            if mode in {'rules','learned'}:
                for port in (15020,15021):
                    agent=NativeModbusAgent(runtime.clients[mode].send,sequence,timeout_s=150)
                    await agent.start('0.0.0.0',port)
                    agents.append(agent)
            if mode=='sdk':
                for port in (19020,19021):
                    bridge=ExplicitBridge(runtime.clients[mode],sequence)
                    await bridge.start(port)
                    bridges.append(bridge)
            for state in STATES:
                cfg=project(mode,state)
                configurations[mode,state]=cfg
                configured_at=time.time()*1000
                update=asyncio.create_task(api('POST','project',json=cfg))
                # Project persistence precedes FUXA's internal device restart. A
                # fresh process also isolates pooled Modbus sockets between variants.
                await asyncio.wait({update},timeout=2)
                if update.done():
                    await update
                await asyncio.to_thread(docker,'restart','intent-local-fuxa')
                try:
                    await update
                except requests.RequestException:
                    pass  # Restart closes the old HTTP connection; persisted config is checked below.
                # Wait for a real completed poll, not a guessed driver startup delay.
                for _ in range(120):
                    try:
                        ready=await api('GET','getTagValue',params={'ids':json.dumps(['setpoint','observed'])})
                    except requests.RequestException:
                        await asyncio.sleep(.5)
                        continue
                    saved=await api('GET','project')
                    if saved.get('devices')==cfg['devices'] and len(ready)==2 and all(item.get('ts',0)>=configured_at and item.get('value') is not None for item in ready):
                        break
                    await asyncio.sleep(.5)
                else:
                    raise RuntimeError('FUXA driver did not become ready')
                for value in VALUES:
                    marker=len(runtime.events)
                    start=time.perf_counter()
                    await api('POST','setTagValue',json={'tags':[{'id':'setpoint','value':value}]})
                    actual=None
                    for _ in range(100):
                        actual=await api('GET','getTagValue',params={'ids':json.dumps(['setpoint','observed'])})
                        values={item['id']:item.get('value') for item in actual}
                        if values.get('setpoint')==value and values.get('observed')==2*value:
                            break
                        await asyncio.sleep(.2)
                    writes=[event for event in runtime.events[marker:] if event['envelope']['function'] in {'FC06','FC16'}]
                    passed=(values.get('setpoint')==value and values.get('observed')==2*value)
                    if mode!='native':
                        passed=passed and len(writes)==1 and writes[0]['executed'] and writes[0]['reason']=='finalized_success' and writes[0]['candidates']==[COMMAND_EXECUTION]
                    row={'mode':mode,'state':state,'value':value,'observed':values,'gateway_writes':len(writes),
                         'operation_key':writes[0]['operation_key'] if len(writes)==1 else None,
                         'passed':bool(passed),'http_write_and_poll_readback_ms':(time.perf_counter()-start)*1000}
                    rows.append(row)
                    dump(output/'checks.json',rows)
                    print(json.dumps(row),flush=True)
                    if not passed:
                        raise RuntimeError('open-source application acceptance failed')
            # An operational policy update is external configuration in every integrated approach.
            if mode!='native':
                before_values=await api('GET','getTagValue',params={'ids':json.dumps(['setpoint','observed'])})
                original_profile=runtime.policy.devices['device-alpha']
                runtime.policy.devices['device-alpha']=DeviceProfile(2,original_profile.services)
                marker=len(runtime.events)
                try:
                    await api('POST','setTagValue',json={'tags':[{'id':'setpoint','value':123}]})
                except requests.HTTPError:
                    pass
                denied_at=time.time()*1000
                read_marker=len(runtime.events)
                fresh_readback=False
                readback_event=None
                for _ in range(100):
                    after_values=await api('GET','getTagValue',params={'ids':json.dumps(['setpoint','observed'])})
                    fresh_reads=[event for event in runtime.events[read_marker:] if event['envelope']['function']=='FC03' and event['executed']]
                    if fresh_reads and len(after_values)==2 and all(item.get('ts',0)>denied_at and item.get('value') is not None for item in after_values):
                        readback_event=fresh_reads[-1]
                        raw=bytes.fromhex(readback_event['backend_response_hex'])
                        if raw[9:]!=struct.pack('>HH',113,226):
                            break
                        fresh_readback=True
                        break
                    await asyncio.sleep(.2)
                denied=[event for event in runtime.events[marker:] if event['envelope']['function'] in {'FC06','FC16'}]
                passed=(fresh_readback and len(denied)==1 and not denied[0]['executed'] and denied[0]['reason']=='insufficient_trust_level'
                        and [item['value'] for item in before_values]==[item['value'] for item in after_values])
                runtime.policy.devices['device-alpha']=original_profile
                rows.append({'mode':mode,'state':'policy_update','passed':passed,'reason':denied[0]['reason'] if denied else 'no invocation',
                             'fresh_readback':fresh_readback,'denial_completed_at_ms':denied_at,'readback':after_values,
                             'readback_operation_key':readback_event['operation_key'] if readback_event else None})
                dump(output/'checks.json',rows)
                if not passed:
                    raise RuntimeError('policy update acceptance failed')
            await api('POST','project',json={**project('native','initial'),'devices':{}})
            for agent in agents:
                await agent.close()
            for bridge in bridges:
                await bridge.close()
            agents,bridges=[],[]
        config_output=output/'configurations'
        config_output.mkdir()
        metrics=[]
        for (mode,state),cfg in configurations.items():
            dump(config_output/f'{mode}-{state}.json',cfg)
            native=project('native',state)
            metrics.append({'mode':mode,'state':state,'application_source_churn':churn(original.splitlines(),modified.splitlines())['churn'] if mode=='sdk' and state=='initial' else 0,
                'deployment_delta_from_native':object_changes(leaves(native),leaves(cfg)),
                'maintenance_config_changes':object_changes(leaves(project(mode,'initial')),leaves(cfg))})
        dump(output/'effort.json',metrics)
        dump(output/'plc-status-end.json',await asyncio.to_thread(require_running,ROOT))
        dump(output/'summary.json',{'passed':sum(r['passed'] for r in rows),'checks':len(rows),'training':training,
             'application_source_churn':{'native':0,'sdk':churn(original.splitlines(),modified.splitlines())['churn'],'rules':0,'learned':0},
             'sdk_call_sites':3,'sdk_dependency_files':1,
             'additional_implementation_nonblank_lines':{str(p.relative_to(ROOT)):sum(bool(line.strip()) for line in p.read_text(encoding='utf8').splitlines()) for p in [ROOT/'experiments/opensource/fuxa-sdk.js',ROOT/'experiments/opensource/explicit_bridge.py',ROOT/'src/intent_gateway/native_modbus.py']},
             'fuxa_image_version':docker('exec','intent-local-fuxa','node','-p',"require('./package.json').version"),
             'source_normalized_sha256':hashlib.sha256(original.encode()).hexdigest(),
             'maintenance_result':'all three integrations reuse their driver/agent without source edits; common FUXA configuration changes remain necessary'})
    finally:
        with (output/'gateway-events.jsonl').open('w',encoding='utf8') as stream:
            stream.writelines(json.dumps(event,separators=(',',':'))+'\n' for event in runtime.events)
        for agent in agents:
            await agent.close()
        for bridge in bridges:
            await bridge.close()
        await runtime.close()
        sequence.close()
        await asyncio.to_thread(docker,'cp',ROOT/'tmp/fuxa-image-modbus.js','intent-local-fuxa:'+FUXA+'index.js')
        await asyncio.to_thread(docker,'exec','intent-local-fuxa','sh','-c','rm -f /usr/src/app/FUXA/server/runtime/devices/modbus/fuxa-sdk.js')
        await asyncio.to_thread(docker,'restart','intent-local-fuxa')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True)
    parser.add_argument('--chain',choices=('memory','qbft'),default='memory')
    parser.add_argument('--modes',default='native,sdk,rules,learned')
    asyncio.run(run(parser.parse_args()))
