"""Typed SDK transport. The caller, not the bridge, chooses the operation type."""
from __future__ import annotations
import asyncio
import json
from intent_gateway.native_modbus import AgentSequence
from intent_gateway.protocol import OperationEnvelope, identifier_hash


class ExplicitBridge:
    def __init__(self, client, sequence: AgentSequence):
        self.client, self.sequence = client, sequence
        self.server = None

    async def start(self, port):
        self.server = await asyncio.start_server(self.handle,'0.0.0.0',port)

    async def close(self):
        self.server.close()
        await self.server.wait_closed()

    async def handle(self, reader, writer):
        try:
            headers = (await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),10)).decode('ascii')
            if not headers.startswith('POST '):
                raise ValueError('POST required')
            length = next(int(line.split(':',1)[1]) for line in headers.split('\r\n') if line.lower().startswith('content-length:'))
            if not 0 < length <= 65536:
                raise ValueError('invalid content length')
            item = json.loads(await asyncio.wait_for(reader.readexactly(length),10))
            fc = int(item['functionCode'])
            if fc not in {3,6,16}:
                raise ValueError('SDK fixture supports FC03/FC06/FC16')
            epoch,counter = self.sequence.next()
            payload = {'unit_id':int(item['unit']), 'address':int(item['address'])}
            payload['quantity' if fc==3 else 'value' if fc==6 else 'values'] = item['values']
            envelope = OperationEnvelope(identifier_hash('device-alpha'),epoch,counter,'modbus/tcp',
                'plc-read' if fc==3 else 'plc-command',f"openplc/unit:{item['unit']}/holding:{item['address']}",
                f'FC{fc:02d}',payload)
            response = await self.client.send(envelope,declared_intent=item['intent'])
            result = response.get('result',{})
            if not response.get('ok') or not result.get('executed') or result.get('backend_response_hex') is None:
                raise ValueError(result.get('reason',response.get('error','rejected')))
            status,body = 200,{'ok':True,'response_hex':result['backend_response_hex']}
        except Exception as error:
            status,body = 400,{'ok':False,'error':str(error)}
        encoded = json.dumps(body).encode()
        writer.write(f'HTTP/1.1 {status} Result\r\nContent-Type: application/json\r\nContent-Length: {len(encoded)}\r\nConnection: close\r\n\r\n'.encode()+encoded)
        await writer.drain()
        writer.close()
        await writer.wait_closed()
