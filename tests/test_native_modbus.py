import asyncio
import struct
from dataclasses import replace
import pytest
from intent_gateway.native_modbus import AgentSequence, NativeModbusAgent, ModbusRequestError, decode_pdu
from intent_gateway.protocol import IntentAssessment
from intent_gateway.models import SERVICE_ACCESS
from intent_gateway.gateway import Gateway


def test_sequence_survives_restart_and_concurrent_native_transaction_reuse(tmp_path):
    async def scenario():
        path=tmp_path/'sequence.sqlite'
        sequence=AgentSequence(path)
        first=sequence.next()
        sequence.close()
        sequence=AgentSequence(path)
        assert sequence.next()==(first[0],first[1]+1)
        envelopes=[]
        async def send(envelope):
            envelopes.append(envelope)
            pdu=struct.pack('>BHH',6,10,7)
            response=struct.pack('>HHHB',999,0,len(pdu)+1,1)+pdu
            return {'ok':True,'result':{'executed':True,'backend_response_hex':response.hex()}}
        agent=NativeModbusAgent(send,sequence)
        await agent.start(port=0)
        port=agent.server.sockets[0].getsockname()[1]
        request=struct.pack('>HHHBBHH',42,0,6,1,6,10,7)
        for _ in range(2):
            reader,writer=await asyncio.open_connection('127.0.0.1',port)
            writer.write(request)
            await writer.drain()
            assert await reader.readexactly(len(request))==request
            writer.close()
            await writer.wait_closed()
        assert envelopes[0].operation_key()!=envelopes[1].operation_key()
        await agent.close()
        sequence.close()
    asyncio.run(scenario())


def test_timeout_does_not_retry_write(tmp_path):
    async def scenario():
        calls=[]
        async def send(envelope):
            calls.append(envelope)
            await asyncio.sleep(1)
        sequence=AgentSequence(tmp_path/'sequence.sqlite')
        agent=NativeModbusAgent(send,sequence,timeout_s=.02)
        await agent.start(port=0)
        reader,writer=await asyncio.open_connection('127.0.0.1',agent.server.sockets[0].getsockname()[1])
        writer.write(struct.pack('>HHHBBHH',1,0,6,1,6,10,7))
        await writer.drain()
        assert (await reader.readexactly(9))[-2:]==bytes([0x86,4])
        assert len(calls)==1
        writer.close()
        await writer.wait_closed()
        await agent.close()
        sequence.close()
    asyncio.run(scenario())


@pytest.mark.parametrize('pdu',[b'\x03',struct.pack('>BHH',3,65535,2),struct.pack('>BHH',5,1,1),b'\x10\x00\x00\x00\x02\x02\x00\x01'])
def test_invalid_native_payload_is_rejected_before_key_allocation(pdu):
    with pytest.raises(ModbusRequestError):
        decode_pdu(1,pdu)


def test_bulk_and_read_round_trip_fields():
    assert decode_pdu(1,b'\x10\x00\x07\x00\x02\x04\x00\x05\x00\x09')==(16,{'unit_id':1,'address':7,'values':[5,9]})
    assert decode_pdu(2,b'\x03\x00\x07\x00\x02')==(3,{'unit_id':2,'address':7,'quantity':2})


def test_zero_padded_native_write_is_high_risk_even_if_caller_declares_read():
    from test_verifiable_protocol import envelope
    assessment=IntentAssessment((SERVICE_ACCESS,),{SERVICE_ACCESS:1},0,'explicit','v1','v1')
    assert Gateway._is_high_risk(envelope(),assessment)
