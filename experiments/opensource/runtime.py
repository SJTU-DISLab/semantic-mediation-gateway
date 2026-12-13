"""Shared local pipeline for application integration and matched experiments."""
from __future__ import annotations
import asyncio
import json
import threading
import time
from pathlib import Path

import psycopg
from psycopg import sql
from web3 import Web3
from web3.middleware import geth_poa_middleware

from experiments.run_local_prototype import _write_certificate_bundle
from intent_gateway.backends import ModbusTCPAdapter
from intent_gateway.crypto import EthereumSigner
from intent_gateway.durable import PostgreSQLDurableStore, SQLiteDurableStore
from intent_gateway.fep import FencingExecutionProxy
from intent_gateway.finality import Web3FinalizedReservationReader
from intent_gateway.gateway import Gateway
from intent_gateway.ingress import MTLSIngress, DeviceAgentClient, create_client_ssl_context, create_server_ssl_context
from intent_gateway.intent import DeclaredIntentRecognizer, RuleIntentRecognizer
from intent_gateway.policy import DeviceProfile, SafeSetPolicyEngine
from intent_gateway.reservation import InMemoryReservationLedger, Web3ReservationClient
from intent_gateway.transport import MTLSFEPServer, RemoteFEPClient
from scripts.run_cloud_role import gateway_result, service_policies
from scripts.run_qbft_fep_integration import transact, normalize_receipt, ARTIFACT, ACCOUNTS

DSN = 'host=127.0.0.1 port=15432 dbname=intent_gateway user=gateway password=prototype-only-change-me'


class Runtime:
    def __init__(self, directory: Path, *, chain='memory', backend_port=15022, learned=None, serialization_retries=12,
                 backend=None, policies=None, recognizer=None):
        directory.mkdir(parents=True, exist_ok=False)
        self.directory = directory
        self.chain = chain
        self.signer = EthereumSigner(ACCOUNTS['gatewayA']['privateKey'])
        self.fep_signer = EthereumSigner(ACCOUNTS['fep']['privateKey'])
        self.ca, self.server_cert, self.server_key, self.client_cert, self.client_key = _write_certificate_bundle(directory/'tls')
        fca, fserver, fserver_key, fclient, fclient_key = _write_certificate_bundle(
            directory/'fep-tls',client_name='gateway-a',server_name='fep.local')
        policies = service_policies() if policies is None else policies
        self.recognizer = recognizer
        self.policy = SafeSetPolicyEngine(
            {'device-alpha':DeviceProfile(3, frozenset(policies))}, policies,
            trusted_issuers=frozenset({'local-test-ca'}), context_signer_addresses=frozenset({self.signer.address}))
        self.schema = 'supplement_'+str(time.time_ns())
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(sql.SQL('CREATE SCHEMA {}').format(sql.Identifier(self.schema)))
        self.store = PostgreSQLDurableStore(lambda:psycopg.connect(DSN, options='-c search_path='+self.schema),
                                            serialization_retries=serialization_retries)
        self.store.initialize()
        self.gateway_store = SQLiteDurableStore(directory/'gateway.sqlite')
        self.metadata = {'chain':chain, 'storage':'PostgreSQL FEP / SQLite gateway',
                         'transport':'mTLS ingress and mTLS FEP on loopback',
                         'backend':'OpenPLC Modbus/TCP', 'lease_s':180, 'certificate_ttl_s':120,
                         'postgresql_serialization_retries':serialization_retries,
                         'fep_tls_client_cn':'gateway-a', 'ingress_tls_client_cn':'device-alpha'}
        finality = None
        if chain == 'qbft':
            w3 = Web3(Web3.HTTPProvider('http://127.0.0.1:18545'))
            w3.middleware_onion.inject(geth_poa_middleware, layer=0)
            if not w3.is_connected() or w3.eth.chain_id != 1337:
                raise RuntimeError('local QBFT chain 1337 is required')
            artifact = json.loads(ARTIFACT.read_text())
            admin = EthereumSigner(ACCOUNTS['admin']['privateKey'])
            receipt = transact(w3, admin, w3.eth.contract(abi=artifact['abi'],bytecode=artifact['bytecode']).constructor())
            contract = w3.eth.contract(address=receipt.contractAddress, abi=artifact['abi'])
            setup = [normalize_receipt(receipt)]
            for call in (contract.functions.setGateway(self.signer.address,True),
                         contract.functions.setFepSigner(self.fep_signer.address,True),
                         contract.functions.publishPolicy(bytes.fromhex(self.policy.policy_root[2:]),1,
                             int(w3.eth.get_block('latest').timestamp),int(time.time())+86400)):
                setup.append(normalize_receipt(transact(w3,admin,call)))
            self.ledger = Web3ReservationClient('http://127.0.0.1:18545',ARTIFACT,contract.address,
                                               self.signer,receipt_timeout_s=180)
            finality = Web3FinalizedReservationReader([f'http://127.0.0.1:{p}' for p in range(18545,18549)],
                                                      ARTIFACT,contract.address,quorum=3)
            self.metadata.update(contract=contract.address,setup_transactions=setup,validators=4)
        else:
            self.ledger = InMemoryReservationLedger(trusted_fep_addresses=frozenset({self.fep_signer.address}))
        self.backend = backend or ModbusTCPAdapter('127.0.0.1',backend_port,timeout_s=10)
        self.fep = FencingExecutionProxy(self.store,self.fep_signer,{'http' if backend else 'modbus':self.backend},
                                        trusted_gateway_addresses=frozenset({self.signer.address}),
                                        reservations=self.ledger,finality_reader=finality)
        self.server = MTLSFEPServer('127.0.0.1',0,create_server_ssl_context(str(fca),str(fserver),str(fserver_key)),self.fep,
                                    allowed_client_common_names=frozenset({'gateway-a'}))
        self.thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.remote = RemoteFEPClient('127.0.0.1',self.server.server.server_address[1],
                                     create_client_ssl_context(str(fca),str(fclient),str(fclient_key)),timeout_s=180)
        self.gateways = {}
        self.ingresses = []
        self.clients = {}
        self.learned = learned
        self.events = []

    def server_ssl(self):
        return create_server_ssl_context(str(self.ca),str(self.server_cert),str(self.server_key))

    def client_ssl(self):
        return create_client_ssl_context(str(self.ca),str(self.client_cert),str(self.client_key))

    def gateway(self, mode, declared=None):
        key = (mode,declared)
        if key not in self.gateways:
            recognizer = DeclaredIntentRecognizer(declared) if mode == 'sdk' else self.learned if mode == 'learned' else self.recognizer or RuleIntentRecognizer()
            if recognizer is None:
                raise ValueError('learned model must be supplied')
            self.gateways[key] = Gateway('gateway-a',self.signer,recognizer,self.policy,self.ledger,self.remote,
                                          self.gateway_store,lease_s=180,certificate_ttl_s=120)
        return self.gateways[key]

    async def start(self, modes=('sdk','rules')):
        for mode in modes:
            async def handle(context,envelope,declared=None,_mode=mode):
                result = await asyncio.to_thread(self.gateway(_mode,declared).execute,context,envelope)
                self.events.append({'mode':_mode,'envelope':envelope.to_dict(),**gateway_result(result)})
                return gateway_result(result)
            ingress = MTLSIngress(self.server_ssl(),self.signer,handle,accept_declared_intent=mode=='sdk')
            server = await ingress.start()
            self.ingresses.append(ingress)
            self.clients[mode] = DeviceAgentClient('127.0.0.1',server.sockets[0].getsockname()[1],self.client_ssl(),'device-alpha')

    async def close(self):
        for ingress in self.ingresses:
            await ingress.close()
        await asyncio.to_thread(self.server.close)
        self.gateway_store.close()
        # Drop only the isolated schema created by this instance; evidence is exported first.
        with psycopg.connect(DSN, autocommit=True) as connection:
            connection.execute(sql.SQL('DROP SCHEMA {} CASCADE').format(sql.Identifier(self.schema)))
