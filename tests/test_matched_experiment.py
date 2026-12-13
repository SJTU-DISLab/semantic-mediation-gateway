import json
import pytest
from scripts.run_matched_integration import endpoint_configuration, summarize


def test_serial_warmup_does_not_create_an_unmeasured_concurrency_cell():
    rows = [{'concurrency':1,'warmup':True,'mode':'sdk','client_ms':99999}]
    blocks = []
    for block, pair in enumerate(((10,11),(12,14))):
        for mode, latency in zip(('sdk','rules'),pair):
            rows.extend({'concurrency':32,'warmup':False,'mode':mode,'block':block,
                         'client_ms':latency,'success':True,'timings_ms':{}} for _ in range(32))
            blocks.append({'concurrency':32,'mode':mode,'block':block,'requests':32,'elapsed_s':1})
    result = summarize(rows,blocks,20261031)
    assert [cell['concurrency'] for cell in result] == [32]
    assert result[0]['modes']['sdk']['requests'] == 64
    assert result[0]['paired_block_p50_difference_ms']['rules_minus_sdk'] == 1.5


def test_remote_comparison_rejects_different_hosts_without_reading_keys(tmp_path):
    path = tmp_path/'endpoints.json'
    cfg = {'principal':'device-alpha','ca':'not-loaded','cert':'not-loaded','key':'not-loaded',
           'endpoints':{'sdk':[{'host':'a','port':8443}],'rules':[{'host':'b','port':8443}]}}
    path.write_text(json.dumps(cfg))
    with pytest.raises(ValueError,match='same comparison-mode'):
        endpoint_configuration(path)
    cfg['endpoints']['rules'] = cfg['endpoints']['sdk']
    path.write_text(json.dumps(cfg))
    assert endpoint_configuration(path) == cfg
