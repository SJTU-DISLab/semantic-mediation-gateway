from intent_gateway.parser import parse_raw_http, parse_trace_record


def test_parse_raw_http_json_body():
    raw = "\n".join(
        [
            "POST /api/image/upload HTTP/1.1",
            "Host: private-cloud.local",
            "Content-Type: application/json",
            "",
            '{"device_address":"0x0000000000000000000000000000000000000001","auth_level":2,"image":"abc"}',
        ]
    )

    method, path, protocol, headers, body = parse_raw_http(raw)

    assert method == "POST"
    assert path == "/api/image/upload"
    assert protocol == "HTTP/1.1"
    assert headers["Host"] == "private-cloud.local"
    assert body["auth_level"] == 2


def test_parse_trace_record_preserves_labels():
    record = {
        "request_id": "req-1",
        "timestamp": 1.0,
        "src_ip": "192.168.1.2",
        "dst_ip": "10.0.0.10",
        "label": "WRITE_DIGEST",
        "scenario": "digest_anchor",
        "attack": "normal",
        "encrypted": False,
        "raw_request": "\n".join(
            [
                "POST /api/data/anchor HTTP/1.1",
                "Host: private-cloud.local",
                "",
                '{"device_address":"0x0000000000000000000000000000000000000001","auth_level":2}',
            ]
        ),
    }

    request = parse_trace_record(record)

    assert request.expected_intent == "WRITE_DIGEST"
    assert request.path == "/api/data/anchor"
    assert request.device_address.endswith("0001")
