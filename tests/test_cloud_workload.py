from scripts.run_cloud_workload import operation


def test_smoke_modbus_address_is_valid_independently_of_operation_counter():
    item = operation(107_544, "modbus")

    assert item.monotonic_counter == 107_544
    assert item.resource_scope == "holding-register:47544"
    assert item.payload["address"] == 47_544
    assert 0 <= item.payload["value"] <= 65_535
