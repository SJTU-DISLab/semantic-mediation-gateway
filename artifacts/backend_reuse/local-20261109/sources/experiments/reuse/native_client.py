"""Native Modbus/TCP client shared unchanged by every experiment arm."""
import asyncio
import struct


async def request(port: int, pdu: bytes, transaction: int = 1) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        writer.write(struct.pack(">HHHB", transaction, 0, len(pdu) + 1, 1) + pdu)
        await writer.drain()
        header = await asyncio.wait_for(reader.readexactly(7), 180)
        returned, protocol, length, unit = struct.unpack(">HHHB", header)
        if (returned, protocol, unit) != (transaction, 0, 1):
            raise ValueError("invalid Modbus response envelope")
        return await asyncio.wait_for(reader.readexactly(length - 1), 180)
    finally:
        writer.close()
        await writer.wait_closed()
