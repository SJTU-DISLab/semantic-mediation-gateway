'use strict';
// An explicit, typed integration SDK using the same authenticated control service.
// It is an application dependency; ledger and FEP implementation are shared.
const http = require('http');

exports.invoke = function (endpoint, intent, functionCode, unit, address, values) {
    if (Buffer.isBuffer(values)) {
        const registers = [];
        for (let i = 0; i < values.length; i += 2) registers.push(values.readUInt16BE(i));
        values = functionCode === 6 ? registers[0] : registers;
    }
    const payload = {intent, functionCode, unit: Number(unit || 1), address, values};
    const data = Buffer.from(JSON.stringify(payload));
    return new Promise((resolve, reject) => {
        const request = http.request(endpoint, {
            method: 'POST', timeout: 120000,
            headers: {'Content-Type': 'application/json', 'Content-Length': data.length}
        }, response => {
            const parts = [];
            response.on('data', chunk => parts.push(chunk));
            response.on('end', () => {
                try {
                    const result = JSON.parse(Buffer.concat(parts).toString());
                    if (response.statusCode !== 200 || !result.ok) throw new Error(result.error || 'integration rejected');
                    const bytes = Buffer.from(result.response_hex, 'hex');
                    if (bytes[7] !== functionCode) throw new Error('Modbus response function mismatch');
                    if (functionCode === 3) {
                        const buffer = bytes.subarray(9);
                        const registers = [];
                        for (let i = 0; i < buffer.length; i += 2) registers.push(buffer.readUInt16BE(i));
                        resolve({data: registers, buffer});
                    } else resolve({address, value: values});
                } catch (error) { reject(error); }
            });
        });
        request.on('timeout', () => request.destroy(new Error('integration timeout; no automatic retry')));
        request.on('error', reject);
        request.end(data);
    });
};
