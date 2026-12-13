// External compiler remains in ignored tmp/external; no upstream source edits.
import { readFileSync, writeFileSync, mkdirSync, cpSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
const root = resolve(process.argv[2] || '.');
const compiler = join(root, 'tmp/external/strucpp');
const { compile } = await import(pathToFileURL(join(compiler, 'dist/index.js')));
const source = readFileSync(join(root, 'experiments/opensource/setpoint.st'), 'utf8');
const md5 = createHash('md5').update(source).digest('hex');
const result = compile(source, { headerFileName: 'generated.hpp', md5 });
if (!result.success) throw new Error(JSON.stringify(result.errors));
const out = join(root, 'tmp/opensource-program');
mkdirSync(join(out, 'conf'), { recursive: true });
writeFileSync(join(out, 'generated.cpp'), result.cppCode);
writeFileSync(join(out, 'generated.hpp'), result.headerCode);
writeFileSync(join(out, 'generated_debug.cpp'), result.debugTableCpp);
writeFileSync(join(out, 'defines.h'), `#define PROGRAM_MD5 "${md5}"\n`);
writeFileSync(join(out, 'conf/modbus_slave.json'), JSON.stringify({
    network_configuration:{host:'0.0.0.0',port:502},
    buffer_mapping:{holding_registers:{qw_count:1024,mw_count:1024,md_count:0,ml_count:0}}
}));
cpSync(join(compiler, 'src/runtime/include'), join(out, 'strucpp_runtime/include'), {recursive:true});
console.log(JSON.stringify({success:true, output:out, compiler:'0.6.3', source_md5:md5}));
