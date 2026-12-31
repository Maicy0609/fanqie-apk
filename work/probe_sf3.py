import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_CODE, UcError
from unicorn.arm64_const import *
ld, jni = boot()
print('heap after boot', hex(ld.heap_ptr))
# find allocations: record malloc map by monkeypatching heap? simpler: instrument writes
writes = []
def on_write(uc, access, address, size, value, user):
    pc = uc.reg_read(UC_ARM64_REG_PC)
    writes.append((pc, address, size, value))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x28000000, end=0x28400000)
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
jni.resolve(call(0x4000001, 0, 0, nv, None))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle = h[1]
# who wrote to 0x28005020?
print('writes to 0x28005000-0x28005060:')
for pc,a,sz,v in writes:
    if 0x28005000 <= a < 0x28005060:
        print('  ', hex(pc), hex(a), sz, hex(v & 0xFFFFFFFFFFFFFFFF))
print('total writes', len(writes))
# dump memory around 0x28004fb0 (handle) and 0x28005020
for base in (0x28004fb0, 0x28005020):
    print('mem', hex(base), [hex(x) for x in struct.unpack('<8Q', ld.uc.mem_read(base, 64))])
