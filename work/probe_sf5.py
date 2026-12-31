import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
jni.resolve(call(0x4000001, 0, 0, nv, None))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle = h[1]
writes=[]
def on_write(uc, access, address, size, value, user):
    if 0x200fd000 <= address < 0x20100000:
        writes.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x200fd000, end=0x20100000)
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
try:
    r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
    print('ret', hex(r))
except (UcError, RuntimeError) as e:
    print('FAULT', e)
for pc,ad,sz,v in writes[-60:]:
    print(f'  pc={pc:#x} -> {ad:#x} sz={sz} val={v & 0xFFFFFFFFFFFFFFFF:#x}')
