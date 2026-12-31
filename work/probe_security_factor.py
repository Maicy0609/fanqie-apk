import sys, json, re
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)

print('cfg ->', jni.resolve(call(0x4000001, 0, 0, nv, None)))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None))
handle = h[1] if h and h[0]=='long' else 0
print('handle', hex(handle))

def dump(spec):
    out=[]
    if spec and spec[0]=='objarray':
        for hh in spec[1]:
            sp=jni.resolve(hh)
            out.append(sp[1] if sp and sp[0]=='string' else repr(sp))
    return out

headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)','x-tt-trace-id','00-1234'])
from unicorn import UcError
from unicorn.arm64_const import UC_ARM64_REG_PC
try:
    r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
except (UcError, RuntimeError) as e:
    print('FAULT', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
    for l in jni.log[:80]: print('  ', l)
    raise SystemExit
spec = jni.resolve(r)
arr = dump(spec)
print('0x3000001 ->', r, 'len', len(arr))
for k,v in zip(arr[0::2], arr[1::2]):
    print('   ', k, '=', v[:120] + ('...' if len(v)>120 else ''))
print('--- log ---')
for l in jni.log[:60]: print('  ', l)
