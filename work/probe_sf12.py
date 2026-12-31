import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
sa = jni.new_stringarray(['http_callback','12345','ws_callback','67890'])
call(0x5000001, 0x10000002, 0, None, sa)

def dump_pairs(spec):
    if not (spec and spec[0]=='objarray'): return None
    out=[]
    for hh in spec[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return list(zip(out[0::2], out[1::2]))

def try_headers(hs):
    arr = jni.new_stringarray(hs)
    jni.log.clear()
    try:
        r = call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', arr)
        sp = jni.resolve(r)
        print('OK', r, 'pairs:', dump_pairs(sp) if sp else sp)
        return True
    except (UcError, RuntimeError) as e:
        print('FAULT', e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)), 'jnilog', len(jni.log))
        return False

sets = [
    ['user-agent','com.dragon.read/74732'],
    ['user-agent','com.dragon.read/74732','host','api.fqnovel.com'],
    ['host','api.fqnovel.com'],
    ['user-agent','com.dragon.read/74732','x-tt-trace-id','00-1','cookie','sess=1'],
    ['user-agent','com.dragon.read/74732','x-ss-req-ticket','1700000000000','x-khronos','1700000000','x-argus','x','x-ladon','y','x-gorgon','z','x-ss-stub','w'],
    [],
]
for hs in sets:
    print('trying', hs[:4], '...')
    if try_headers(hs): break
