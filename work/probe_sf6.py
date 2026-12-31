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
def call(label, cmd, i2=0, j=0, s=None, obj=None, nlog=0):
    jni.log.clear()
    try:
        r = call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print(f'--- {label}: FAULT {type(e).__name__} {e} pc={ld.uc.reg_read(UC_ARM64_REG_PC):#x}')
        for l in jni.log[:nlog]: print('   ', l)
        return None
    print(f'--- {label}: -> {jni.resolve(r)!r}'[:400])
    for l in jni.log[:nlog]: print('   ', l)
    return r
ctx = jni.new_object('android/content/Context')
call('set context 0x1000003', 0x1000003, 0, 0, None, ctx, 12)
call('cfg 0x4000001', 0x4000001, 0, 0, nv, None, 12)
h = jni.resolve(call('handle 0x4000002', 0x4000002, 0, 0, '1967', None))
handle = h[1] if h and h[0]=='long' else 0
print('handle', hex(handle))
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
call('security factor 0x3000001', 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers, 40)
