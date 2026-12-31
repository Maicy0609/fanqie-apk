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
    print(f'--- {label}: -> {jni.resolve(r)!r}'[:300])
    for l in jni.log[:nlog]: print('   ', l)
    return r
ctx = jni.new_object('android/content/Context')
call('set context 0x1000003', 0x1000003, 0, 0, None, ctx)
call('cfg 0x4000001', 0x4000001, 0, 0, nv, None)
h = jni.resolve(call('handle 0x4000002', 0x4000002, 0, 0, '1967', None)); handle = h[1]
print('handle', hex(handle))
# i=2 init (WsChannel) flags 0x20000002
call('init i=2 flags 0x20000002', 0x5000001, 0x20000002, 0, None, None, 20)
# i=1 init with http/ws callback pairs flags 0x10000002
sa = jni.new_stringarray(['http_callback','12345','ws_callback','67890'])
call('init i=1 flags 0x10000002', 0x5000001, 0x10000002, 0, None, sa, 40)
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
call('security factor 0x3000001', 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers, 50)
