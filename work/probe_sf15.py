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
        for l in jni.log[:nlog]: print('   ', l[:200])
        return None
    print(f'--- {label}: -> {jni.resolve(r)!r}'[:200])
    for l in jni.log[:nlog]: print('   ', l[:200])
    return r
ctx = jni.new_object('android/content/Context')
call('ctx', 0x1000003, 0, 0, None, ctx)
call('cfg', 0x4000001, 0, 0, nv, None)
h = jni.resolve(call('handle', 0x4000002, 0, 0, '1967', None)); handle=h[1]
call('setFetchedDid 0x200000E', 0x200000E, 0, handle, '7501234567890', jni.alloc(('int', 0)), 10)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call('regSwitch 0xA000003', 0xA000003, 0, 0, None, sw)
call('init i=1', 0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
call('init i=2', 0x5000001, 0x20000002, 0, None, None)
headers = jni.new_stringarray(['user-agent','com.dragon.read/74732'])
r = call('security factor 0x3000001', 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers, 30)
if r:
    sp = jni.resolve(r)
    print('RESULT', sp)
    if sp and sp[0]=='objarray':
        out=[]
        for hh in sp[1]:
            s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
        print('pairs:')
        for k,v in zip(out[0::2], out[1::2]): print('  ', k, '=', v[:150] + ('...' if len(v)>150 else ''))
