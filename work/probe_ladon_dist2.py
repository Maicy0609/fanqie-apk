import sys, json, re, struct, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
sh = jni.security_handle
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
def pairs_of(sp):
    out=[]
    for hh in sp[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
R0=getattr(ld,'rand_state',1)
print('R0', R0)
from collections import Counter
n0=len(ld.syscall_log) if hasattr(ld,'syscall_log') else 0
ld.clock=1700000000; ld.rand_state=R0
call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
tail=ld.syscall_log[n0:]
print('syscall numbers after sf:', Counter(x[2] if isinstance(x,tuple) else x for x in tail))
for i in range(2):
    ld.clock=1700000000; ld.rand_state=R0
    n0=len(getattr(ld,'rand_log',[]))
    r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
    H=pairs_of(jni.resolve(r))
    lad=base64.b64decode(H['X-Ladon']); hel=base64.b64decode(H['X-Helios'])
    arg=base64.b64decode(H['X-Argus'])
    med=base64.b64decode(H['X-Medusa'])
    print(i, 'khronos', H['X-Khronos'], 'argus', arg.hex(), 'ladon', lad.hex(), 'helios_r', hel[:4].hex(), 'med_nonce', med[20:22].hex(), 'rands', ld.rand_log[n0:])
