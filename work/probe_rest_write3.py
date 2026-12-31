import sys, json, re, struct, hashlib, base64, collections
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *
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
ld.clock=1700000000; ld.rand_state=1
evs=[]
def on_write(uc, access, address, size, value, user):
    evs.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value & 0xFFFFFFFFFFFFFFFF))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x28012110, end=0x28012110+684)
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
logs=[e for e in getattr(ld,'memcpy_log',[]) if 0x28012110 <= e[0] < 0x28012110+684]
import pickle
pickle.dump(evs, open('/tmp/rest_evs.pkl','wb'))
print('memcpy hits', len(logs), [(hex(a),hex(b),c,hex(d)) for a,b,c,d in logs[:20]])
print('events', len(evs))
pcs=collections.Counter(e[0] for e in evs)
print('top pcs', [(hex(k),v) for k,v in pcs.most_common(15)])
for e in evs[:40]:
    print(f'  pc={e[0]:#x} addr={e[1]:#x} off={e[1]-0x28012110} size={e[2]} val={e[3]:#x}')
print('...')
for e in evs[-10:]:
    print(f'  pc={e[0]:#x} off={e[1]-0x28012110} size={e[2]} val={e[3]:#x}')
