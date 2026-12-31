import sys, json, re, struct, base64, collections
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
vals=[]
for i in range(24):
    ld.clock=1700000000
    r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
    H=pairs_of(jni.resolve(r))
    lad=base64.b64decode(H['X-Ladon'])
    vals.append((lad, ld.clock, ld.heap_ptr, H['X-Khronos'], base64.b64decode(H['X-Helios'])[:4].hex(), H['X-Gorgon'][:8]))
    print(i, lad.hex(), 'clk',ld.clock, 'heap',hex(ld.heap_ptr), 'kh',H['X-Khronos'], 'hr',vals[-1][4])
# bit stats
print('--- per-bit counts across', len(vals))
for bit in range(32):
    c=sum((v[0][bit//8]>>(bit%8))&1 for v in vals)
    print(f'{bit}:{c}', end=' ')
print()
# correlation pairs
import json
json.dump([[v[0].hex(), v[1], v[2], v[3], v[4], v[5]] for v in vals], open('/tmp/ladon_samples.json','w'))
print('byte dist:')
for b in range(4):
    print(b, collections.Counter(v[0][b] for v in vals).most_common())
# check relation byte0 vs byte3
print('b0,b3 pairs', collections.Counter((v[0][0],v[0][3]) for v in vals).most_common())
