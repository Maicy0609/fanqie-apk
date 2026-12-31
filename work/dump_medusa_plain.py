import sys, json, re, struct, hashlib, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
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
ld.clock = 1700000000
r = call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']))
sp=jni.resolve(r)
out=[]; 
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
print('headers:', list(H.keys()))
import json as _json
_json.dump({'headers': H, 'url': URL}, open('medusa_plain_run.json','w'))
heap_lo, heap_hi = 0x28000000, ld.heap_ptr
data = bytes(ld.uc.mem_read(heap_lo, heap_hi-heap_lo))
MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
idxs=[]
i=0
while True:
    i=data.find(MAGIC, i)
    if i<0: break
    idxs.append(i); i+=1
print('MAGIC hits in heap:', [hex(heap_lo+i) for i in idxs])
# also search for "v04.10.03-ml-android"
i=data.find(b'v04.10.03-ml-android')
print('v04.10.03-ml-android at', hex(heap_lo+i) if i>=0 else None)
# find start of proto: search backward near MAGIC for 0x0a 0x10 MAGIC
for i in idxs:
    print('context before MAGIC:', data[max(0,i-8):i+24].hex())
# dump 0x200 bytes before each MAGIC hit
for i in idxs[:2]:
    lo=max(0,i-0x180); hi=min(len(data), i+0x200)
    chunk=data[lo:hi]
    open('medusa_heap_%x.bin'%i,'wb').write(chunk)
    print('dumped', hex(heap_lo+lo), len(chunk))
# also search for proto start: 0a 10 MAGIC
pat=b'\x0a\x10'+MAGIC
i=data.find(pat)
print('0a10+MAGIC at', hex(heap_lo+i) if i>=0 else None, 'len after', len(data)-i if i>=0 else 0)
if i>=0:
    # dump big chunk from there
    chunk=data[i:i+0x600]
    open('medusa_proto_bin.bin','wb').write(chunk)
    print('saved medusa_proto_bin.bin', len(chunk))
# verify helios with lc 1394812046
import sys
sys.path.insert(0,'.')
from analyze_v041003 import ladon_encrypt
hb=base64.b64decode(H['X-Helios'])
print('helios bytes', hb.hex())
for lc in (1394812046, 1611921764, 646637794):
    outb=ladon_encrypt(1700000007, lc, 1967, hb[:4])
    print(' ladon lc', lc, 'match', outb==hb, outb.hex()[:48])
