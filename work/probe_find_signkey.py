import sys, json, re, struct, hashlib, base64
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
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
raw=base64.b64decode(H['X-Medusa']); ct=raw[24:]
print('raw len',len(raw),'raw tail', raw[-8:].hex(), 'ct len',len(ct))
print('ct tail', ct[-6:].hex())
# scan all memory for repeated 32-byte substring with 4-byte gap: mem[p:p+32]==mem[p+36:p+68]
for b,e,pr in ld.uc.mem_regions():
    if (e-b)>64*1024*1024: continue
    try: data=bytes(ld.uc.mem_read(b,e-b+1))
    except Exception: continue
    n=len(data)
    # use 16-byte mini test to reduce cost
    for p in range(0, n-68):
        if data[p:p+8]==data[p+36:p+44] and data[p+8:p+16]==data[p+44:p+52] and data[p+24:p+32]==data[p+60:p+68]:
            # verify full 32
            if data[p:p+32]==data[p+36:p+68]:
                print('found 68B pattern at', hex(b+p), 'mid', data[p+32:p+36].hex(), 'key', data[p:p+32].hex())
    # also pattern key||nonce4||key with gap 0? already; scan 32-byte block whose md5 halves maybe
# scan for 16-byte repeated with 0 gap (two hashes?) not useful
