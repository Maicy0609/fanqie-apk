import sys, json, re, struct, hashlib, base64, pickle
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_WRITE
from unicorn.arm64_const import *
from aesv5_medusa import AesV5
from decode_medusa2 import SIGN_KEY, le32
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
    evs.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value & 0xffffffffff))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x28012110, end=0x28012110+684)
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
raw=base64.b64decode(H['X-Medusa'])
ts=struct.unpack('<I', bytes([raw[0]^5, raw[1], raw[2], raw[3]]))[0]
mk=hashlib.md5(SIGN_KEY[:16]).digest(); iv=hashlib.md5(SIGN_KEY[16:]).digest()
a=AesV5(mk,ts); s,_=a.decrypt(raw[24:],iv)
nonce=(raw[20]|(raw[21]<<8))|((s[-2]|(s[-1]<<8))<<16)
high=(nonce>>16)&0xff
sw_=((high<<11)|(nonce>>24))^(high>>5)^high
seed=le32((~sw_)&0xFFFFFFFF)
t0=bytearray(s[9:-2])
for i in range(len(t0)): t0[i]^=seed[3-(i&3)]
t0.reverse()
rest=bytes(t0[8:])
# heap proto in same run
lo,hi=0x28000000, ld.heap_ptr
data=bytes(ld.uc.mem_read(lo,hi-lo))
MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
i=data.find(b'\x0a\x10'+MAGIC)
proto=data[i:i+684]
print('proto found', hex(lo+i), 'len', len(proto))
# reconstruct from writes
L=684
w=[(a-0x28012110,v) for pc,a,sz,v in evs if pc==0x10187654]
print('writes', len(w))
t=bytearray(L); rr=bytearray(L)
for off,v in w[:L]: t[off]=v&0xff
for off,v in w[L:L+L]: rr[off]=v&0xff
rr[0]=w[-1][1]&0xff
print('rr==rest?', bytes(rr)==rest, 'diff', len([1 for a,b in zip(rr,rest) if a!=b]))
print('ts',ts,'khronos',H['X-Khronos'])

# search for full rest and slices in memory
data2=bytes(ld.uc.mem_read(0x28000000, ld.heap_ptr-0x28000000))
for label,needle in [('rest[:16]',rest[:16]),('rest[440:460]',rest[440:460]),('rest[600:620]',rest[600:620]),('rest[660:684]',rest[660:684])]:
    hits=[]; j=0
    while True:
        j=data2.find(needle,j)
        if j<0: break
        hits.append(0x28000000+j); j+=1
    print(label, [hex(h) for h in hits[:10]])
pickle.dump({'w':w,'proto':proto,'rest':rest,'t':bytes(t),'rr':bytes(rr),'ts':ts,'nonce':nonce,'seed':seed,'src':s,'headers':H}, open('/tmp/transform_pair.pkl','wb'))
