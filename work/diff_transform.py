import sys, json, re, struct, hashlib, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from aesv5_medusa import AesV5
from decode_medusa2 import SIGN_KEY, le32, sm3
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
# capture state after one warmup
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
R0=getattr(ld,'rand_state',1)
print('warm done rand_state', R0)
mk=hashlib.md5(SIGN_KEY[:16]).digest(); iv=hashlib.md5(SIGN_KEY[16:]).digest()
def decode_medusa(H, msg_len=None):
    raw=base64.b64decode(H['X-Medusa'])
    ts=struct.unpack('<I', bytes([raw[0]^5, raw[1], raw[2], raw[3]]))[0]
    a=AesV5(mk,ts); s,_=a.decrypt(raw[24:],iv)
    nonce=(raw[20]|(raw[21]<<8))|((s[-2]|(s[-1]<<8))<<16)
    high=(nonce>>16)&0xff
    sw_=((high<<11)|(nonce>>24))^(high>>5)^high
    seed=le32((~sw_)&0xFFFFFFFF)
    t=bytearray(s[9:-2])
    for i in range(len(t)): t[i]^=seed[3-(i&3)]
    t.reverse()
    return ts, nonce, bytes(t[:8]), bytes(t[8:]), bytes(s)

def find_proto():
    lo,hi=0x28000000, ld.heap_ptr
    data=bytes(ld.uc.mem_read(lo, hi-lo))
    MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
    pat=b'\x0a\x10'+MAGIC
    idxs=[]; i=0
    while True:
        i=data.find(pat,i)
        if i<0: break
        idxs.append(i); i+=1
    if not idxs: return None
    return data[idxs[-1]:idxs[-1]+0x800]

def run(tag, url, clock, rand):
    ld.clock=clock; ld.rand_state=rand
    r=call_k3(jni, 0x3000001, 0, sh, url, jni.new_stringarray(['user-agent','x']))
    sp=jni.resolve(r)
    out=[]
    for hh in sp[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    H=dict(zip(out[0::2], out[1::2]))
    ts,nonce,flags,rest,srcb=decode_medusa(H)
    proto=find_proto()[:len(rest)]
    print(tag, 'ts',ts,'nonce',hex(nonce),'restlen',len(rest),'H-Argus',H['X-Argus'],'H-Ladon',H['X-Ladon'])
    return H, rest, proto

URL_A='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
URL_B='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=750123456789X'
# use clock/rand same to isolate URL diff (but note internal state might advance)
H1,r1,m1=run('A', URL_A, 1700000000, R0)
H2,r2,m2=run('B', URL_B, 1700000000, R0)
print('msg1==proto1?', len(m1), len(m2))
print('msg diff idx:', [i for i in range(min(len(m1),len(m2))) if m1[i]!=m2[i]][:40])
print('rest diff idx:', [i for i in range(min(len(r1),len(r2))) if r1[i]!=r2[i]][:60])
print('msg1[:40]', m1[:40].hex())
print('msg2[:40]', m2[:40].hex())
