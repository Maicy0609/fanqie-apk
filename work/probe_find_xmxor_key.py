import sys, json, re, struct, hashlib, base64, pickle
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
    evs.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value & 0xffffffff))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x28012110, end=0x28012110+684)
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
# get true rr and msg
L=684
w=[(a-0x28012110,v&0xff) for pc,a,sz,v in evs if pc==0x10187654]
t=bytearray(L); rr=bytearray(L)
for off,v in w[:L]: t[off]=v
for off,v in w[L:L+L]: rr[off]=v
rr[0]=w[-1][1]
lo,hi=0x28000000, ld.heap_ptr
heap=bytes(ld.uc.mem_read(lo,hi-lo))
MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
i=heap.find(b'\x0a\x10'+MAGIC)
msg=heap[i:i+L]
# compute candidate pair sets
def fwd(v,d0,d1):
    x=(((v<<4)|(v>>4))&0xff); x=(x+d0)&0xff; x=((~x)&0xff)^d1
    x=(((x<<3)|(x>>5))&0xff); x=(x+d1)&0xff; x=x^d0; return (~x)&0xff
cands=[]
for c in range(8):
    ss=None
    for i in range(c,L,8):
        v=msg[i]; tgt=t[L-1-i]
        if ss is None:
            ss={(d0,d1) for d0 in range(256) for d1 in range(256) if fwd(v,d0,d1)==tgt}
        else:
            ss={(d0,d1) for d0,d1 in ss if fwd(v,d0,d1)==tgt}
    cands.append(ss)
print('cands', [len(s) for s in cands], [sorted(s) for s in cands])
def match(mem, p):
    if p+32>len(mem): return False
    for c in range(8):
        at=(c*4)&28
        if (mem[p+at],mem[p+at+1]) not in cands[c]: return False
    return True
# scan all mem regions
hits=[]
for b,e,pr in ld.uc.mem_regions():
    if (e-b) > 64*1024*1024: continue
    try: data=bytes(ld.uc.mem_read(b,e-b+1))
    except Exception: continue
    for p in range(0,len(data)-31):
        if match(data,p):
            hits.append((b+p, data[p:p+32].hex()))
print('key candidates in memory:', len(hits))
for a,h in hits[:20]: print(hex(a), h)
# also check if candidate key hashes from sm3 variants match
