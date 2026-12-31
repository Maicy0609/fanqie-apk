import sys, json, re, base64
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
hdr=jni.new_stringarray(['user-agent','x'])
def pairs_of(sp):
    out=[]
    for hh in sp[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
s_regions=[]
for b,e,pr in ld.uc.mem_regions():
    sz=e-b+1
    if sz>16*1024*1024: 
        print('skip region', hex(b), hex(e), sz); continue
    # only writable regions? check perms? include all <=16MB except code? code is ~4MB; restore code too slow but okay? skip code range 0x10000000-0x10400000 and stub pages
    if 0x10000000 <= b < 0x10400000: continue
    try:
        data=bytes(ld.uc.mem_read(b,sz))
        s_regions.append((b,sz,data))
    except Exception as ex: print('skip read',hex(b),ex)
print('snapshot regions', [(hex(b),hex(b+sz)) for b,sz,d in s_regions])
s_hp=ld.heap_ptr; s_rand=ld.rand_state
heap_snap_size=2*1024*1024
s_heap_snap=bytes(ld.uc.mem_read(0x28000000, heap_snap_size))
def run(tag, clock, randstate, url=URL):
    for b,sz,data in s_regions:
        ld.uc.mem_write(b, data)
    ld.uc.mem_write(0x28000000, s_heap_snap)
    ld.heap_ptr=s_hp; ld.rand_state=randstate; ld.clock=clock
    n0=len(ld.rand_log)
    r=call_k3(jni, 0x3000001, 0, sh, url, hdr)
    H=pairs_of(jni.resolve(r))
    print(tag, 'lad', base64.b64decode(H['X-Ladon']).hex(), 'kh', H['X-Khronos'], 'arg', base64.b64decode(H['X-Argus']).hex(), 'hr', base64.b64decode(H['X-Helios'])[:4].hex(), 'nonce', base64.b64decode(H['X-Medusa'])[20:22].hex(), 'rands', ld.rand_log[n0:])
for i in [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,31,32,63,64,100,255,256,1000,12345]:
    run('clk+%d'%i, 1700000000+i, s_rand)
