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
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
l=base64.b64decode(H['X-Ladon']); ts=int(H['X-Khronos']); L=int.from_bytes(l,'big'); M=L^((ts<<4)&0xffffffff)
print('M',hex(M),'lad',l.hex())
needles=[('Mbe',M.to_bytes(4,'big')),('Mle',M.to_bytes(4,'little')),('Mxor',(M^0xffffffff).to_bytes(4,'big'))]
for b,e,pr in ld.uc.mem_regions():
    sz=e-b+1
    if sz>16*1024*1024: continue
    try: data=bytes(ld.uc.mem_read(b,sz))
    except Exception: continue
    for name,needle in needles:
        i=0
        while True:
            i=data.find(needle,i)
            if i<0: break
            if not (data[max(0,i-16):i+16]==bytes(32)):
                lo=max(0,i-16); hi=min(len(data),i+24)
                print(name, hex(b+i), data[lo:hi].hex())
            i+=1
