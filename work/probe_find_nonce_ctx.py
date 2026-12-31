import sys, json, re, struct, hashlib, base64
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
ld.clock=1700000000; ld.rand_state=1
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
regions=[]
for b,e,pr in ld.uc.mem_regions():
    sz=e-b+1
    if b in (0x20000000,0x28000000) or (0x20000000<=b<0x20200000) or (0x28000000<=b<0x28100000):
        regions.append((b,e+1))
print('regions', [(hex(b),hex(e)) for b,e in regions])
needles=[b'\x47\x4b\x00\x00', b'\x4b\x47', b'\x00\x00\x4b\x47']
for b,e in regions:
    data=bytes(ld.uc.mem_read(b,e-b))
    for needle in needles[:1]:
        i=0
        while True:
            i=data.find(needle,i)
            if i<0: break
            p=i
            ctxb=data[max(0,p-40):min(len(data),p+44)]
            print('hit', hex(b+p), ctxb.hex())
            i+=1
