import sys, json, re, struct, base64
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
jni.trace_all=True
ld.clock=1700000000
jni.log.clear()
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
sp=jni.resolve(r)
out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
print('headers', H.keys())
print('--- NewStringUTF logs:')
for l in jni.log:
    if 'NewStringUTF' in l: print('  ', l[:160])
lad=base64.b64decode(H['X-Ladon'])
print('ladon bytes', lad.hex())
# search heap+stack for ladon bytes and for base64 string
regions=[('heap',0x28000000,ld.heap_ptr),('stack',0x200f0000,0x20100000)]
b64=H['X-Ladon'].encode()
for nm,lo,hi in regions:
    data=bytes(ld.uc.mem_read(lo, hi-lo))
    for pat,label in ((lad,'raw'),(b64,'b64')):
        i=0; hits=[]
        while True:
            i=data.find(pat,i)
            if i<0: break
            hits.append(hex(lo+i)); i+=1
        print(nm,label,'hits',hits[:10])
        if hits and nm=='heap':
            a=int(hits[0],16); print('   context', data[a-lo-32:a-lo+48].hex())
