import sys, json, re, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
clk=int(sys.argv[1]); seed=sys.argv[2] if len(sys.argv)>2 else None
mode=sys.argv[3] if len(sys.argv)>3 else 'normal'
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
if mode=='url2': URL=URL.replace('7501234567890','7509999999999')
if mode=='url3': URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&device_name=7.4.7.32&device_id=7501234567890&extra=1'
if mode=='url4': URL=URL.replace('version_name=7.4.7.32','version_name=7.4.7.33')
if mode=='url5': URL=URL+'&foo=bar'
if mode=='url6': URL=URL.replace('/reading/bookapi/book/','/reading/bookapi/other/')
if mode=='url7': URL=URL.replace('api.fqnovel.com','api2.fqnovel.com')
if mode=='url8': URL=URL.replace('version_code=74732','version_code=74733')
if mode=='url9': URL=URL.replace('aid=1967','aid=1968')
hdr=jni.new_stringarray(['user-agent','x'])
if len(sys.argv)>4: ld.heap_ptr += int(sys.argv[4],0)
if seed is not None and seed != '-':
    ld.rand_state=int(seed)&0xffffffff
ld.clock=clk
n0=len(getattr(ld,"rand_log",[]))
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
l=base64.b64decode(H['X-Ladon']); ts=int(H['X-Khronos'])
L=int.from_bytes(l,'big'); M=L ^ ((ts<<4)&0xffffffff)
med=base64.b64decode(H['X-Medusa']); print('RESULT', mode, 'M',hex(M), 'gorgon',H['X-Gorgon'][:16], 'med_head',med[:24].hex(), 'med_len',len(med), 'argus',H['X-Argus'],'hel',base64.b64decode(H['X-Helios'])[:4].hex())
