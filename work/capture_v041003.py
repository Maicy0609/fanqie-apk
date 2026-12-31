import sys, json, re, os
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
def pairs_of(spec):
    out=[]
    for hh in spec[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))
def sf(url, headers=None, clock=1700000000):
    if headers is None: headers=['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']
    ld.clock = clock
    r = call_k3(jni, 0x3000001, 0, sh, url, jni.new_stringarray(headers))
    sp=jni.resolve(r)
    return pairs_of(sp) if sp and sp[0]=='objarray' else sp
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
d = sf(URL)
out = {'url': URL, 'headers': d, 'lic_len': len(lic)}
json.dump(out, open('v041003_capture.json','w'), indent=1)
print('captured keys:', list(d.keys()), 'medusa len', len(d.get('X-Medusa','')))
from collections import Counter
c=Counter(v[2] for v in ld.syscall_log if isinstance(v, tuple))
print('svc numbers:', dict(c))
print('rand-ish stub hits:', {k:v for k,v in ld.stub_hits.items() if k in ('rand','srand','time','getrandom','getenv')})
print('file_log:', getattr(ld,'file_log',[])[-10:])
print('srand/rand hits:', ld.stub_hits.get('srand'), ld.stub_hits.get('rand'), 'rand_log tail', getattr(ld,'rand_log',[])[-8:])
