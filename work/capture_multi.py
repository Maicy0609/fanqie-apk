import sys, json, re, base64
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
R0 = ld.rand_state if hasattr(ld,'rand_state') else 1
def sf(url, headers=None, clock=1700000000, rand=None):
    if rand is None: rand = R0
    ld.clock = clock; ld.rand_state = rand
    if headers is None: headers=['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']
    r = call(0x3000001, 0, sh, url, jni.new_stringarray(headers))
    sp=jni.resolve(r)
    return pairs_of(sp) if sp and sp[0]=='objarray' else sp
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
samples={}
for i in range(4):
    n0=len(getattr(ld,'rand_log',[]))
    h=sf(URL, clock=1700000000+i*100, rand=1+i*777)
    samples[f's{i}'] = {'url': URL, 'headers': h, 'rand': getattr(ld,'rand_log',[])[n0:]}
    print(i, 'rands', samples[f's{i}']['rand'])
    print('  argus', __import__('base64').b64decode(h['X-Argus']).hex(), 'ladon', __import__('base64').b64decode(h['X-Ladon']).hex(), 'helios', __import__('base64').b64decode(h['X-Helios'])[:4].hex(), 'gorgon', h['X-Gorgon'][:16], 'medusa', __import__('base64').b64decode(h['X-Medusa'])[20:24].hex())
json.dump(samples, open('v041003_multi.json','w'), indent=1)
print('saved', [(k, v['headers'].get('X-Khronos')) for k,v in samples.items()])
