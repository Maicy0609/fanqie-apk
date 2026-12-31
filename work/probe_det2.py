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
R0 = None
print('srand_log after init', getattr(ld,'srand_log',None), 'rand_log', getattr(ld,'rand_log',None))
def pairs_of(spec):
    out=[]
    for hh in spec[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))
def sf(url, headers=None, i2=0, clock=1700000000, rand=None):
    if rand is None: rand = R0
    if headers is None: headers=['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']
    ld.clock = clock; ld.rand_state = rand
    r = call(0x3000001, i2, sh, url, jni.new_stringarray(headers))
    sp=jni.resolve(r)
    return pairs_of(sp) if sp and sp[0]=='objarray' else sp
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
warm=sf(URL, rand=1)
R0=ld.rand_state
print('after warmup: rand_state', R0, 'srand_log', ld.srand_log, 'rand_log', ld.rand_log)
a=sf(URL); b=sf(URL)
print('same rand/clock -> equal?', a==b)
for k in a:
    if a[k]!=b.get(k):
        print('  DIFF', k, '\n    A', a[k][:80], '\n    B', b[k][:80])
        try:
            ba=base64.b64decode(a[k]); bb=base64.b64decode(b[k])
            print('    bytes A', ba[:32].hex(), '\n    bytes B', bb[:32].hex())
        except Exception: pass
# vary clock
print('--- vary clock (rand fixed)')
c=sf(URL, clock=1700000000); d=sf(URL, clock=1700000100)
for k in c:
    print('  ', k, 'same' if c[k]==d[k] else 'CHANGED')
    if c[k]!=d[k]:
        try:
            bc=base64.b64decode(c[k]); bd=base64.b64decode(d[k])
            diff=[i for i in range(min(len(bc),len(bd))) if bc[i]!=bd[i]]
            print('      byte diffs', diff[:20], 'len', len(bc), len(bd))
            print('      C', bc[:48].hex()); print('      D', bd[:48].hex())
        except Exception:
            print('      C', c[k][:60], 'D', d[k][:60])
