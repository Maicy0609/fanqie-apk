import sys, json, re, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    try: return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('fault', hex(cmd), e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC))); return None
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
def sf(url, headers=None, i2=0, clock=None):
    if headers is None: headers = ['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']
    if clock is not None: ld.clock = clock
    r = call(0x3000001, i2, sh, url, jni.new_stringarray(headers))
    if r is None: return None
    sp=jni.resolve(r)
    return pairs_of(sp) if sp and sp[0]=='objarray' else sp

# --- branching condition ---
for u in ['https://api.fqnovel.com/a?aid=1967', 'https://api.fqnovel.com/a?x=1', 'https://api.fqnovel.com/a?version_code=74732',
          'https://api.fqnovel.com/a?device_id=123', 'https://api.fqnovel.com/a?version_name=7.4.7.32', 'https://api.fqnovel.com/a?aid=1967&x=1']:
    d = sf(u)
    print('branch', u.split('?')[1] if '?' in u else '', '->', list(d.keys()) if isinstance(d,dict) else d)

URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
print('srand_seeds', getattr(ld,'srand_log',[]), 'rand_log', getattr(ld,'rand_log',[]))
print('=== determinism with fixed clock 1700000000')
runs=[sf(URL, clock=1700000000) for _ in range(3)]
print('srand_seeds after', getattr(ld,'srand_log',[]), 'rand_log', getattr(ld,'rand_log',[]))
for k in runs[0]:
    vals=[r.get(k) for r in runs]
    print(f'  {k}: deterministic={len(set(vals))==1} len={len(vals[0])}')
    if len(set(vals))>1:
        print('     ', vals[0][:80]); print('     ', vals[1][:80])
print('=== decoded (clock=1700000000)')
d=runs[0]
for k,v in d.items():
    try:
        b=base64.b64decode(v); print(f'  {k} b64 -> {len(b)}B {b.hex()[:160]}')
    except Exception:
        try:
            b=bytes.fromhex(v); print(f'  {k} hex -> {len(b)}B')
        except Exception: pass
