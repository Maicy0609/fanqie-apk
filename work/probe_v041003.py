import sys, json, re, base64, binascii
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

def sf(url, headers=None, i2=0):
    if headers is None:
        headers = ['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']
    r = call(0x3000001, i2, sh, url, jni.new_stringarray(headers))
    if r is None: return None
    sp=jni.resolve(r)
    return pairs_of(sp) if sp and sp[0]=='objarray' else sp

URL = 'https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
print('=== run A (clock default)')
a1 = sf(URL)
for k,v in a1.items():
    extra=''
    if re.fullmatch('[0-9a-fA-F]+', v) and len(v)%2==0:
        extra = ' hexlen=%d' % (len(v)//2)
    else:
        try:
            b = base64.b64decode(v); extra = ' b64len=%d %s' % (len(b), b[:16].hex())
        except Exception: pass
    print(f'  {k}: len={len(v)}{extra}')
    print('    ', v[:100])
print('=== run B (same, immediately)')
a2 = sf(URL)
for k in sorted(set(a1)|set(a2)):
    print(f'  {k}: same={a1.get(k)==a2.get(k)}')
print('=== clock fixed experiment')
for clock in (1700000000, 1700000001, 1700000100):
    ld.clock = clock
    d = sf(URL)
    print('clock set', clock, 'khronos', d.get('X-Khronos'), 'argus', d.get('X-Argus'), base64.b64decode(d.get('X-Argus','')).hex() if d.get('X-Argus') else '', 'ladon', d.get('X-Ladon'), base64.b64decode(d.get('X-Ladon','')).hex() if d.get('X-Ladon') else '')
