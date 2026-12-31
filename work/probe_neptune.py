import sys, json, re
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
        print('  fault', hex(cmd), e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC))); return None
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
sh = jni.security_handle
print('security_handle', hex(sh), '4000002', hex(jni.resolve(call(0x4000002,0,0,'1967',None))[1]))

def pair_list(spec):
    if not (spec and spec[0]=='objarray'): return str(spec)[:120]
    out=[]
    for hh in spec[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return list(zip(out[0::2], out[1::2]))

def try_sf(url, headers, i2=0):
    arr = jni.new_stringarray(headers) if headers is not None else None
    r = call(0x3000001, i2, sh, url, arr)
    sp = jni.resolve(r) if r else None
    print(f'URL={url[:70]} i2={i2} -> {pair_list(sp)}')
    return sp

H = ['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)','accept-encoding','gzip','x-tt-trace-id','00-1']
for url in [
    'https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890',
    'https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/directory/?aid=1967',
    'https://reading.snssdk.com/reading/bookapi/book/?aid=1967',
    'http://api.fqnovel.com/x',
    'https://api.fqnovel.com/reading/bookapi/book/',
]:
    try_sf(url, H)
print('--- i2 values')
for i2 in (0,1,2,3):
    try_sf('https://api.fqnovel.com/reading/bookapi/book/', H, i2)
print('--- ws 0x6000001')
try:
    r = call_k3(jni, 0x6000001, 0, sh, None, jni.new_stringarray(['x','y'] + H + ['wss://frontier.snssdk.com/ws']))
    print('ws ->', pair_list(jni.resolve(r)))
except (UcError, RuntimeError) as e:
    print('ws fault', e, hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
