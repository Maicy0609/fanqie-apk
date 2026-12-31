import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
headers = jni.new_stringarray(['user-agent','com.dragon.read/74732'])
def rd(addr, n):
    try: return bytes(ld.uc.mem_read(addr, n))
    except Exception: return None
try:
    call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
except UcError as e:
    print('FAULT', e)
    # dump around stack structures and heap buffers
    for name, addr, n in [('vec1@0x200fe180', 0x200fe180, 0x40), ('vec2@0x200fe170', 0x200fe170, 0x40),
                          ('buf 0x2800feb0', 0x2800feb0, 0x90), ('buf 0x2800ff30', 0x2800ff30, 0x110),
                          ('buf 0x2800ff40', 0x2800ff40, 0x100), ('buf 0x28010000', 0x28010000, 0x60)]:
        b = rd(addr, n)
        print('---', name)
        if b:
            print('  hex', b[:96].hex())
            print('  asc', ''.join(chr(c) if 32<=c<127 else '.' for c in b)[:200])
