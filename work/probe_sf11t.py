import sys, json, re
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
jni.trace_all=True
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    try: return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('FAULT', hex(cmd), type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
        for i in (0,1,2,3,9,10,19,20,28,29,30):
            print(f'  x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}')
        x0=ld.uc.reg_read(UC_ARM64_REG_X0)
        if 0x20000000 <= x0 < 0x21000000 or 0x28000000 <= x0 < 0x28400000:
            import struct as st
            print('  mem@x0:', [hex(v) for v in st.unpack('<8Q', ld.uc.mem_read(x0, 64))])
        return None
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
sa = jni.new_stringarray(['http_callback','12345','ws_callback','67890'])
call(0x5000001, 0x10000002, 0, None, sa)
before = dict(ld.stub_hits); before_tls = dict(ld.tls_vals)
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
after = ld.stub_hits
print('LOGCOUNT', len(jni.log))
print('stub delta:', {k: after[k]-before.get(k,0) for k in after if after[k]-before.get(k,0)})
print('unhandled:', dict(ld.unhandled_stubs))
print('tls keys', ld.tls_keys, 'tls vals before', before_tls, 'after', ld.tls_vals)
print('syscall log', ld.syscall_log[-10:])
print('log lines', len(jni.log))
for l in jni.log: print('  ', l[:220])
