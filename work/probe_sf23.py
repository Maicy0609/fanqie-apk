import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None, nlog=0):
    jni.log.clear()
    try: return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('fault in', hex(cmd), e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC))); return None
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
r = call(0x4000001, 0, 0, nv, None)
print('cfg ->', jni.resolve(r), 'security_handle=', hex(getattr(jni,'security_handle',0) or 0))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); print('handle 0x4000002 ->', hex(h[1]))
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
h2 = jni.resolve(call(0x4000002, 0, 0, '1967', None)); print('handle again ->', hex(h2[1]))
sh = getattr(jni,'security_handle',0)
for hh in [sh, h[1], h2[1]]:
    if not hh: continue
    print('=== try 0x3000001 with', hex(hh))
    jni.log.clear()
    try:
        r = call_k3(jni, 0x3000001, 0, hh, 'https://api.fqnovel.com/reading/bookapi/book/', jni.new_stringarray(['user-agent','x']))
        sp=jni.resolve(r)
        print('OK', r, str(sp)[:200])
        if sp and sp[0]=='objarray':
            out=[]
            for x in sp[1]:
                s2=jni.resolve(x); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
            for k,v in zip(out[0::2], out[1::2]): print('  ', k, '=', v[:200])
        break
    except (UcError, RuntimeError) as e:
        print('fault', e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
