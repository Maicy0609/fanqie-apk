import sys, json, re
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    try: return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('  fault', hex(cmd), e); return None
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
print('handle', hex(handle))
for label, args in [
    ('versionInfo 0x4000003', (0x4000003, 0, 0, None, None)),
    ('bool 0x4000004', (0x4000004, 0, 0, None, None)),
    ('getToken 0x2000007', (0x2000007, 0, handle, None, None)),
    ('0x2000006 featureHash', (0x2000006, 0, handle, 'abc', jni.new_bytearray(b'xx'))),
    ('0x2000008 reportRaw', (0x2000008, 0, handle, 'x', None)),
    ('0x200000C 33554444', (0x200000C, 0, handle, None, None)),
    ('0x200000E did', (0x200000E, 0, handle, '7501234567890', jni.alloc(('int',0)))),
    ('0x200000F settingCfg', (0x200000F, 0, handle, '{"content":"x"}', None)),
]:
    r = call(*args)
    sp = jni.resolve(r) if r else None
    print(label, '->', r and hex(r), str(sp)[:200])
