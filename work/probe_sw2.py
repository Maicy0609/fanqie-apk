import sys, json, re
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    try: return call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('FAULT', hex(cmd), e); return None
ctx = jni.new_object('android/content/Context')
print('ctx', jni.resolve(call(0x1000003, 0, 0, None, ctx)))
print('cfg', jni.resolve(call(0x4000001, 0, 0, nv, None)))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); print('handle', hex(h[1]))
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
r = call(0xA000003, 0, 0, None, sw)
print('reg switch ret', jni.resolve(r), 'loglines', len(jni.log))
keys=[]
for l in jni.log:
    m=re.search(r'getAppSettings\((.*?)\)', l)
    if m: keys.append(m.group(1))
print('keys asked:', keys[:80])
print('raw log sample:')
for l in jni.log[:30]: print('  ', l[:180])
vals=[]
for i in range(0, 40):
    r=call(0xA000001, i, 0, None, None)
    sp=jni.resolve(r)
    vals.append((i, sp[1] if sp and sp[0]=='boolean' else sp))
print('switches after reg:', [v for v in vals if v[1] not in (False, None)])
# also check switch via A000001 with different i2?
