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
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
def query():
    vals=[]
    for i in range(0, 40):
        r=call(0xA000001, i, 0, None, None)
        sp=jni.resolve(r)
        if sp and sp[0]=='boolean' and sp[1]: vals.append(i)
    return vals
jni.app_settings = {'ms_settings_prefix_%d'%k: '{"type":0,"value":1}' for k in range(1,19)}
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
print('on-switches (all prefix value=1):', query())
jni.app_settings = {'ms_settings_prefix_8': '{"type":0,"value":1}'}
# need re-register? try
call(0xA000003, 0, 0, None, sw)
print('on-switches (only prefix8):', query())
