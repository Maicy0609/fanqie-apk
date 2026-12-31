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
    try: r = call_k3(jni, cmd, i2, j, s, obj)
    except (UcError, RuntimeError) as e:
        print('FAULT', hex(cmd), e); return None
    return r
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
jni.log.clear(); r = call(0x4000001, 0, 0, nv, None)
print('cfg ret', jni.resolve(r), 'log lines', len(jni.log))
for l in jni.log: print('  ', l[:160])
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
for label, flags, pairs in [('i=1', 0x10000002, ['http_callback','12345','ws_callback','67890']), ('i=2', 0x20000002, None), ('i=1-empty', 0x10000002, []), ('i=1-uppercase', 0x10000002, ['HTTP_CALLBACK','12345','WS_CALLBACK','67890'])]:
    jni.log.clear()
    obj = jni.new_stringarray(pairs) if pairs is not None else None
    r = call(0x5000001, flags, 0, None, obj)
    print(f'--- {label}: ret={jni.resolve(r)} loglines={len(jni.log)}')
    for l in jni.log: print('   ', l[:200])
