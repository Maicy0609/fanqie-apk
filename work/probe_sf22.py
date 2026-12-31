import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
def run(pairs):
    ld, jni = boot()
    src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
    lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
    cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
    nv = json.dumps(cfg, separators=(',',':'))
    def call(cmd, i2=0, j=0, s=None, obj=None):
        jni.log.clear()
        try: return call_k3(jni, cmd, i2, j, s, obj)
        except (UcError, RuntimeError) as e:
            print('  fault in', hex(cmd), type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC))); return None
    ctx = jni.new_object('android/content/Context')
    call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
    h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
    sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
    r = call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(pairs))
    print('  init ret', jni.resolve(r) if r is not None else None)
    r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', jni.new_stringarray(['user-agent','com.dragon.read/74732']))
    print('  sf ret', jni.resolve(r) if r is not None else None)

for label, pairs in [
    ('uppercase+stubaddr', ['HTTP_CALLBACK', str(0x2500f000), 'WS_CALLBACK', str(0x2500f010)]),
    ('lowercase+stubaddr', ['http_callback', str(0x2500f000), 'ws_callback', str(0x2500f010)]),
]:
    print('==', label)
    run(pairs)
