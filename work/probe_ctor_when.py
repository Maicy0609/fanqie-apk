import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_CODE
from unicorn.arm64_const import *
ld, jni = boot()
hits=[]
def hook(uc, addr, size, user):
    hits.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_LR)))
ld.uc.hook_add(UC_HOOK_CODE, hook, begin=0x10284888, end=0x10284888)
phase=['boot']
def show(label):
    print(label, 'ctor hits:', [(hex(a), hex(b)) for a,b in hits])
    hits.clear()
show('after boot')
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); show('after ctx')
call(0x4000001, 0, 0, nv, None); show('after cfg')
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]; show('after handle')
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw); show('after switch reg')
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890'])); show('after init1')
try:
    call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', jni.new_stringarray(['user-agent','x']))
except UcError as e: print('fault', e)
show('during sf')
