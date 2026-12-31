import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_CODE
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
skipped=[]
def hook(uc, addr, size, user):
    x10=uc.reg_read(UC_ARM64_REG_X10)
    if x10 == 0:
        lr=uc.reg_read(UC_ARM64_REG_LR)
        skipped.append((uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2), uc.reg_read(UC_ARM64_REG_X3)))
        uc.reg_write(UC_ARM64_REG_X0, 0)
        uc.reg_write(UC_ARM64_REG_PC, lr)
ld.uc.hook_add(UC_HOOK_CODE, hook, begin=0x1018bf90, end=0x1018bf90)
headers = jni.new_stringarray(['user-agent','com.dragon.read/74732'])
jni.trace_all = False
try:
    r = call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
    print('RETURNED', hex(r), jni.resolve(r))
    sp=jni.resolve(r)
    if sp and sp[0]=='objarray':
        out=[]
        for hh in sp[1]:
            s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
        for k,v in zip(out[0::2], out[1::2]): print('  ', k, '=', v[:200])
except (UcError, RuntimeError) as e:
    print('FAULT', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
    for i in range(0, 31):
        print(f'  x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}')
    lr=ld.uc.reg_read(UC_ARM64_REG_LR)
    print('  lr', hex(lr))
print('skipped null calls:', len(skipped), [ [hex(v) for v in s] for s in skipped[:5]])
print('jni log lines:', len(jni.log))
for l in jni.log[:60]: print('  ', l[:180])
