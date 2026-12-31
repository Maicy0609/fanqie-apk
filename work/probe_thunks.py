import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_CODE
from unicorn.arm64_const import *
ld, jni = boot()
calls=[]
def hook(uc, addr, size, user):
    calls.append((uc.reg_read(UC_ARM64_REG_X10), uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X1), uc.reg_read(UC_ARM64_REG_X2), uc.reg_read(UC_ARM64_REG_X3)))
ld.uc.hook_add(UC_HOOK_CODE, hook, begin=0x1018bf90, end=0x1018bf90)
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
print('after boot/cfg/handle: thunk calls:')
for c in calls:
    if c[0] != 0: print('  ', [hex(x) for x in c])
    else: print('   NULL-call', [hex(x) for x in c[1:]])
before=len(calls)
# frameSign i2=1
r = call(0x200000A, 1, handle, 'https://api.fqnovel.com/x', None)
print('frameSign ->', str(jni.resolve(r))[:60])
for c in calls[before:]:
    if c[0] != 0: print('   ', [hex(x) for x in c])
    else: print('   NULL-call', [hex(x) for x in c[1:]])
