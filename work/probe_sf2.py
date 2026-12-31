import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_CODE, UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
print('cfg ->', jni.resolve(call(0x4000001, 0, 0, nv, None)))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle = h[1]
sa = jni.new_stringarray(['device_id','7501234567890'])
print('init 0x5000001 ->', jni.resolve(call(0x5000001, 0x20000000, 0, None, sa)))
print('cfg2 ->', jni.resolve(call(0x4000001, 0, 0, nv, None)))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle = h[1]

trace=[]
def tr(uc, addr, size, user):
    trace.append(addr)
    if len(trace) > 80: del trace[:40]
ld.uc.hook_add(UC_HOOK_CODE, tr)
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
try:
    r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
    print('ret', hex(r), jni.resolve(r))
except (UcError, RuntimeError) as e:
    print('FAULT', e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
print('last pcs:', [hex(x) for x in trace[-40:]])
for i in range(0,31):
    print(f'x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}', end='  ')
    if i%3==2: print()
print('\nsp', hex(ld.uc.reg_read(UC_ARM64_REG_SP)), 'lr', hex(ld.uc.reg_read(UC_ARM64_REG_LR)))
for l in jni.log: print('  ', l)
