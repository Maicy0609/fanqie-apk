import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
writes=[]
def on_write(uc, access, address, size, value, user):
    writes.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x28000000, end=0x28400000)
print('cfg1 ->', jni.resolve(call(0x4000001, 0, 0, nv, None)))
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle = h[1]
print('handle', hex(handle))
trace=[]
def tr(uc, addr, size, user):
    trace.append((addr, uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X10), uc.reg_read(UC_ARM64_REG_LR)))
    if len(trace) > 60: del trace[:30]
ld.uc.hook_add(UC_HOOK_CODE, tr)
headers = jni.new_stringarray(['User-Agent','com.dragon.read/74732'])
try:
    r = call(0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
    print('ret', hex(r), jni.resolve(r))
except (UcError, RuntimeError) as e:
    print('FAULT', e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
    for i in (0,1,2,3,9,10,11,19,20,28,29,30):
        print(f'  x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}')
    a=ld.uc.reg_read(UC_ARM64_REG_X0)
    print('  x0 mem:', [hex(x) for x in struct.unpack('<8Q', ld.uc.mem_read(a, 64))] if 0x28000000<=a<0x28400000 else '')
    for pc_,x0_,x10_,lr_ in trace[-12:]: print(f'   pc={pc_:#x} x0={x0_:#x} x10={x10_:#x} lr={lr_:#x}')
    print('  writes to x0:', [(hex(pc),hex(ad),sz,hex(v & 0xFFFFFFFFFFFFFFFF)) for pc,ad,sz,v in writes if abs(ad-a)<0x40][:20])
for l in jni.log[:40]: print('  ', l)
