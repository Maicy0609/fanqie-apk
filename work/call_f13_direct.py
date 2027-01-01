import sys, json, re, struct, hashlib
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
# input struct at 0x27400000
q='aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16); ts=1700000007
inp=jni.alloc_bytes(qh + bm + struct.pack('<I',ts) + bytes(12) + bytes(32))
inp0=inp
# fake object at 0x27400100 with +0x10 = inp
obj=jni.alloc_bytes(bytes(0x80))
ld.uc.mem_write(obj+0x10, struct.pack('<Q',inp))
ld.uc.mem_write(obj+0x00, struct.pack('<Q',0x103c8288))
ld.uc.mem_write(obj+0x28, struct.pack('<Q',0x248))
def f13_direct(selector, tsval, inp_addr=inp, obj_addr=obj):
    # write ts into struct +0x30
    ld.uc.mem_write(inp_addr+0x30, struct.pack('<I',tsval))
    # wrapper signature (x0=obj, w1=selector, x2=ts)
    uc=ld.uc; uc.reg_write(UC_ARM64_REG_SP, 0x200ff000)
    uc.reg_write(UC_ARM64_REG_X0, obj_addr); uc.reg_write(UC_ARM64_REG_X1, selector); uc.reg_write(UC_ARM64_REG_X2, tsval)
    uc.reg_write(UC_ARM64_REG_X8, 0x200fbe78)
    uc.reg_write(UC_ARM64_REG_LR, 0x102b3b90)
    try:
        uc.emu_start(0x102aac34, 0x102b3b90, count=100_000_000)
    except Exception as e:
        print('FAULT',e,'pc',hex(uc.reg_read(UC_ARM64_REG_PC)))
    return bytes(uc.mem_read(inp_addr+0x40,20))
print('inp',hex(inp),'obj',hex(obj))
print('call f13 selector12:', f13_direct(12,ts).hex())
print('expected 9c8f231d7f5ee8734ed05db2f2024a0d88166e9a')
