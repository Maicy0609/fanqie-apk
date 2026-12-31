import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_MEM_WRITE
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
done=[False]
def on_write(uc, access, address, size, value, user):
    if address == 0x200feec0 and (value & 0xFFFFFFFFFFFFFFFF)==0 and not done[0]:
        pc=uc.reg_read(UC_ARM64_REG_PC)
        if pc == 0x101851dc:
            done[0]=True
            x16=uc.reg_read(UC_ARM64_REG_X16); x17=uc.reg_read(UC_ARM64_REG_X17)
            x26=uc.reg_read(UC_ARM64_REG_X26); x4=uc.reg_read(UC_ARM64_REG_X4)
            print('ZERO written to reg[1]; x4=%#x x26=%#x x16(base)=%#x x17(off)=%#x -> src=%#x' % (x4,x26,x16,x17,x16+x17))
            print('  regs: x0=%#x x15=%#x x21=%#x' % (uc.reg_read(UC_ARM64_REG_X0), uc.reg_read(UC_ARM64_REG_X15), uc.reg_read(UC_ARM64_REG_X21)))
            try:
                b=bytes(uc.mem_read(x16+x17-0x20, 0x60))
                print('  around src:', b.hex())
            except Exception as e: print('  mem err', e)
            try:
                vtable=struct.unpack('<4Q', uc.mem_read(x16, 32))
                print('  [x16] words:', [hex(v) for v in vtable])
            except Exception as e: print('  mem err2', e)
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x200feec0, end=0x200feec8)
headers = jni.new_stringarray(['user-agent','com.dragon.read/74732'])
try:
    call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
except UcError as e:
    print('fault', e)
