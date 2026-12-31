import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
from unicorn.arm64_const import *
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx)
call(0x4000001, 0, 0, nv, None)
h = jni.resolve(call(0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager')
call(0xA000003, 0, 0, None, sw)
sa = jni.new_stringarray(['http_callback','12345','ws_callback','67890'])
call(0x5000001, 0x10000002, 0, None, sa)
headers = jni.new_stringarray(['user-agent','com.dragon.read/74732'])
def rd(addr, n):
    try: return bytes(ld.uc.mem_read(addr, n))
    except Exception: return None
def dumpq(addr, n=8):
    b=rd(addr, n*8)
    return [hex(x) for x in struct.unpack('<%dQ'%n, b)] if b else None
try:
    r = call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', headers)
    print('OK', r)
except (UcError, RuntimeError) as e:
    pc=ld.uc.reg_read(UC_ARM64_REG_PC)
    print('FAULT', e, 'pc', hex(pc))
    regs={i: ld.uc.reg_read(UC_ARM64_REG_X0+i) for i in range(0,31)}
    for i,v in regs.items(): print(f'  x{i}={v:#x}')
    for name,addr in (('x0',regs[0]),('x1',regs[1]),('x2',regs[2]),('x4',regs[4]),('x19',regs[19])):
        print(name, hex(addr), 'qwords:', dumpq(addr))
    # try strings around x0 object, x1, x2
    for addr in (regs[0], regs[1], regs[2]):
        b = rd(addr & ~0xf, 0x80)
        if b:
            print('bytes@', hex(addr), b.hex()[:160])
            printable = ''.join(chr(c) if 32<=c<127 else '.' for c in b)
            print('  ascii:', printable)
