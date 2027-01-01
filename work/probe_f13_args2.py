import sys, json, re, struct, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_CODE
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
sh = jni.security_handle
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
hdr=jni.new_stringarray(['user-agent','x'])
state={}
def on_entry(uc, address, size, user):
    regs=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(9)]
    state['regs']=regs
    state['x0_mem']=bytes(uc.mem_read(regs[0],0x80))
    state['x8_mem']=bytes(uc.mem_read(regs[8],0x40))
    # search stack near x0 for query hash prefix
    stk=bytes(uc.mem_read(0x200f0000,0x10000))
    state['qh_at']=stk.find(bytes.fromhex('b99a120f18a8'))
    state['ts_at']=stk.find(struct.pack('<I',0x6553f107))
    # dump pointers around x0
    for off in range(0,0x80,8):
        p=int.from_bytes(state['x0_mem'][off:off+8],'little')
        try:
            d=bytes(uc.mem_read(p,64)); state['ptr_%x'%off]=d
        except Exception: pass
ld.uc.hook_add(UC_HOOK_CODE, on_entry, None, 0x102aac34, 0x102aac34)
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
regs=state['regs']
print('regs', [hex(x) for x in regs])
print('x0mem', state['x0_mem'].hex())
for k,v in state.items():
    if k.startswith('ptr_'): print(k, v.hex())
print('x8mem_before', state['x8_mem'].hex())
print('qh_at', hex(0x200f0000+state['qh_at']) if state['qh_at']>=0 else None, 'ts_at', hex(0x200f0000+state['ts_at']) if state['ts_at']>=0 else None)
# after call, inspect x8 memory + nearby
try:
    out=bytes(ld.uc.mem_read(regs[8],0x40)); print('x8mem_after', out.hex())
except Exception as e: print('err',e)
# also find f13 bytes 9c8f231d7f5ee873 in stack
stk=bytes(ld.uc.mem_read(0x200f0000,0x10000))
print('f13_at', hex(0x200f0000+stk.find(bytes.fromhex('9c8f231d7f5ee873'))) if stk.find(bytes.fromhex('9c8f231d7f5ee873'))>=0 else None)
# dump memory around qh_at
if state['qh_at']>=0:
    addr=0x200f0000+state['qh_at']; print('around qh', hex(addr), bytes(ld.uc.mem_read(addr-16,64)).hex())
