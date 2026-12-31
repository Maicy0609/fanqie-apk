import sys, json, re, struct, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_CODE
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
events=[]
def on_write(uc, access, address, size, value, user):
    if 0x2800ef50 <= address < 0x2800ef80:
        events.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value & 0xFFFFFFFFFFFFFFFF))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write, begin=0x2800ef50, end=0x2800ef80)
ev2=[]
def on_write2(uc, access, address, size, value, user):
    if 0x200fd800 <= address < 0x200fd860:
        ev2.append((uc.reg_read(UC_ARM64_REG_PC), address, size, value & 0xFFFFFFFFFFFFFFFF))
ld.uc.hook_add(UC_HOOK_MEM_WRITE, on_write2, begin=0x200fd800, end=0x200fd860)
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','x']))
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
print('ladon', H['X-Ladon'], base64.b64decode(H['X-Ladon']).hex())
logs=[e for e in getattr(ld,'memcpy_log',[]) if 0x2800ef50<=e[0]<0x2800ef80]
print('small memcpy to ladon buf:', [(hex(a),hex(b),c,hex(d)) for a,b,c,d in logs])
for a,b,c,d in logs:
    try: print('  src bytes', bytes(ld.uc.mem_read(b, c)).hex(), 'lr', hex(d))
    except Exception as e: print('  err', e)
print('--- writes to stack buf 0x200fd800-60:')
for pc,ad,sz,val in ev2:
    if sz<=4 or (val & 0xffffffff) in (0x1f69a6ef,0xefa6691f) or (val & 0xff) in (0x1f,0x69,0xa6,0xef,0xf7,0x53,0x07):
        print(f'  pc={pc:#x} addr={ad:#x} size={sz} val={val:#x}')
print('total ev2', len(ev2))
meml=[e for e in getattr(ld,'memcpy_log',[]) if 0x200fd800<=e[0]<0x200fd860]
print('small memcpy into stack buf:', [(hex(a),hex(b),c,hex(d)) for a,b,c,d in meml])
print('--- writes to buffer 0x2800ef50:')
for pc,ad,sz,val in events:
    print(f'  pc={pc:#x} addr={ad:#x} size={sz} val={val:#x}')
