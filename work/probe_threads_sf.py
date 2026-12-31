import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError, UC_HOOK_CODE
from unicorn.arm64_const import *
from unicorn_leaf_diff import RET_ADDR
ld, jni = boot()
THREAD_STACK=0x30000000; THREAD_STACK_SIZE=0x200000
ld.uc.mem_map(THREAD_STACK, THREAD_STACK_SIZE)
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
jni.log.clear()
ctx = jni.new_object('android/content/Context')
call_k3(jni, 0x1000003, 0, 0, None, ctx)
call_k3(jni, 0x4000001, 0, 0, nv, None)
h = jni.resolve(call_k3(jni, 0x4000002, 0, 0, '1967', None)); handle=h[1]
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call_k3(jni, 0xA000003, 0, 0, None, sw)
call_k3(jni, 0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
print('queued threads:', [(hex(a), hex(b)) for a,b in ld.threads])
jni.log.clear()
qi=0
while qi < len(ld.threads) and qi < 6:
    start, arg = ld.threads[qi]; qi += 1
    print(f'=== thread {qi} entry {start:#x} arg {arg:#x}')
    ld.uc.reg_write(UC_ARM64_REG_SP, THREAD_STACK + THREAD_STACK_SIZE - 0x1000)
    ld.uc.reg_write(UC_ARM64_REG_X0, arg)
    ld.uc.reg_write(UC_ARM64_REG_LR, RET_ADDR)
    try:
        ld.uc.emu_start(start, RET_ADDR, count=30_000_000)
        print('  returned', hex(ld.uc.reg_read(UC_ARM64_REG_X0)))
    except (UcError, RuntimeError) as e:
        print('  fault', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
    print('  jni calls:', len(jni.log), 'threads now', len(ld.threads))
    for l in jni.log[:20]: print('    ', l[:160])
    jni.log.clear()
print('=== now 0x3000001')
jni.log.clear()
try:
    r = call_k3(jni, 0x3000001, 0, handle, 'https://api.fqnovel.com/reading/bookapi/book/', jni.new_stringarray(['user-agent','x']))
    sp=jni.resolve(r)
    print('OK', r, str(sp)[:200])
    if sp and sp[0]=='objarray':
        out=[]
        for hh in sp[1]:
            s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
        for k,v in zip(out[0::2], out[1::2]): print('  ', k, '=', v[:200])
except (UcError, RuntimeError) as e:
    print('FAULT', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
for l in jni.log[:40]: print('  ', l[:180])
