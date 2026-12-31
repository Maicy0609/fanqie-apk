import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unicorn import UcError
from unicorn.arm64_const import *
from loader2 import Loader2
from unicorn_leaf_diff import STACK, STACK_SIZE, RET_ADDR
from metasec_emu import FakeJNI, VM_OBJ

THREAD_STACK = 0x3000_0000
THREAD_STACK_SIZE = 0x20_0000

so = open('libmetasec_ml.so','rb').read()
ld = Loader2(so)
jni = FakeJNI(ld)
ld.uc.mem_map(THREAD_STACK, THREAD_STACK_SIZE)

ia = ld.elf.get_section_by_name('.init_array')
raw = ld.uc.mem_read(0x10000000 + ia['sh_addr'], ia['sh_size'])
for i in range(0, ia['sh_size'], 8):
    fn = struct.unpack_from('<Q', raw, i)[0]
    try:
        jni.call(fn, [0,0,0], count=20_000_000)
    except Exception as e:
        print('init fault', hex(fn), e)
jni.log.clear()

r = jni.call(ld.symbols['JNI_OnLoad'], [VM_OBJ, 0], count=500_000_000)
print('JNI_OnLoad ->', hex(r))
for l in jni.log: print(l)
jni.log.clear()
print('queued threads:', [(hex(a), hex(b)) for a, b in ld.threads], 'natives:', jni.natives)

qi = 0
while qi < len(ld.threads) and qi < 8:
    start, arg = ld.threads[qi]
    qi += 1
    print(f'=== run thread {qi}: entry={start:#x} arg={arg:#x}')
    ld.uc.reg_write(UC_ARM64_REG_SP, THREAD_STACK + THREAD_STACK_SIZE - 0x1000)
    ld.uc.reg_write(UC_ARM64_REG_X0, arg)
    ld.uc.reg_write(UC_ARM64_REG_LR, RET_ADDR)
    try:
        ld.uc.emu_start(start, RET_ADDR, count=200_000_000)
        print('thread returned', hex(ld.uc.reg_read(UC_ARM64_REG_X0)))
    except (UcError, RuntimeError) as e:
        print('thread fault', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
        for i in range(0, 31):
            print(f'  x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}', end='')
            if i % 4 == 3: print()
        sp = ld.uc.reg_read(UC_ARM64_REG_SP)
        print('\n  sp', hex(sp), 'stack:', [hex(v) for v in struct.unpack('<8Q', ld.uc.mem_read(sp, 64))])
    for l in jni.log: print('  ', l)
    jni.log.clear()
    print('  queued now:', len(ld.threads), 'natives:', [(c,n,s,f) for c,n,s,f in jni.natives])
print('stub hits:', dict(ld.stub_hits))
print('unhandled:', dict(ld.unhandled_stubs))
print('faults:', ld.faults[:5])
