import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unicorn import UC_HOOK_CODE, UcError
from unicorn.arm64_const import *
from unicorn_leaf_diff import Loader, RET_ADDR, STACK, STACK_SIZE
from metasec_emu import FakeJNI, VM_OBJ

so = open('libmetasec_ml.so','rb').read()
ld = Loader(so)
jni = FakeJNI(ld)
events = []
orig = ld._on_code
def on_code(uc, address, size, user):
    name = ld.stub_names.get(address)
    if name:
        events.append((name, uc.reg_read(UC_ARM64_REG_LR), [uc.reg_read(UC_ARM64_REG_X0+i) for i in range(4)]))
    orig(uc, address, size, user)
ld.uc.hook_add(UC_HOOK_CODE, on_code)
try:
    r = jni.call(ld.symbols['JNI_OnLoad'], [VM_OBJ, 0], count=200_000_000)
    print('ret', hex(r))
except (UcError, RuntimeError) as e:
    pc = ld.uc.reg_read(UC_ARM64_REG_PC)
    print('FAULT', type(e).__name__, e, 'pc', hex(pc))
    for name, lr, args in events[-30:]:
        print(f'  {name:28} lr={lr:#x} args={[hex(a) for a in args]}')
    # dump registers
    for i in range(0, 30):
        print(f'x{i}={ld.uc.reg_read(UC_ARM64_REG_X0+i):#x}', end='  ')
        if i%3==2: print()
    print('\nsp', hex(ld.uc.reg_read(UC_ARM64_REG_SP)))
