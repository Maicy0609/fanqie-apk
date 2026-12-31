import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unicorn import UC_HOOK_CODE, UcError
from unicorn.arm64_const import *
from loader2 import Loader2
from metasec_emu import FakeJNI, VM_OBJ, JNI_FUNCS

so = open('libmetasec_ml.so','rb').read()
ld = Loader2(so)
jni = FakeJNI(ld)

orig = jni._on_jni
def hook(uc, address, size, user):
    key = jni.stub_map.get(address)
    if key and key[1] in (115, 114, 6, 113):
        x = [uc.reg_read(UC_ARM64_REG_X0+i) for i in range(8)]
        print(f'--- call {key} {JNI_FUNCS.get(key[1])} x0..x7=', [hex(v) for v in x])
        if key[1] == 115:
            va = x[3]
            try:
                gp, fp, ov, rs = struct.unpack('<IIQQ', uc.mem_read(va, 24))
                print(f'    va_list@{va:#x}: gp={gp} fp={fp} ov={ov:#x} reg_save={rs:#x}')
                for i in range(6):
                    try:
                        print(f'      reg_save[{i}]={struct.unpack("<Q", uc.mem_read(rs+i*8,8))[0]:#x}')
                    except Exception as e:
                        print('      err', e); break
                for i in range(6):
                    try:
                        print(f'      stack@{va+i*8:#x}={struct.unpack("<Q", uc.mem_read(va+i*8,8))[0]:#x}')
                    except Exception as e:
                        print('      err', e); break
            except Exception as e:
                print('    va err', e)
    orig(uc, address, size, user)
jni._on_jni = hook

# run init_array quickly (without verbose)
ia = ld.elf.get_section_by_name('.init_array')
raw = ld.uc.mem_read(0x10000000 + ia['sh_addr'], ia['sh_size'])
for i in range(0, ia['sh_size'], 8):
    fn = struct.unpack_from('<Q', raw, i)[0]
    try:
        jni.call(fn, [0,0,0], count=20_000_000)
    except Exception as e:
        print('init fault', hex(fn), e)
print('=== JNI_OnLoad ===')
try:
    r = jni.call(ld.symbols['JNI_OnLoad'], [VM_OBJ, 0], count=500_000_000)
    print('JNI_OnLoad ->', hex(r))
except Exception as e:
    print('FAULT', e, hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
for l in jni.log: print(l)
