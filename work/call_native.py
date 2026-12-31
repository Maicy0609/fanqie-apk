import struct, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unicorn import UcError
from unicorn.arm64_const import *
from loader2 import Loader2
from unicorn_leaf_diff import RET_ADDR
from metasec_emu import FakeJNI, VM_OBJ, ENV_OBJ

def boot():
    so = open('libmetasec_ml.so','rb').read()
    ld = Loader2(so)
    jni = FakeJNI(ld)
    import os as _os
    jni.trace_all = bool(_os.environ.get('TRACE'))
    ia = ld.elf.get_section_by_name('.init_array')
    raw = ld.uc.mem_read(0x10000000 + ia['sh_addr'], ia['sh_size'])
    for i in range(0, ia['sh_size'], 8):
        fn = struct.unpack_from('<Q', raw, i)[0]
        try: jni.call(fn, [0,0,0], count=20_000_000)
        except Exception: pass
    jni.log.clear()
    r = jni.call(ld.symbols['JNI_OnLoad'], [VM_OBJ, 0], count=500_000_000)
    print('JNI_OnLoad ->', hex(r), 'natives:', [(c,n,s,hex(f)) for c,n,s,f in jni.natives])
    jni.log.clear()
    return ld, jni

def call_k3(jni, cmd, i2=0, j=0, s=None, obj=None, count=200_000_000):
    fn = jni.natives[0][3]
    cls = jni.class_handle('ms/bd/c/k3')
    sh = jni.new_string(s) if s is not None else 0
    args = [ENV_OBJ, cls, cmd, i2, j, sh, obj or 0]
    r = jni.call(fn, args, count=count)
    return r

if __name__ == '__main__':
    ld, jni = boot()
    s = jni.new_string('300fe3')
    arr = jni.new_bytearray(bytes([109, 33, 90, 1, 21, 32, 53, 7, 104, 53, 39, 33, 12, 1, 67, 55, 36, 20, 108, 121, 33, 34, 86, 93]))
    from unicorn import UC_HOOK_CODE
    trace=[]
    def tr(uc, addr, size, user):
        trace.append(addr)
        if len(trace) > 300: del trace[:150]
    ld.uc.hook_add(UC_HOOK_CODE, tr)
    try:
        r = call_k3(jni, 0x1000001, 0, 0, '300fe3', arr)
        from unicorn.arm64_const import UC_ARM64_REG_PC
        print('ret =', hex(r), 'resolved =', jni.resolve(r), 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)), 'retaddr', hex(RET_ADDR))
        print('last pcs:', [hex(x) for x in trace[-40:]])
    except (UcError, RuntimeError) as e:
        print('FAULT', type(e).__name__, e, 'pc', hex(ld.uc.reg_read(UC_ARM64_REG_PC)))
    for l in jni.log: print(' ', l)
    print('stubs:', dict(ld.stub_hits))
    print('unhandled:', dict(ld.unhandled_stubs))
