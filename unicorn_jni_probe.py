#!/usr/bin/env python3
"""Probe: can JNI_OnLoad of the obfuscated libs run under the same Unicorn
loader used for leaf functions, given only a zeroed fake JavaVM pointer?

Expected outcome: no. These libs export nothing but JNI_OnLoad; the entry
immediately dereferences the JavaVM vtable (GetEnv etc.), so without a
fake JNIEnv + RegisterNatives capture there is no leaf function to call.
This records exactly where execution stops. Bounded instruction count.
"""
import sys
import zipfile

from unicorn import UcError
from unicorn.arm64_const import UC_ARM64_REG_PC

from unicorn_leaf_diff import BUF, Loader

LIBS = ['libmetasec_ml.so', 'libdragon_crypt.so', 'libEncryptor.so']


def main():
    apk_path = sys.argv[1] if len(sys.argv) > 1 else 'fanqie.apk'
    with zipfile.ZipFile(apk_path) as z:
        entries = {n.rsplit('/', 1)[-1]: n for n in z.namelist()
                   if n.startswith('lib/arm64-v8a/')}
        for lib in LIBS:
            so = z.read(entries[lib])
            ld = Loader(so)
            exports = sorted(n for n in ld.symbols
                             if n not in ('__bss_start', '__bss_start__',
                                          '__bss_end__', '_bss_end__', '_edata',
                                          '_end', '__end__'))
            fake_vm = ld.put(0x1000, b'\x00' * 0x100)
            outcome = None
            try:
                ret = ld.call('JNI_OnLoad', [fake_vm, 0], count=200_000)
                pc = ld.uc.reg_read(UC_ARM64_REG_PC)
                outcome = f'returned/stopped ret={ret:#x} pc={pc:#x}'
            except (UcError, RuntimeError) as e:
                pc = ld.uc.reg_read(UC_ARM64_REG_PC)
                outcome = f'{type(e).__name__}: {e} pc={pc:#x}'
            print(f'{lib}: exports={exports}')
            print(f'  relocations={ld.reloc_counts} stubs={len(ld.stub_names)}')
            print(f'  JNI_OnLoad(zeroed fake JavaVM): {outcome}')
            print(f'  stub hits={dict(ld.stub_hits)} '
                  f'unhandled={dict(ld.unhandled_stubs)} '
                  f'unhandled_first_args={ld.unhandled_args} '
                  f'faults={ld.faults[:3]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
