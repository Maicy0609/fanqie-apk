#!/usr/bin/env python3
"""Unicorn leaf-function differential test for fanqie APK native libs.

Loads libttcrypto.so (arm64-v8a) straight out of fanqie.apk, maps its
PT_LOAD segments in Unicorn, applies AArch64 relocations, stubs every
undefined (bionic) symbol with a Python implementation, then calls pure
leaf exports (SHA256/SHA1/MD5/SHA512 one-shots, AES_set_encrypt_key +
AES_encrypt) and diffs the outputs against hashlib / FIPS-197 vectors.

No constructors (INIT_ARRAY) are run and no JNI is involved: this only
exercises self-contained computation. OPENSSL armcap state therefore
stays zero, i.e. the software (non-HW-accel) code paths are taken.

Usage:  venv/bin/python unicorn_leaf_diff.py [path/to/fanqie.apk]
"""
import hashlib
import io
import json
import struct
import sys
import zipfile
from collections import Counter

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs
from elftools.elf.elffile import ELFFile
from unicorn import (UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_INVALID,
                     UC_MODE_LITTLE_ENDIAN, Uc, UcError)
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_SP, UC_ARM64_REG_TPIDR_EL0,
                                 UC_ARM64_REG_X0)

BASE = 0x1000_0000          # .so load base
STACK = 0x2000_0000
STACK_SIZE = 0x10_0000
BUF = 0x2100_0000           # input/output/heap bump region
BUF_SIZE = 0x10_0000
STUB = 0x2200_0000          # one 16-byte slot per undefined symbol
STUB_SIZE = 0x1_0000
RET_ADDR = 0x2300_0000      # sentinel return address (emu stops here)
ONCE_RET = 0x2300_1000      # trampoline return for pthread_once routines
TLS = 0x2400_0000
CANARY = 0x1122_3344_5566_7788  # synthetic stack canary, not a secret

# AArch64 relocation types we handle
R_ABS64, R_GLOB_DAT, R_JUMP_SLOT, R_RELATIVE, R_IRELATIVE = 257, 1025, 1026, 1027, 1032


def align_up(x, a):
    return (x + a - 1) // a * a


class Loader:
    def __init__(self, so_bytes):
        self.elf = ELFFile(io.BytesIO(so_bytes))
        self.data = so_bytes
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
        self.stub_names = {}       # stub addr -> symbol name
        self.stub_hits = Counter()
        self.unhandled_stubs = Counter()
        self.unhandled_args = {}   # name -> list of first-arg values seen
        self.faults = []
        self.once_done = set()
        self.once_stack = []       # saved LR while a once-routine runs
        self.heap_ptr = BUF + 0x80000
        self.symbols = {}
        self._load()
        self._relocate()
        self._hooks()

    # ---------- ELF loading ----------
    def _load(self):
        loads = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        span = align_up(max(s['p_vaddr'] + s['p_memsz'] for s in loads), 0x4000)
        self.uc.mem_map(BASE, span)
        for s in loads:
            chunk = self.data[s['p_offset']:s['p_offset'] + s['p_filesz']]
            if chunk:
                self.uc.mem_write(BASE + s['p_vaddr'], chunk)
        self.uc.mem_map(STACK, STACK_SIZE)
        self.uc.mem_map(BUF, BUF_SIZE)
        self.uc.mem_map(STUB, STUB_SIZE)
        self.uc.mem_map(RET_ADDR, 0x2000)
        self.uc.mem_map(TLS, 0x1000)
        # stub slots contain `ret` as a safety net; the code hook intercepts first
        self.uc.mem_write(STUB, struct.pack('<I', 0xD65F03C0) * (STUB_SIZE // 4))
        self.uc.mem_write(RET_ADDR, struct.pack('<I', 0xD65F03C0) * 0x800)
        # stack canary at TPIDR_EL0+0x28 (bionic layout)
        self.uc.mem_write(TLS + 0x28, struct.pack('<Q', CANARY))
        self.uc.reg_write(UC_ARM64_REG_TPIDR_EL0, TLS)

        dynsym = self.elf.get_section_by_name('.dynsym')
        self.dynsym = dynsym
        for sym in dynsym.iter_symbols():
            if sym.name and sym['st_shndx'] != 'SHN_UNDEF':
                self.symbols[sym.name] = BASE + sym['st_value']

    def _stub_addr(self, name):
        for addr, n in self.stub_names.items():
            if n == name:
                return addr
        addr = STUB + len(self.stub_names) * 0x10
        self.stub_names[addr] = name
        return addr

    def _relocate(self):
        counts = Counter()
        for secname in ('.rela.dyn', '.rela.plt'):
            sec = self.elf.get_section_by_name(secname)
            if sec is None:
                continue
            for rel in sec.iter_relocations():
                rtype = rel['r_info_type']
                where = BASE + rel['r_offset']
                addend = rel['r_addend']
                counts[rtype] += 1
                if rtype == R_RELATIVE:
                    value = BASE + addend
                elif rtype in (R_ABS64, R_GLOB_DAT, R_JUMP_SLOT):
                    sym = self.dynsym.get_symbol(rel['r_info_sym'])
                    if sym.name and sym['st_shndx'] != 'SHN_UNDEF':
                        value = BASE + sym['st_value'] + addend
                    else:
                        value = self._stub_addr(sym.name or f'sym{rel["r_info_sym"]}')
                elif rtype == R_IRELATIVE:
                    raise RuntimeError('IRELATIVE present: ifunc resolver not handled')
                else:
                    raise RuntimeError(f'unhandled relocation type {rtype}')
                self.uc.mem_write(where, struct.pack('<Q', value & 0xFFFF_FFFF_FFFF_FFFF))
        self.reloc_counts = dict(counts)

    # ---------- stubs ----------
    def _hooks(self):
        self.uc.hook_add(UC_HOOK_CODE, self._on_code)
        self.uc.hook_add(UC_HOOK_MEM_INVALID, self._on_fault)

    def _on_fault(self, uc, access, address, size, value, _):
        self.faults.append({'access': access, 'address': hex(address),
                             'pc': hex(uc.reg_read(UC_ARM64_REG_PC))})
        return False

    def _read_cstr(self, addr, limit=4096):
        out = bytearray()
        while len(out) < limit:
            b = self.uc.mem_read(addr + len(out), 1)
            if b == b'\x00':
                break
            out += b
        return bytes(out)

    def _malloc(self, n):
        n = align_up(max(n, 16), 16)
        ptr = self.heap_ptr
        self.heap_ptr += n
        if self.heap_ptr >= BUF + BUF_SIZE:
            raise RuntimeError('bump heap exhausted')
        self.uc.mem_write(ptr, b'\x00' * n)
        return ptr

    def _on_code(self, uc, address, size, _):
        if address == ONCE_RET:
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, self.once_stack.pop())
            return
        name = self.stub_names.get(address)
        if name is None:
            return
        self.stub_hits[name] += 1
        x = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)]
        lr = uc.reg_read(UC_ARM64_REG_LR)
        ret = 0
        if name in ('memcpy', 'memmove', '__memcpy_chk'):
            n = x[2]
            self.all_memcpy = getattr(self, 'all_memcpy', [])
            if len(self.all_memcpy) < 200000:
                self.all_memcpy.append((x[0], x[1], n, lr))
            uc.mem_write(x[0], bytes(uc.mem_read(x[1], n)))
            ret = x[0]
        elif name in ('memset', '__memset_chk'):
            uc.mem_write(x[0], bytes([x[1] & 0xFF]) * x[2])
            ret = x[0]
        elif name == 'memcmp':
            a, b = bytes(uc.mem_read(x[0], x[2])), bytes(uc.mem_read(x[1], x[2]))
            ret = (a > b) - (a < b)
        elif name == 'memchr':
            data = bytes(uc.mem_read(x[0], x[2]))
            idx = data.find(bytes([x[1] & 0xFF]))
            ret = x[0] + idx if idx >= 0 else 0
        elif name in ('strlen', '__strlen_chk'):
            ret = len(self._read_cstr(x[0]))
        elif name == 'strcmp':
            a, b = self._read_cstr(x[0]), self._read_cstr(x[1])
            ret = (a > b) - (a < b)
        elif name == 'strncmp':
            a = bytes(uc.mem_read(x[0], x[2])).split(b'\x00')[0]
            b = bytes(uc.mem_read(x[1], x[2])).split(b'\x00')[0]
            ret = (a > b) - (a < b)
        elif name in ('malloc', 'OPENSSL_memory_alloc'):
            ret = self._malloc(x[0])
        elif name in ('free', 'OPENSSL_memory_free'):
            ret = 0
        elif name == 'OPENSSL_memory_get_size':
            ret = 0
        elif name == 'pthread_once':
            # run the init routine once, via trampoline (no nested emu_start)
            if x[0] in self.once_done:
                ret = 0
            else:
                self.once_done.add(x[0])
                uc.mem_write(x[0], struct.pack('<I', 1))
                self.once_stack.append(lr)
                uc.reg_write(UC_ARM64_REG_LR, ONCE_RET)
                uc.reg_write(UC_ARM64_REG_PC, x[1])
                return
        elif name in ('pthread_mutex_lock', 'pthread_mutex_unlock',
                      'pthread_rwlock_rdlock', 'pthread_rwlock_wrlock',
                      'pthread_rwlock_unlock', 'pthread_key_create',
                      'pthread_setspecific', '__cxa_atexit', '__cxa_finalize'):
            ret = 0
        elif name == 'pthread_getspecific':
            ret = 0
        elif name == 'getauxval':
            ret = 0            # no HWCAP bits -> software crypto paths
        elif name == 'getenv':
            ret = 0
        elif name == 'sysconf':
            ret = 4096
        elif name == 'time':
            ret = 1_700_000_000
        elif name == '__errno':
            ret = BUF + 0x7F000
        elif name == '__stack_chk_fail':
            raise RuntimeError('stack canary check failed inside emulated code')
        elif name in ('abort',):
            raise RuntimeError(f'emulated code called {name}')
        else:
            self.unhandled_stubs[name] += 1
            self.unhandled_args.setdefault(name, []).append(x[0])
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFF_FFFF_FFFF_FFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    # ---------- calling ----------
    def call(self, name, args, count=2_000_000):
        addr = self.symbols[name]
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        for i, a in enumerate(args):
            self.uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xFFFF_FFFF_FFFF_FFFF)
        self.uc.reg_write(UC_ARM64_REG_LR, RET_ADDR)
        self.uc.emu_start(addr, RET_ADDR, count=count)
        return self.uc.reg_read(UC_ARM64_REG_X0)

    def put(self, offset, data):
        addr = BUF + offset
        self.uc.mem_write(addr, data)
        return addr

    def get(self, addr, n):
        return bytes(self.uc.mem_read(addr, n))


def disasm_head(so_bytes, elf, name, symbols, nbytes=32):
    """Capstone-disassemble the first bytes of an export (sanity check)."""
    dynsym = elf.get_section_by_name('.dynsym')
    sym = dynsym.get_symbol_by_name(name)[0]
    vaddr = sym['st_value']
    for seg in elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= vaddr < seg['p_vaddr'] + seg['p_filesz']:
            off = seg['p_offset'] + (vaddr - seg['p_vaddr'])
            break
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    return [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
            for i in md.disasm(so_bytes[off:off + nbytes], BASE + vaddr)]


def main():
    apk_path = sys.argv[1] if len(sys.argv) > 1 else 'fanqie.apk'
    with zipfile.ZipFile(apk_path) as z:
        names = [n for n in z.namelist() if n.endswith('/libttcrypto.so')]
        assert names, 'libttcrypto.so not in apk'
        so_bytes = z.read(names[0])
    print(f'sample: {names[0]} ({len(so_bytes)} bytes) from {apk_path}')

    ld = Loader(so_bytes)
    print(f'mapped at {BASE:#x}; relocations applied: {ld.reloc_counts}; '
          f'undefined symbols stubbed: {len(ld.stub_names)}')
    for fn in ('SHA256', 'AES_encrypt'):
        print(f'{fn} head (capstone):')
        for line in disasm_head(so_bytes, ld.elf, fn, ld.symbols):
            print('   ', line)

    results = []
    inputs = {
        'empty': b'',
        'abc': b'abc',
        'len55': b'a' * 55,
        'len56': b'a' * 56,
        'len64': b'a' * 64,
        'len65': b'a' * 65,
        'len1000-pattern': bytes(i % 251 for i in range(1000)),
        'all-bytes': bytes(range(256)),
    }
    for algo, out_len in (('SHA256', 32), ('SHA1', 20), ('MD5', 16), ('SHA512', 64)):
        for label, data in inputs.items():
            in_addr = ld.put(0x1000, data + b'\x00')
            out_addr = ld.put(0x4000, b'\xEE' * out_len)
            ret = ld.call(algo, [in_addr, len(data), out_addr])
            got = ld.get(out_addr, out_len)
            want = hashlib.new(algo.lower(), data).digest()
            ok = got == want and ret == out_addr
            results.append({'fn': algo, 'input': label, 'ok': ok,
                            'got': got.hex(), 'want': want.hex()})
            print(f"{algo}({label:14}) {'OK ' if ok else 'DIFF'} {got.hex()}")

    # AES block cipher vs FIPS-197 known-answer vectors (public test data)
    aes_vectors = [
        (128, bytes.fromhex('000102030405060708090a0b0c0d0e0f'),
         bytes.fromhex('00112233445566778899aabbccddeeff'),
         '69c4e0d86a7b0430d8cdb78070b4c55a'),
        (192, bytes.fromhex('000102030405060708090a0b0c0d0e0f1011121314151617'),
         bytes.fromhex('00112233445566778899aabbccddeeff'),
         'dda97ca4864cdfe06eaf70a0ec0d7191'),
        (256, bytes.fromhex('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'),
         bytes.fromhex('00112233445566778899aabbccddeeff'),
         '8ea2b7ca516745bfeafc49904b496089'),
    ]
    for bits, key, pt, want_hex in aes_vectors:
        key_addr = ld.put(0x1000, key)
        ks_addr = ld.put(0x2000, b'\x00' * 300)   # AES_KEY is ~244 bytes
        rc = ld.call('AES_set_encrypt_key', [key_addr, bits, ks_addr])
        pt_addr = ld.put(0x3000, pt)
        ct_addr = ld.put(0x4000, b'\xEE' * 16)
        ld.call('AES_encrypt', [pt_addr, ct_addr, ks_addr])
        got = ld.get(ct_addr, 16).hex()
        ok = got == want_hex and rc == 0
        results.append({'fn': f'AES-{bits}-encrypt', 'input': 'fips197',
                        'ok': ok, 'got': got, 'want': want_hex})
        print(f"AES-{bits} encrypt   {'OK ' if ok else 'DIFF'} {got} (set_key rc={rc})")

    print(f'stub hits: {dict(ld.stub_hits)}')
    print(f'unhandled stubs (returned 0): {dict(ld.unhandled_stubs)}')
    print(f'memory faults: {ld.faults}')
    passed = sum(r['ok'] for r in results)
    print(f'RESULT: {passed}/{len(results)} differential cases match')
    with open('unicorn_leaf_diff_result.json', 'w') as f:
        json.dump({'cases': results, 'stub_hits': dict(ld.stub_hits),
                   'unhandled_stubs': dict(ld.unhandled_stubs),
                   'faults': ld.faults, 'relocations': ld.reloc_counts},
                  f, indent=2)
    return 0 if passed == len(results) and not ld.faults else 1


if __name__ == '__main__':
    sys.exit(main())
