#!/usr/bin/env python3
"""Loader with more faithful bionic/libc stubs for driving libmetasec_ml.

Extends ../unicorn_leaf_diff.py Loader:
  * big bump heap (64 MiB at 0x2800_0000)
  * real pthread TLS key storage (pthread_key_create/getspecific/setspecific)
  * clock_gettime/gettimeofday fill plausible times
  * gettid-style syscall(178), syscall logging
  * strtol, __cxa_thread_atexit_impl, pthread_mutex_init/condattr etc.
"""
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unicorn import UcError, UC_HOOK_INTR
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X8)

from unicorn_leaf_diff import Loader, align_up

HEAP = 0x2800_0000
HEAP_SIZE = 0x400_0000


class Loader2(Loader):
    def __init__(self, so_bytes):
        self.tls_keys = {}
        self.tls_vals = {}
        self.syscall_log = []
        self.threads = []
        self.pthread_obj = 0x2d00_0000
        super().__init__(so_bytes)
        self.uc.mem_map(HEAP, HEAP_SIZE)
        self.heap_base = HEAP
        self.heap_ptr = HEAP
        self.uc.mem_map(0x2d00_0000, 0x20000)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        self.clock = 1700000000
        self.mmap_next = 0x3100_0000

    def _on_intr(self, uc, intno, user):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        x8 = uc.reg_read(UC_ARM64_REG_X8)
        x = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)]
        if len(self.syscall_log) < 200:
            self.syscall_log.append(('svc', intno, x8, pc))
            if x8 == 56 and x[1]:
                try:
                    path = self._read_cstr(x[1]).decode('latin1')
                except Exception:
                    path = '?'
                print(f'[svc] openat {path!r} flags={x[2]:#x}')
        ret = 0
        if not hasattr(self, 'vfiles'):
            self.vfiles = {}
            self.fds = {}
            self.next_fd = 100
        if x8 == 56:      # openat(dirfd, path, flags, mode)
            path = self._read_cstr(x[1]).decode('latin1') if x[1] else ''
            flags = x[2]
            self.file_log = getattr(self, 'file_log', [])
            self.file_log.append(('openat', path, flags))
            if path in self.vfiles:
                fd = self.next_fd; self.next_fd += 1
                self.fds[fd] = [self.vfiles[path], 0]
                ret = fd
            else:
                ret = (-2) & 0xFFFF_FFFF_FFFF_FFFF   # -ENOENT
        elif x8 == 63:    # read(fd, buf, count)
            fd = x[0]
            if fd in self.fds:
                data, pos = self.fds[fd]
                chunk = data[pos:pos + x[2]]
                if chunk:
                    uc.mem_write(x[1], chunk)
                self.fds[fd][1] = pos + len(chunk)
                ret = len(chunk)
            else:
                ret = (-9) & 0xFFFF_FFFF_FFFF_FFFF
        elif x8 == 64:    # write
            ret = x[2]
        elif x8 == 80 or x8 == 79:   # fstat / newfstatat-ish
            fd = x[0]
            buf = x[1] if x8 == 80 else x[2]
            if fd in self.fds and buf:
                size = len(self.fds[fd][0])
                st = bytearray(128)
                struct.pack_into('<Q', st, 0, 1)        # st_dev
                struct.pack_into('<Q', st, 8, 1)        # st_ino
                struct.pack_into('<I', st, 16, 0x81a4)  # st_mode regular 0644
                struct.pack_into('<I', st, 20, 1)       # st_nlink
                struct.pack_into('<Q', st, 32, 0)       # st_rdev
                struct.pack_into('<q', st, 48, size)    # st_size (aarch64 bionic offset 48)
                struct.pack_into('<I', st, 56, 4096)    # st_blksize
                struct.pack_into('<Q', st, 64, (size + 511) // 512)
                uc.mem_write(buf, bytes(st))
                ret = 0
            else:
                ret = (-2) & 0xFFFF_FFFF_FFFF_FFFF
        elif x8 == 62:    # lseek(fd, off, whence)
            fd = x[0]
            if fd in self.fds:
                data, pos = self.fds[fd]
                off = x[1] if x[1] < (1 << 63) else x[1] - (1 << 64)
                whence = x[2]
                newpos = off if whence == 0 else (pos + off if whence == 1 else len(data) + off)
                self.fds[fd][1] = max(0, newpos)
                ret = self.fds[fd][1]
            else:
                ret = (-9) & 0xFFFF_FFFF_FFFF_FFFF
        elif x8 in (57, 131, 135, 98, 124, 172, 173, 174, 175, 176, 160, 48, 34, 78):
            if x8 == 48 and x[1]:   # faccessat -> check file map
                path = self._read_cstr(x[1]).decode('latin1')
                ret = 0 if (path in self.vfiles) else ((-2) & 0xFFFF_FFFF_FFFF_FFFF)
            else:
                ret = {172: 100, 173: 1000, 174: 1000, 175: 1000, 176: 1000, 178: 1234}.get(x8, 0)
        elif x8 == 178:   # gettid
            ret = 1234
        elif x8 == 113:   # clock_gettime
            self.clock += 1
            if x[1]:
                uc.mem_write(x[1], struct.pack('<QQ', self.clock, 123456000))
            ret = 0
        elif x8 == 96 or x8 == 29:  # gettimeofday / ioctl
            ret = 0
        elif x8 == 222:   # mmap
            size = (x[1] + 0x3fff) & ~0x3fff
            size = max(size, 0x10000)
            addr = self.mmap_next
            self.mmap_next += size + 0x10000
            try:
                uc.mem_map(addr, size)
            except Exception:
                pass
            ret = addr
        else:
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFF_FFFF_FFFF_FFFF)

    def _malloc(self, n):
        n = align_up(max(n, 16), 16)
        ptr = self.heap_ptr
        self.heap_ptr += n
        if self.heap_ptr >= self.heap_base + HEAP_SIZE:
            raise RuntimeError(f'bump heap exhausted at malloc({n})')
        self.uc.mem_write(ptr, b'\x00' * n)
        return ptr


    def _do_sscanf(self, uc, inp, fmt, a1, a2, a3, a4):
        import re as _re
        parts = _re.split(r'(%[0-9hlLz]*[a-zA-Z])', fmt)
        pat = ''
        specs = []
        for p in parts:
            if p.startswith('%') and len(p) >= 2:
                conv = p[-1]
                if conv in 'di':
                    pat += r'\s*([+-]?\d+)'
                elif conv == 'u':
                    pat += r'\s*(\d+)'
                elif conv in 'xX':
                    pat += r'\s*([0-9a-fA-F]+)'
                elif conv == 's':
                    pat += r'\s*(\S+)'
                elif conv == 'c':
                    pat += r'(.)'
                else:
                    pat += r'(.*?)'
                specs.append((conv, p))
            else:
                pat += _re.escape(p)
        m = _re.match(pat, inp)
        if not m:
            return 0
        addrs = [a1, a2, a3, a4]
        cnt = 0
        for i, (conv, p) in enumerate(specs):
            val = m.group(i + 1)
            addr = addrs[i] if i < len(addrs) else 0
            if not addr:
                continue
            try:
                if conv in 'diu':
                    v = int(val, 10)
                    size = 8 if 'll' in p or 'l' in p else 4
                    uc.mem_write(addr, v.to_bytes(size, 'little', signed=False))
                elif conv in 'xX':
                    v = int(val, 16)
                    size = 8 if 'll' in p or 'l' in p else 4
                    uc.mem_write(addr, v.to_bytes(size, 'little', signed=False))
                elif conv == 's':
                    uc.mem_write(addr, val.encode('latin1') + b'\x00')
                elif conv == 'c':
                    uc.mem_write(addr, val.encode('latin1'))
                cnt += 1
            except Exception:
                pass
        return cnt

    def _format_va(self, uc, fmt, va_ptr):
        import re as _re, struct as _st
        try:
            stack, gr_top, vr_top, gr_offs, vr_offs = _st.unpack('<QQQii', uc.mem_read(va_ptr, 32))
        except Exception:
            return fmt
        def next_gp():
            nonlocal gr_offs, stack
            if gr_offs < 0:
                v = _st.unpack('<Q', uc.mem_read(gr_top + gr_offs, 8))[0]
                gr_offs += 8
                return v
            v = _st.unpack('<Q', uc.mem_read(stack, 8))[0]
            stack += 8
            return v
        out = ''
        pos = 0
        for m in _re.finditer(r'%(%|[-+0 #]*[0-9]*(?:\.[0-9]+)?[hlLz]*[a-zA-Z])', fmt):
            out += fmt[pos:m.start()]
            pos = m.end()
            spec = m.group(1)
            if spec == '%':
                out += '%'; continue
            conv = spec[-1]
            v = next_gp()
            if conv in 'di':
                # signed 32/64 depending on length
                if 'l' in spec:
                    v = v - (1 << 64) if v & (1 << 63) else v
                else:
                    v = v & 0xffffffff
                    v = v - (1 << 32) if v & (1 << 31) else v
                out += str(v)
            elif conv == 'u':
                out += str(v & (0xFFFFFFFFFFFFFFFF if 'l' in spec else 0xFFFFFFFF))
            elif conv in 'xX':
                out += format(v & (0xFFFFFFFFFFFFFFFF if 'l' in spec else 0xFFFFFFFF), 'x' if conv == 'x' else 'X')
            elif conv == 'p':
                out += hex(v)
            elif conv == 's':
                out += self._read_cstr(v).decode('latin1') if v else '(null)'
            elif conv == 'c':
                out += chr(v & 0xff)
            else:
                out += str(v)
        out += fmt[pos:]
        return out

    def _on_code(self, uc, address, size, _):
        name = self.stub_names.get(address)
        if name is None:
            return super()._on_code(uc, address, size, _)
        x = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(6)]
        lr = uc.reg_read(UC_ARM64_REG_LR)
        ret = 0
        handled = True
        if name in ('memcpy', 'memmove', '__memcpy_chk') and x[2] <= 16:
            self.memcpy_log = getattr(self, 'memcpy_log', [])
            self.memcpy_log.append((x[0], x[1], x[2], lr))
        if name == 'pthread_key_create':
            k = len(self.tls_keys) + 1
            self.tls_keys[x[0]] = k
            if x[0]:
                uc.mem_write(x[0], struct.pack('<I', k))
            ret = 0
        elif name == 'pthread_setspecific':
            self.tls_vals[x[0]] = x[1]
            ret = 0
        elif name == 'pthread_getspecific':
            ret = self.tls_vals.get(x[0], 0)
        elif name == 'pthread_once':
            self.stub_hits['pthread_once'] += 1
            if x[0] in self.once_done:
                ret = 0
            else:
                self.once_done.add(x[0])
                uc.mem_write(x[0], struct.pack('<I', 1))
                self.once_stack.append(lr)
                uc.reg_write(UC_ARM64_REG_LR, 0x2300_1000)
                uc.reg_write(UC_ARM64_REG_PC, x[1])
                return
        elif name == 'clock_gettime':
            self.stub_hits['clock_gettime'] += 1
            self.clock += 1
            if x[1]:
                uc.mem_write(x[1], struct.pack('<QQ', self.clock, 123456000))
            ret = 0
        elif name == 'gettimeofday':
            if x[0]:
                uc.mem_write(x[0], struct.pack('<QQ', 1700000000, 123456))
            ret = 0
        elif name == 'pthread_create':
            self.stub_hits['pthread_create'] += 1
            start, arg, tptr = x[2], x[3], x[0]
            tid = 0x1000 + len(self.threads)
            self.threads.append((start, arg))
            if tptr:
                uc.mem_write(tptr, struct.pack('<Q', tid))
            ret = 0
        elif name == 'syscall':
            self.stub_hits['syscall'] += 1
            self.syscall_log.append(x[0])
            ret = 1234 if x[0] == 178 else 0
        elif name == 'calloc':
            self.stub_hits['calloc'] += 1
            ret = self._malloc(x[0] * x[1])
        elif name == 'realloc':
            self.stub_hits['realloc'] += 1
            if not x[0]:
                ret = self._malloc(x[1])
            else:
                newp = self._malloc(x[1])
                try:
                    uc.mem_write(newp, bytes(uc.mem_read(x[0], x[1])))
                except Exception:
                    pass
                ret = newp
        elif name in ('reallocarray', 'memalign', 'aligned_alloc', 'posix_memalign'):
            self.stub_hits[name] += 1
            ret = self._malloc(x[1] if name != 'posix_memalign' else x[2])
        elif name == 'srand':
            self.stub_hits['srand'] += 1
            self.rand_state = x[0] & 0xFFFFFFFF
            self.srand_log = getattr(self, 'srand_log', [])
            self.srand_log.append(x[0] & 0xFFFFFFFF)
            ret = 0
        elif name == 'rand':
            self.stub_hits['rand'] += 1
            st = getattr(self, 'rand_state', 1)
            # bionic legacy rand: LCG 1103515245/12345, return (state/65536)%32768
            st = (st * 1103515245 + 12345) & 0xFFFFFFFF
            self.rand_state = st
            ret = (st >> 16) & 0x7fff
            self.rand_log = getattr(self, 'rand_log', [])
            self.rand_log.append(ret)
        elif name in ('strdup', 'strndup'):
            self.stub_hits[name] += 1
            raw = self._read_cstr(x[0])
            if name == 'strndup' and x[1] < len(raw):
                raw = raw[:x[1]]
            p = self._malloc(len(raw) + 1)
            uc.mem_write(p, raw + b'\x00')
            ret = p
        elif name in ('atoi', 'atol'):
            self.stub_hits[name] += 1
            txt = self._read_cstr(x[0]).decode('latin1').strip()
            m = ''
            for i, ch in enumerate(txt):
                if ch.isdigit() or (i == 0 and ch in '+-'):
                    m += ch
                else:
                    break
            try: ret = int(m) & 0xFFFF_FFFF_FFFF_FFFF
            except Exception: ret = 0
        elif name in ('sscanf',):
            self.stub_hits['sscanf'] += 1
            inp = self._read_cstr(x[0]).decode('latin1')
            fmt = self._read_cstr(x[1]).decode('latin1')
            self.sscanf_log = getattr(self, 'sscanf_log', [])
            self.sscanf_log.append((inp, fmt))
            ret = self._do_sscanf(uc, inp, fmt, x[2], x[3], x[4], x[5])
        elif name == 'strrchr':
            self.stub_hits['strrchr'] += 1
            st = self._read_cstr(x[0])
            ch = x[1] & 0xff
            idx = st.rfind(bytes([ch]))
            ret = (x[0] + idx) if idx >= 0 else 0
        elif name == 'strtoull' or name == 'strtoul':
            self.stub_hits[name] += 1
            txt = self._read_cstr(x[0]).decode('latin1').strip()
            try:
                ret = int(txt, x[2] or 10) & 0xFFFF_FFFF_FFFF_FFFF
            except Exception:
                ret = 0
        elif name == 'strtod':
            ret = 0
            try:
                txt = self._read_cstr(x[0]).decode('latin1').strip()
                import struct as _st
                uc.reg_write(8, _st.unpack('<Q', _st.pack('<d', float(txt)))[0])  # v0
            except Exception:
                pass
        elif name == 'vsnprintf':
            self.stub_hits['vsnprintf'] += 1
            # (char* buf, size_t n, const char* fmt, va_list ap)
            fmt = self._read_cstr(x[2]).decode('latin1')
            va_ptr = x[3]
            out = self._format_va(uc, fmt, va_ptr)
            n = x[1]
            if x[0] and n:
                b = out.encode('latin1')[:n-1] + b'\x00'
                uc.mem_write(x[0], b)
            ret = len(out)
        elif name == 'pthread_cond_destroy':
            ret = 0
        elif name == 'pthread_cond_timedwait':
            self.stub_hits['pthread_cond_timedwait'] += 1
            ret = 110   # ETIMEDOUT
        elif name in ('pthread_cond_wait', 'pthread_cond_broadcast', 'pthread_cond_signal',
                      'pthread_mutex_trylock', 'prctl', 'munmap', 'kill', 'sigaction',
                      'sigemptyset', 'sigaddset', 'sigprocmask', 'getpagesize', 'getpid'):
            self.stub_hits[name] += 1
            ret = 4096 if name == 'getpagesize' else 0
        elif name == 'strtol':
            s = self._read_cstr(x[0]).decode('latin1').strip()
            try:
                ret = int(s, x[2] or 10) & 0xFFFF_FFFF_FFFF_FFFF
            except Exception:
                ret = 0
        elif name in ('pthread_mutex_init', 'pthread_mutex_destroy',
                      'pthread_mutexattr_init', 'pthread_mutexattr_settype',
                      'pthread_mutexattr_destroy', 'pthread_cond_init',
                      'pthread_condattr_init', 'pthread_condattr_setclock',
                      'pthread_condattr_destroy', 'pthread_rwlockattr_init',
                      'pthread_rwlock_init'):
            self.stub_hits[name] += 1
            ret = 0
        elif name in ('__cxa_thread_atexit_impl', '__cxa_atexit'):
            self.stub_hits[name] += 1
            ret = 0
        else:
            handled = False
        if handled:
            uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFF_FFFF_FFFF_FFFF)
            uc.reg_write(UC_ARM64_REG_PC, lr)
            return
        super()._on_code(uc, address, size, _)
