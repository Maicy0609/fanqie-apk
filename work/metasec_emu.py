#!/usr/bin/env python3
"""Unicorn harness: run libmetasec_ml.so (v04.10.03) JNI_OnLoad with a fake
JavaVM/JNIEnv, log every JNI call, capture RegisterNatives, and call the
registered native method directly.

Built on ../unicorn_leaf_diff.py Loader (ELF mapping + relocations + bionic
symbol stubs). Fake JNIEnv lives in its own address range, so the loader's
stub hook never sees it.
"""
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unicorn import UC_HOOK_CODE, UcError
from unicorn.arm64_const import (UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_SP, UC_ARM64_REG_X0)

from unicorn_leaf_diff import BUF, RET_ADDR, STACK, STACK_SIZE, Loader
try:
    from loader2 import Loader2 as _L2
except Exception:
    _L2 = Loader

# ---- fake JNI memory layout ----
JNI_STUB = 0x2500_0000
JNI_STUB_SIZE = 0x10000
ENV_OBJ = 0x2600_0000
ENV_TABLE = 0x2600_0100
VM_OBJ = 0x2600_1000
VM_TABLE = 0x2600_1100
HANDLE_BASE = 0x6000_0000
JNI_HEAP = 0x2700_0000
JNI_HEAP_SIZE = 0x400000

# real dex hierarchy for the metasec Java front layer (jadx classes15/23)
SUPERCLASS = {
    'com/bytedance/mobsec/metasec/ml/MS': 'ms/bd/c/q2',
    'ms/bd/c/q2': 'ms/bd/c/k3',
    'ms/bd/c/k3': 'java/lang/Object',
    'java/lang/Object': None,
}

VM_FUNCS = {3: 'DestroyJavaVM', 4: 'AttachCurrentThread', 5: 'DetachCurrentThread',
            6: 'GetEnv', 7: 'AttachCurrentThreadAsDaemon'}
JNI_FUNCS = {}
for line in open(os.path.join(HERE, 'jni_table.txt')):
    parts = line.split()
    JNI_FUNCS[int(parts[0])] = parts[-1]

JNI_SIG = {
    'FindClass': (1, 'class'), 'GetSuperclass': (1, 'class'),
    'GetStaticMethodID': (3, 'method'), 'GetMethodID': (3, 'method'),
    'RegisterNatives': (3, 'reg'), 'GetJavaVM': (1, 'ptr'),
}


def sx64(v):
    return v - (1 << 64) if v & (1 << 63) else v


class FakeJNI:
    def __init__(self, ld):
        self.ld = ld
        self.uc = ld.uc
        self.objects = {}
        self.stub_map = {}
        self.next_id = 1
        self.methods = {}
        self.natives = []          # [(class, name, sig, fnptr)]
        self.heap_ptr = JNI_HEAP
        self.log = []
        self.pending_exc = 0
        self.ms_ab_switch = 2      # MSC.a default from dex (classes23 MSC.java)
        self.frames = 0
        # map all
        self.uc.mem_map(JNI_STUB, JNI_STUB_SIZE)
        self.uc.mem_write(JNI_STUB, struct.pack('<I', 0xD65F03C0) * (JNI_STUB_SIZE // 4))
        self.uc.mem_map(ENV_OBJ, 0x2000)
        self.uc.mem_map(HANDLE_BASE, 0x10000)
        self.uc.mem_map(JNI_HEAP, JNI_HEAP_SIZE)
        # env/table
        self.uc.mem_write(ENV_OBJ, struct.pack('<Q', ENV_TABLE))
        self.uc.mem_write(ENV_TABLE, b''.join(
            struct.pack('<Q', self.stub(('jni', i))) for i in range(len(JNI_FUNCS))))
        self.uc.mem_write(VM_OBJ, struct.pack('<Q', VM_TABLE))
        tbl = [0] * 8
        for vi in VM_FUNCS:
            tbl[vi] = self.stub(('vm', vi))
        self.uc.mem_write(VM_TABLE, b''.join(struct.pack('<Q', x) for x in tbl))
        self.uc.hook_add(UC_HOOK_CODE, self._on_jni, begin=JNI_STUB, end=JNI_STUB + JNI_STUB_SIZE - 1)

    def stub(self, key):
        # key: ('jni', idx) or ('vm', idx)
        for addr, k in self.stub_map.items():
            if k == key:
                return addr
        if key[0] == 'jni':
            addr = JNI_STUB + key[1] * 0x10
        else:
            addr = JNI_STUB + 0x8000 + key[1] * 0x10
        self.stub_map[addr] = key
        return addr

    # ---- object handles ----
    def alloc(self, spec):
        oid = self.next_id
        self.next_id += 1
        h = HANDLE_BASE + oid * 0x20
        self.objects[h] = spec
        return h

    def resolve(self, h):
        return self.objects.get(h)

    def new_string(self, s):
        return self.alloc(('string', s))

    def new_long(self, v):
        return self.alloc(('long', v))

    def class_handle(self, name):
        for h, spec in self.objects.items():
            if spec == ('class', name):
                return h
        return self.alloc(('class', name))

    def new_bytearray(self, data):
        return self.alloc(('bytearray', bytearray(data)))

    def new_objarray(self, elems, cls=None):
        return self.alloc(('objarray', list(elems), cls))

    def new_object(self, cls):
        return self.alloc(('object', cls))

    def new_stringarray(self, items):
        return self.alloc(('stringarray', [self.new_string(s) for s in items]))

    def alloc_bytes(self, data):
        n = len(data) + 1
        n = (n + 15) & ~15
        if self.heap_ptr + n >= JNI_HEAP + JNI_HEAP_SIZE:
            raise RuntimeError('JNI heap exhausted')
        p = self.heap_ptr
        self.heap_ptr += n
        self.uc.mem_write(p, bytes(data))
        return p

    def cstr(self, addr, limit=4096):
        out = bytearray()
        while len(out) < limit:
            b = bytes(self.uc.mem_read(addr + len(out), 1))
            if b == b'\x00':
                break
            out += b
        return out.decode('utf-8', 'replace')

    def read_va(self, va_ptr, n):
        """Read n 8-byte integer args from an AArch64 AAPCS64 va_list.

        Layout (clang/ld.so for aarch64):
          struct __va_list { void* __stack; void* __gr_top; void* __vr_top;
                             int __gr_offs; int __vr_offs; };
        __gr_offs is negative: next GP arg at __gr_top + __gr_offs.
        """
        stack, gr_top, vr_top, gr_offs, vr_offs = struct.unpack(
            '<QQQii', self.uc.mem_read(va_ptr, 32))
        out = []
        for _ in range(n):
            if gr_offs < 0:
                v = struct.unpack('<Q', self.uc.mem_read(gr_top + gr_offs, 8))[0]
                gr_offs += 8
            else:
                v = struct.unpack('<Q', self.uc.mem_read(stack, 8))[0]
                stack += 8
            out.append(v)
        return out

    # ---- JNI entry ----
    def _on_jni(self, uc, address, size, _):
        key = self.stub_map.get(address)
        if key is None:
            return
        x = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(8)]
        lr = uc.reg_read(UC_ARM64_REG_LR)
        try:
            if key[0] == 'vm':
                ret = self.vm_call(VM_FUNCS[key[1]], x)
            else:
                ret = self.jni_call(key[1], JNI_FUNCS[key[1]], x)
        except Exception as e:
            self.log.append(f'!! JNI hook error {key}: {type(e).__name__}: {e}')
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFF_FFFF_FFFF_FFFF)
        uc.reg_write(UC_ARM64_REG_PC, lr)

    def vm_call(self, name, x):
        self.log.append(f'[vm] {name}')
        if name == 'GetEnv':
            # GetEnv(vm, void** penv, jint version)
            if x[1]:
                self.uc.mem_write(x[1], struct.pack('<Q', ENV_OBJ))
            return 0
        if name == 'AttachCurrentThread' or name == 'AttachCurrentThreadAsDaemon':
            if x[1]:
                self.uc.mem_write(x[1], struct.pack('<Q', ENV_OBJ))
            return 0
        if name == 'DetachCurrentThread':
            return 0
        if name == 'DestroyJavaVM':
            return 0
        return 0

    def jni_call(self, idx, name, x):
        env = x[0]
        log = self.log
        if getattr(self, 'trace_all', False):
            log.append(f'[trace] {name} ' + ' '.join(f'{v:#x}' for v in x[:5]))
        if name == 'GetVersion':
            log.append('[jni] GetVersion')
            return 0x00010006
        if name == 'FindClass':
            n = self.cstr(x[1])
            log.append(f'[jni] FindClass {n}')
            return self.class_handle(n)
        if name == 'GetSuperclass':
            spec = self.resolve(x[1])
            cn = spec[1] if spec and spec[0] == 'class' else '?'
            log.append(f'[jni] GetSuperclass {cn}')
            sup = SUPERCLASS.get(cn)
            if sup is None and cn != 'java/lang/Object':
                sup = 'java/lang/Object'
            return self.class_handle(sup) if sup else 0
        if name in ('GetStaticMethodID', 'GetMethodID'):
            spec = self.resolve(x[1])
            cn = spec[1] if spec and spec[0] == 'class' else '?'
            mn = self.cstr(x[2]) if x[2] else '?'
            sg = self.cstr(x[3]) if x[3] else '?'
            mh = self.alloc(('method', cn, mn, sg, name.startswith('GetStatic')))
            self.methods[mh] = (cn, mn, sg)
            log.append(f'[jni] {name} {cn}.{mn} {sg} -> {mh:#x}')
            return mh
        if name == 'GetObjectClass':
            spec = self.resolve(x[1])
            cn = spec[1] if spec and spec[0] in ('class', 'object') else (
                spec[0] if spec else 'java/lang/Object')
            if spec and spec[0] == 'string':
                cn = 'java/lang/String'
            elif spec and spec[0] == 'long':
                cn = 'java/lang/Long'
            elif spec and spec[0] == 'bytearray':
                cn = '[B'
            elif spec and spec[0] == 'objarray':
                cn = '[Ljava/lang/Object;'
            elif spec and spec[0] == 'stringarray':
                cn = '[Ljava/lang/String;'
            log.append(f'[jni] GetObjectClass {x[1]:#x} -> {cn}')
            return self.class_handle(cn)
        if name == 'RegisterNatives':
            spec = self.resolve(x[1])
            cn = spec[1] if spec and spec[0] == 'class' else f'?({x[1]:#x})'
            n = x[3]
            log.append(f'[jni] RegisterNatives class={cn} n={n}')
            for i in range(n):
                p = x[2] + i * 24
                np, sp, fp = struct.unpack('<QQQ', self.uc.mem_read(p, 24))
                mn = self.cstr(np)
                sg = self.cstr(sp)
                self.natives.append((cn, mn, sg, fp))
                log.append(f'   native {cn}.{mn}{sg} fn={fp:#x}')
            return 0
        if name == 'GetJavaVM':
            log.append('[jni] GetJavaVM')
            if x[1]:
                self.uc.mem_write(x[1], struct.pack('<Q', VM_OBJ))
            return 0
        if name in ('NewGlobalRef', 'NewLocalRef', 'NewWeakGlobalRef'):
            return x[1]
        if name in ('DeleteGlobalRef', 'DeleteLocalRef', 'DeleteWeakGlobalRef'):
            return 0
        if name == 'IsSameObject':
            return int(x[1] == x[2])
        if name == 'GetStringLength':
            spec = self.resolve(x[1])
            return len(spec[1]) if spec and spec[0] == 'string' else 0
        if name == 'GetStringUTFLength':
            spec = self.resolve(x[1])
            return len(spec[1].encode('utf-8')) if spec and spec[0] == 'string' else 0
        if name == 'NewStringUTF':
            s = self.cstr(x[1]) if x[1] else ''
            log.append(f'[jni] NewStringUTF "{s[:80]}"')
            return self.new_string(s)
        if name == 'NewString':
            raw = bytes(self.uc.mem_read(x[1], x[2] * 2))
            s = raw.decode('utf-16-le', 'replace')
            log.append(f'[jni] NewString "{s[:80]}"')
            return self.new_string(s)
        if name == 'GetStringUTFChars':
            spec = self.resolve(x[1])
            s = spec[1] if spec and spec[0] == 'string' else ''
            p = self.alloc_bytes(s.encode('utf-8') + b'\x00')
            if x[2]:
                self.uc.mem_write(x[2], struct.pack('<I', 0))
            return p
        if name == 'ReleaseStringUTFChars':
            return 0
        if name == 'GetStringUTFRegion':
            # (env, jstring str, jsize start, jsize len, char* buf)
            spec = self.resolve(x[1])
            s = spec[1] if spec and spec[0] == 'string' else ''
            b = s.encode('utf-8')[x[2]:x[2] + x[3]] + b'\x00'
            if x[4]:
                self.uc.mem_write(x[4], b)
            return 0
        if name == 'GetStringRegion':
            # (env, jstring str, jsize start, jsize len, jchar* buf)
            spec = self.resolve(x[1])
            s = spec[1] if spec and spec[0] == 'string' else ''
            b = s[x[2]:x[2] + x[3]].encode('utf-16-le')
            if x[4]:
                self.uc.mem_write(x[4], b)
            return 0
        if name == 'GetArrayLength':
            spec = self.resolve(x[1])
            if spec and spec[0] in ('bytearray', 'objarray', 'stringarray'):
                return len(spec[1])
            return 0
        if name == 'NewByteArray':
            return self.new_bytearray(b'\x00' * x[1])
        if name == 'GetByteArrayElements':
            spec = self.resolve(x[1])
            data = bytes(spec[1]) if spec and spec[0] == 'bytearray' else b''
            p = self.alloc_bytes(data + b'\x00')
            if x[2]:
                self.uc.mem_write(x[2], struct.pack('<I', 0))
            return p
        if name == 'ReleaseByteArrayElements':
            spec = self.resolve(x[1])
            if spec and spec[0] == 'bytearray' and x[2] and x[3] == 0:
                spec[1][:] = self.uc.mem_read(x[2], len(spec[1]))
            return 0
        if name == 'GetByteArrayRegion':
            # (env, jbyteArray arr, jsize start, jsize len, jbyte* buf)
            spec = self.resolve(x[1])
            data = bytes(spec[1]) if spec and spec[0] == 'bytearray' else b''
            chunk = data[x[2]:x[2] + x[3]]
            if x[4] and chunk:
                self.uc.mem_write(x[4], chunk)
            return 0
        if name == 'SetByteArrayRegion':
            # (env, jbyteArray arr, jsize start, jsize len, const jbyte* buf)
            spec = self.resolve(x[1])
            if spec and spec[0] == 'bytearray':
                data = bytes(self.uc.mem_read(x[4], x[3]))
                spec[1][x[2]:x[2] + x[3]] = data
            return 0
        if name == 'NewObjectArray':
            elems = [x[3]] * x[1]
            return self.new_objarray(elems, self.resolve(x[2]))
        if name == 'GetObjectArrayElement':
            spec = self.resolve(x[1])
            if spec and spec[0] == 'objarray' and 0 <= x[2] < len(spec[1]):
                return spec[1][x[2]]
            return 0
        if name == 'SetObjectArrayElement':
            spec = self.resolve(x[1])
            if spec and spec[0] == 'objarray':
                spec[1][x[2]] = x[3]
            return 0
        if name in ('GetPrimitiveArrayCritical',):
            spec = self.resolve(x[1])
            data = bytes(spec[1]) if spec and spec[0] == 'bytearray' else b''
            if x[2]:
                self.uc.mem_write(x[2], struct.pack('<I', 0))
            return self.alloc_bytes(data)
        if name == 'ReleasePrimitiveArrayCritical':
            return 0
        if name in ('ExceptionOccurred', 'ExceptionCheck'):
            return 0
        if name in ('ExceptionDescribe', 'ExceptionClear', 'ExceptionCheck'):
            return 0
        if name in ('Throw', 'ThrowNew'):
            spec = self.resolve(x[1])
            log.append(f'[jni] {name} {spec}')
            return 0
        if name in ('PushLocalFrame', 'PopLocalFrame'):
            return 0
        if name == 'EnsureLocalCapacity':
            return 0
        if name == 'GetFieldID':
            cn = (self.resolve(x[1]) or ('?',))[1]
            fn = self.cstr(x[2]); fs = self.cstr(x[3])
            log.append(f'[jni] GetFieldID {cn}.{fn}:{fs}')
            return self.alloc(('field', cn, fn, fs))
        if name == 'GetStaticFieldID':
            cn = (self.resolve(x[1]) or ('?',))[1]
            fn = self.cstr(x[2]); fs = self.cstr(x[3])
            log.append(f'[jni] GetStaticFieldID {cn}.{fn}:{fs}')
            return self.alloc(('sfield', cn, fn, fs))
        # ---- calls ----
        if name.startswith('CallStatic') or name.startswith('CallNonvirtual') or name.startswith('Call'):
            return self.jni_call_method(idx, name, x)
        log.append(f'[jni] UNIMPL {name} idx={idx} args={[hex(v) for v in x[:5]]}')
        return 0

    # ---- Java method calls back into Java layer ----
    def jni_call_method(self, idx, name, x):
        log = self.log
        kind = name
        if kind.startswith('CallStatic'):
            rest = kind[len('CallStatic'):]
            receiver = None
            mid = x[2]
            argbase = 3
            is_static = True
        elif kind.startswith('CallNonvirtual'):
            rest = kind[len('CallNonvirtual'):]
            receiver = x[2]; mid = x[3]; argbase = 4; is_static = False
        else:
            rest = kind[len('Call'):]
            receiver = x[1]; mid = x[2]; argbase = 3; is_static = False
        # suffix V / A  (and no suffix = varargs in registers)
        variant = ''
        for suf in ('V', 'A'):
            if rest.endswith(suf):
                variant = suf
                rest = rest[:-len(suf)]
                break
        # rest is return type: Object, Long, Void, Boolean, Int, ...
        spec = self.resolve(mid) if mid else None
        if not spec or spec[0] != 'method':
            log.append(f'[jni] {name} mid={mid:#x} (unknown method)')
            return 0
        cn, mn, sg = spec[1], spec[2], spec[3]
        # gather raw args
        if variant == 'V':
            try:
                vp = x[argbase]
                fields = struct.unpack('<QQQii', self.uc.mem_read(vp, 32)) if vp else None
                log.append(f'   [va] ptr={vp:#x} fields={fields}')
                if getattr(self, 'trace_all', False) and fields:
                    st, gt, vt, go, vo = fields
                    base = gt - 64
                    words = struct.unpack('<8Q', self.uc.mem_read(base, 64))
                    log.append(f'   [va] gr_base={base:#x} words={[hex(w) for w in words]}')
                    sw = struct.unpack('<4Q', self.uc.mem_read(st, 32))
                    log.append(f'   [va] stack={st:#x} words={[hex(w) for w in sw]}')
            except Exception as e:
                pass
            args = self.read_va(x[argbase], 5)
        elif variant == 'A':
            # jvalue* args
            arr = x[argbase]
            args = [struct.unpack('<Q', self.uc.mem_read(arr + i * 8, 8))[0] for i in range(4)] if arr else []
        else:
            args = [x[argbase + i] for i in range(5)]
        # resolve arg specs
        def desc(h):
            s = self.resolve(h)
            if s is None:
                return f'{h:#x}'
            return repr(s)[:120]
        log.append(f'[jni] {name} {cn}.{mn}{sg} raw={[hex(v) for v in x[:6]]} args={[desc(a) for a in args]}')
        rv = self.dispatch_java(cn, mn, sg, args, rest)
        # builtin behaviour for a few JDK methods on our fake objects
        if rv is None:
            rv = self.builtin_method(cn, mn, sg, args, receiver, rest)
        log.append(f'   -> {rv if not isinstance(rv, int) or abs(rv) < 10**9 else hex(rv)}')
        return rv if rv is not None else 0

    def builtin_method(self, cn, mn, sg, args, receiver, ret):
        rspec = self.resolve(receiver) if receiver else None
        if mn == 'currentThread' and cn == 'java/lang/Thread':
            if getattr(self, 'main_thread', None) is None:
                self.main_thread = self.new_object('java/lang/Thread')
            return self.main_thread
        if rspec and rspec[0] == 'object' and rspec[1] == 'java/lang/Thread':
            if mn == 'getName': return self.new_string('main')
            if mn == 'getId': return 1
            if mn == 'getPriority': return 5
            if mn == 'getStackTrace':
                if getattr(self, 'fake_stack', None) is None:
                    specs = [
                        ('android.app.ActivityThread', 'main', 'ActivityThread.java', 7820, False),
                        ('android.os.Looper', 'loop', 'Looper.java', 205, False),
                        ('android.app.ActivityThread', 'main', 'ActivityThread.java', 7100, False),
                    ]
                    self.fake_stack = [self.alloc(('object', 'java/lang/StackTraceElement', sp)) for sp in specs]
                return self.new_objarray(list(self.fake_stack), self.class_handle('java/lang/StackTraceElement'))
            if mn == 'isAlive': return 1
            if mn == 'toString': return self.new_string('Thread[main,5,main]')
        if rspec and rspec[0] == 'object' and rspec[1] == 'java/lang/StackTraceElement':
            meta = rspec[2] if len(rspec) > 2 else ('foo.Bar', 'baz', 'Bar.java', 1, False)
            cls_, meth, file_, line, native = meta
            if mn == 'getClassName': return self.new_string(cls_)
            if mn == 'getMethodName': return self.new_string(meth)
            if mn == 'getFileName': return self.new_string(file_)
            if mn == 'getLineNumber': return line
            if mn == 'isNativeMethod': return 1 if native else 0
            if mn == 'toString': return self.new_string(f'{cls_}.{meth}({file_}:{line})')
        if mn == 'getAppSettings':
            key = None
            if args:
                a0 = self.resolve(args[0])
                if a0 and a0[0] == 'string': key = a0[1]
            self.log.append(f'   [java] getAppSettings({key!r})')
            tbl = getattr(self, 'app_settings', None)
            if tbl is None:
                tbl = {'ms_settings_prefix_8': '{"type":0,"value":1}'}
                self.app_settings = tbl
            v = tbl.get(key)
            return self.new_string(v) if v is not None else 0
        if mn == 'checkAppSettingsUpdated':
            return 1
        if mn == 'getPackageName':
            return self.new_string('com.dragon.read')
        if mn == 'getApplicationContext' or mn == 'getBaseContext':
            return receiver
        if mn == 'getAbsolutePath' and rspec and rspec[0] == 'string':
            return self.new_string('/data/user/0/com.dragon.read/files')
        if mn == 'toString' and rspec and rspec[0] == 'object':
            return self.new_string('obj')
        if mn == 'valueOf' and cn == 'java/lang/Long':
            return self.new_long(args[0] & 0xFFFF_FFFF_FFFF_FFFF)
        if mn == 'valueOf' and cn == 'java/lang/Integer':
            return self.alloc(('int', args[0] & 0xFFFFFFFF))
        if mn == 'intValue' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] in ('int', 'long'):
                return spec[1] & 0xFFFFFFFF
            return 0
        if mn == 'valueOf' and cn == 'java/lang/Boolean':
            return self.alloc(('boolean', bool(args[0] & 0xff)))
        if mn == 'booleanValue' and receiver:
            spec = self.resolve(receiver)
            return 1 if spec and spec[0] == 'boolean' and spec[1] else 0
        if mn == 'longValue' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] == 'long':
                return spec[1] & 0xFFFF_FFFF_FFFF_FFFF
            return 0
        if mn == 'intValue' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] == 'long':
                return spec[1] & 0xFFFFFFFF
            return 0
        if mn == 'toString' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] in ('string', 'long'):
                return self.new_string(str(spec[1]))
            return self.new_string('')
        if mn == 'getBytes' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] == 'string':
                return self.new_bytearray(spec[1].encode('utf-8'))
            return self.new_bytearray(b'')
        if mn == 'length' and receiver:
            spec = self.resolve(receiver)
            if spec and spec[0] == 'string':
                return len(spec[1])
            return 0
        if mn == 'equals' and receiver and args:
            return int(receiver == args[0])
        return 0

    def dispatch_java(self, cn, mn, sg, args, ret):
        # only the metasec Java front layer matters here
        if mn == 'b' and sg == '(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object;':
            cmd = args[0] & 0xffffffff
            i2 = args[1] & 0xffffffff
            j = sx64(args[2])
            s_obj = self.resolve(args[3])
            o_obj = self.resolve(args[4])
            self.log.append(f'   [java] MS.b cmd={cmd:#x} i2={i2} j={j} str={s_obj} obj={repr(o_obj)[:80]}')
            return self.java_ms_b(cmd, i2, j, s_obj, o_obj)
        if mn == 'a' and sg == '()V' and cn in ('MS', 'com/bytedance/mobsec/metasec/ml/MS'):
            self.log.append('   [java] MS.a()V (async init callback)')
            return 0
        return None

    def java_ms_b(self, cmd, i2, j, s_obj, o_obj):
        """Emulate ms.bd.c.d3.a() for the commands native calls during init.

        From jadx(dex classes15.ms.bd.c.d3 / classes23.MSC):
          0x1000000E -> Long.valueOf(MSC.GetABSwitch())  (static field a, default 2)
          0x1000000F -> Long.valueOf(MSC.GetDelayTime()) (static field b, default 0)
          0x10000001 -> "W*H" string; 0x10000002/3 -> "np"; 0x10000004 -> c5.a("")...
        Only cmds that are pure are implemented; others return null (logged).
        """
        if cmd in (0x2000001, 0x2000002):
            # d3 dispatch -> b3.i case 33554433/33554434: a.b(j)/b.b(j) register the
            # security-factor callback in NetworkParams, then return Boolean.TRUE.
            self.log.append(f'   [java] security handle registered from MS.b cmd={cmd:#x}: j={j:#x}')
            self.security_handle = j
            return self.alloc(('boolean', True))
        if cmd == 0x1000000E:
            return self.new_long(self.ms_ab_switch)
        if cmd == 0x1000000F:
            return self.new_long(0)
        if cmd in (0x10000002, 0x10000003):
            return self.new_string('np')
        if cmd == 0x10000009:  # case 268435465: IME list string
            return self.new_string('')
        if cmd == 0x1000000A:  # 268435466: default -> null
            return 0
        if cmd == 0x1000000B:  # 268435467: n1.b(ctx) -> null
            return 0
        return 0

    def call(self, addr, args, count=200_000_000):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
        for i, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xFFFF_FFFF_FFFF_FFFF)
        uc.reg_write(UC_ARM64_REG_LR, RET_ADDR)
        uc.emu_start(addr, RET_ADDR, count=count)
        return uc.reg_read(UC_ARM64_REG_X0)


def main():
    apk = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'fanqie.apk')
    so_path = os.path.join(HERE, 'libmetasec_ml.so')
    if not os.path.exists(so_path):
        with zipfile.ZipFile(apk) as z:
            open(so_path, 'wb').write(z.read('lib/arm64-v8a/libmetasec_ml.so'))
    so = open(so_path, 'rb').read()
    ld = _L2(so)
    jni = FakeJNI(ld)
    print(f'relocations={ld.reloc_counts} undefined={len(ld.stub_names)}')
    print(f'stub addr range check: ret_addr={RET_ADDR:#x}')

    # run INIT_ARRAY (16 entries) like dlopen would
    ia = ld.elf.get_section_by_name('.init_array')
    base_vaddr = None
    for seg in ld.elf.iter_segments():
        if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= ia['sh_addr'] < seg['p_vaddr'] + seg['p_memsz']:
            base_vaddr = seg['p_vaddr']
    inits = []
    raw = ld.uc.mem_read(0x10000000 + ia['sh_addr'], ia['sh_size'])
    for i in range(0, ia['sh_size'], 8):
        inits.append(struct.unpack_from('<Q', raw, i)[0])
    print(f'init_array entries: {[hex(v) for v in inits]}')
    for k, fn in enumerate(inits):
        before_stubs = dict(ld.stub_hits)
        before_faults = len(ld.faults)
        try:
            r = jni.call(fn, [0, 0, 0], count=20_000_000)
            print(f'  init[{k}] {fn:#x} -> ret={r:#x} stubs={sum(ld.stub_hits.values())-sum(before_stubs.values())} faults={len(ld.faults)-before_faults}')
        except (UcError, RuntimeError) as e:
            print(f'  init[{k}] {fn:#x} FAULT {type(e).__name__}: {e} pc={ld.uc.reg_read(UC_ARM64_REG_PC):#x}')
        for l in jni.log[-8:]:
            print('     ', l)
        jni.log.clear()
    print('stub hits after init:', dict(ld.stub_hits))
    print('unhandled:', dict(ld.unhandled_stubs))
    print('faults:', ld.faults[:5])

    print('=== JNI_OnLoad ===')
    try:
        r = jni.call(ld.symbols['JNI_OnLoad'], [VM_OBJ, 0], count=500_000_000)
        print(f'JNI_OnLoad -> {r:#x} pc={ld.uc.reg_read(UC_ARM64_REG_PC):#x}')
    except (UcError, RuntimeError) as e:
        print(f'JNI_OnLoad FAULT {type(e).__name__}: {e} pc={ld.uc.reg_read(UC_ARM64_REG_PC):#x}')
    for l in jni.log:
        print(l)
    print('natives:', jni.natives)
    print('stub hits total:', dict(ld.stub_hits))
    print('unhandled total:', dict(ld.unhandled_stubs), ld.unhandled_args.get('syscall', [])[:5])
    print('faults total:', ld.faults[:10])


if __name__ == '__main__':
    main()
