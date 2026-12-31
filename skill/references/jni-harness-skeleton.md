# Fake JNIEnv + Unicorn harness notes

These are the pieces that matter. Adapt names/addresses; keep the invariants.

## Address layout (one working choice)

```
BASE       = 0x1000_0000  # .so mapped at BASE + p_vaddr
STACK      = 0x2000_0000  # 1 MiB
TLS        = 0x2400_0000  # canary at TLS+0x28, TPIDR_EL0 = TLS
JNI_STUB   = 0x2500_0000  # stub slots: 16 B each, pre-filled with `ret`
ENV_OBJ    = 0x2600_0000  # [ENV_OBJ] = ENV_TABLE
ENV_TABLE  = 0x2600_0100  # 233 qwords -> JNI_STUB + idx*0x10
VM_OBJ     = 0x2600_1000  # [VM_OBJ] = VM_TABLE
VM_TABLE   = 0x2600_1100  # 8 qwords
HANDLE     = 0x6000_0000  # fake jobject handles: 0x6000_0000 + id*0x20
JNI_HEAP   = 0x2700_0000  # bytes returned by GetStringUTFChars / GetByteArrayElements
LIB_HEAP   = 0x2800_0000  # 64 MiB bump heap for the library's malloc
RET_ADDR   = 0x2300_0000  # sentinel LR; emu_start stops there
```

Stub page: `mem_write(page, struct.pack('<I', 0xD65F03C0) * n)` so a missed hook still returns.
Install `uc.hook_add(UC_HOOK_CODE, fn, begin=JNI_STUB, end=JNI_STUB+size-1)`.

## JNI table indices (verify with scripts/gen_jni_table.py on NDK jni.h)

Full list is generated; important ones:

```
GetVersion 4        FindClass 6        GetSuperclass 10
GetMethodID 33      GetFieldID 94      GetStaticMethodID 113
CallObjectMethodV 35   CallLongMethodV 53   CallIntMethodV 50
CallStaticObjectMethodV 115   CallStaticLongMethodV 133   CallStaticVoidMethodV 142
GetStaticFieldID 144  NewString 163  NewStringUTF 167
GetStringUTFChars 169  GetArrayLength 171  NewObjectArray 172
GetObjectArrayElement 173  SetObjectArrayElement 174  NewByteArray 176
GetByteArrayElements 184  ReleaseByteArrayElements 192
GetByteArrayRegion 200   SetByteArrayRegion 208
RegisterNatives 215   UnregisterNatives 216   GetJavaVM 219
GetStringUTFRegion 221   ExceptionCheck 228   GetObjectRefType 232
```

`JavaVM` invoke table (`JNIInvokeInterface`) has **3 reserved slots**:
`3 DestroyJavaVM, 4 AttachCurrentThread, 5 DetachCurrentThread, 6 GetEnv, 7 AttachCurrentThreadAsDaemon`.
`GetEnv(vm, void** penv, jint ver)` writes `ENV_OBJ` to `*penv` and returns 0.

## Object model

```python
# handles are ints; registry: handle -> tag tuple
('class', 'ms/bd/c/k3')
('string', 'abc')
('long', 123)          # also used for jlong pointers (handle returned by SDK init)
('boolean', True)      ('int', 7)
('method', owner, name, sig, is_static)
('bytearray', bytearray(b'...'))
('objarray', [h1, h2], class_handle)   ('stringarray', [h1, ...])
```

Use `self.class_handle(name)` deduplicated; keep `SUPERCLASS` map of the real dex hierarchy and
return it from `GetSuperclass`. Fallback `'java/lang/Object'`, and `None` for `java/lang/Object`.

## Reading aarch64 va_list (`*V` JNI calls)

`va_list` for AArch64 (AAPCS64) is
`struct __va_list { void* stack; void* gr_top; void* vr_top; int gr_offs; int vr_offs; };`
First GP vararg = `gr_top + gr_offs` (gr_offs is negative); when `gr_offs >= 0` read from `stack`.
`struct.unpack('<QQQii', mem_read(va_ptr, 32))`.
Do not assume the va_list belongs to the JNI function itself — callers often build it in a variadic
helper; always sanity-check the first decoded arg (e.g. cmd value) in logs.

## jni_call dispatch essentials

```python
if name == 'FindClass': return class_handle(cstr(x[1]))
if name == 'GetSuperclass': return class_handle(SUPERCLASS.get(cn, 'java/lang/Object'))
if name in ('GetStaticMethodID', 'GetMethodID'):
    return alloc(('method', cls_name, cstr(x[2]), cstr(x[3]), name.startswith('GetStatic')))
if name == 'RegisterNatives':
    # x1=class, x2=JNINativeMethod* (24B each: char* name, char* sig, void* fnPtr), x3=n
    for i in range(x[3]): read name/sig/fnptr; record natives.append((cls, name, sig, fnptr))
    return 0
if name == 'GetObjectClass':
    # map fake object tag -> 'java/lang/String', 'java/lang/Long', '[B', '[Ljava/lang/String;', ...
if name == 'NewStringUTF': return new_string(cstr(x[1]))
if name == 'GetStringUTFChars':
    p = alloc_bytes(s.encode() + b'\0')   # never free, bump heap
    if x[2]: mem_write(x[2], u32(0))      # isCopy = false
    return p
if name == 'GetStringUTFRegion':  # (env, str, start, len, buf)
    mem_write(x[4], s.encode()[x[2]:x[2]+x[3]] + b'\0')
if name == 'GetStringRegion':     # (env, str, start, len, jchar* buf)
    mem_write(x[4], s[x[2]:x[2]+x[3]].encode('utf-16-le'))
if name == 'GetArrayLength': return len(arr)
if name == 'NewByteArray': return new_bytearray(bytearray(x[1]))
if name == 'GetByteArrayElements':
    p = alloc_bytes(bytes(data) + b'\0'); if x[2]: mem_write(x[2], u32(0)); return p
if name == 'GetByteArrayRegion':  # (env, arr, start, len, buf)
    mem_write(x[4], data[x[2]:x[2]+x[3]])
if name == 'SetByteArrayRegion':  # (env, arr, start, len, buf)
    arr[x[2]:x[2]+x[3]] = mem_read(x[4], x[3])
if name == 'NewObjectArray': return objarray([x[3]] * x[1], x[2])
if name in ('GetObjectArrayElement', 'SetObjectArrayElement'): ...
if name == 'GetJavaVM': mem_write(x[1], u64(VM_OBJ)); return 0
```

For `Call*`:
- Strip suffix `V`/`A`, detect static vs instance from the name; gather 5 raw args via va_list (`V`),
  `jvalue*` array (`A`), or x-registers directly.
- Resolve the method handle to `(owner, name, sig)`; dispatch known Java methods (a generic
  `self.dispatch_java(...)` returning `None` for unknown), then a builtin fallback for JDK methods:
  `Long.valueOf(long)`, `Integer.valueOf(int)`, `Boolean.valueOf(bool)`, `longValue`, `intValue`,
  `getBytes(String)`, `toString`, `length`, `equals`.

## Loader / runtime stubs

- Run `.init_array` entries (after relocations) before `JNI_OnLoad`.
- Undefined imports to implement (beyond memcpy/memset/strlen):
  `malloc/calloc/realloc/free` (big heap), `pthread_mutex_*` → 0, `pthread_key_create` (assign key +
  write int), `pthread_setspecific/getspecific` (real dict!), `pthread_once` (run once via a
  trampoline), `clock_gettime/gettimeofday` (write time; optionally increment per call),
  `getauxval` → 0, `syscall` (gettid → 1234, others 0), `__cxa_thread_atexit_impl`,
  `sigaction/sigemptyset/sigaddset/sigprocmask` (return 0; bionic sigset_t is 8 bytes if you forward
  to glibc you'll smash the canary — that's a QEMU/glibc problem, not Unicorn's).
- **A zero-returning stub that looks harmless can be the real bug.** Keep a list of stubs that were
  hit but unhandled; the obfuscated code will fault later (`pc=0` or unmapped write) and look like a
  VM bug. Full set that mattered for metasec:
  `strdup/strndup` (must `malloc` + copy!), `atoi/atol/strtol/strtoul/strtoull`, `sscanf`
  (patterns `%d %u %x %lx %s %c`; write through the pointer args!), `vsnprintf/snprintf`
  (va_list formatting), `strrchr/strtod`, `srand/rand` (own deterministic LCG), `memchr`, `memcmp`,
  `strncmp`, `pthread_cond_timedwait` (return 110 ETIMEDOUT), `pthread_cond_wait/destroy/broadcast/signal`,
  `pthread_mutex_trylock`, `prctl/munmap/kill/getpagesize`.
- **VFS syscalls**: implement `openat/read/write/lseek/fstat/newfstatat/faccessat/close` against a
  dict `path -> bytes`. Return `-ENOENT` for unknown opens (do NOT hand out fake fd+empty read: the
  lib may parse an empty buffer as a valid empty config and take a degraded path). For `fstat` on
  aarch64 bionic fill `st_mode=0x81a4` at 16, `st_size` at 48, `st_blksize=4096` at 56.
- `pthread_create(pthread_t*, attr, start, arg)` → record `(start, arg)`, write fake tid, return 0;
  run queued thread bodies later on a second stack with a bounded instruction count.
- `svc`: `uc.hook_add(UC_HOOK_INTR, cb)`; PC is already after `svc`; set X0 and return.
  Handle openat, mmap (map fresh pages), futex, tgkill, rt_sigprocmask, gettid, clock_gettime, etc.
- Add a tiny `memcpy_log` for size ≤ 16 (`dst, src, len, LR`): it reveals where 4-byte/16-byte
  secrets/keys are copied from stack buffers, which you can then trace with a memory-write hook.

## Fake Java objects that unlock control flow

Implement on demand as the logs show them (each one was a real blocker in a stripped SDK):

- `java/lang/Thread`: static `currentThread()` → a fake Thread handle; `getStackTrace()` → a
  non-empty object array of fake `StackTraceElement` (returning empty array caused a later crash);
  `StackTraceElement.getClassName/getMethodName/getFileName/getLineNumber/isNativeMethod`.
- `android/content/Context`: `getPackageName()` → real package name; `getApplicationContext()` → self.
- Application callback objects registered into native via a command (e.g. metasec SwitchManager via
  `k3.a(0xA000003, 0, 0, null, obj)`): native calls `getAppSettings(key)` for keys like
  `ms_settings_prefix_1..18`; return the app's real JSON, e.g. `{"type":0,"value":1}` for the
  enabled prefix and null for the rest.
- `String.getBytes("utf-8")` must return a real bytearray object; `Long/Boolean/Integer.valueOf`
  must return your registered objects (otherwise later `longValue`/`booleanValue` calls give 0).

## The real handle may come from a native→Java callback

Do not assume `cmd_get_handle` (e.g. `0x4000002` returning `java.lang.Long`) is the handle the
signing/security command needs. Native may pass a session `long j` to Java in a callback such as
`MS.b(0x2000001, 0, j, ...)`; the Java dispatcher registers that `j` (e.g. `h5.a(j)` →
`NetworkParams.setAddSecurityFactorProcessCallback`). Record every `long` argument in every
`CallStatic*` callback, collect candidate handles, and try the target command with each — using
the wrong handle can fault deep inside obfuscated code.

## Memory scanning as an oracle

- After each successful command, scan heap/stack for the plaintexts you expect (`version string`,
  `appID`, `ts`, `url`, `ts-licenseId-appID` strings, protobuf messages containing a known 16-byte
  MAGIC/version string). The plaintext proto of an encrypted envelope is often still on the heap.
- To find where a value came from: search memory for it, re-run and `UC_HOOK_MEM_WRITE` on that
  exact address (deterministic allocator order), then disassemble the PC; or find the `memcpy` whose
  dst is that address and follow its `src` to the stack buffer.
- Hook `NewStringUTF` to observe the order in which header names/values are produced; hook the
  library's base64 encoder entry to get the raw bytes before encoding.

## Iteration loop that converges

1. Run init_array → JNI_OnLoad with zero fake VM → note fault PC → disassemble ±0x40 bytes → infer
   which vtable slot was expected (offset/8) → implement.
2. Read the JNI call log after each run. When a call returns bad data, the library will fault later
   in its own code (e.g. `ldr x8, [x8]` with x8=0) — check the **last 10 JNI calls** first.
3. When `RegisterNatives` appears, record the fn pointer (BASE-relative). Call it with
   `[ENV_OBJ, class_handle(cls), *args]` and `LR = RET_ADDR`.
4. Validate with a known command whose plaintext is implied by Java usage (string decryptor). Only
   then trust synthesized configs and signature outputs.
5. Be explicit in the report that fake-env return values (device info, license acceptance) can
   change paths; mark what was not verified on a real device.
