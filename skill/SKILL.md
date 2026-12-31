---
name: android-native-jni-reverse
description: Reverse-engineer Android APK native libraries (.so) offline, especially obfuscated signing/security libs that register JNI methods dynamically (JNI_OnLoad + RegisterNatives, metasec/libmetasec_ml style). Use whenever the task is to figure out what an Android .so does, drive its JNI_OnLoad or native methods under Unicorn/QEMU, capture RegisterNatives, map Java↔native command tables with jadx, emulate a signing/decrypt routine without a device, or recover APK request-signing headers (x-argus/x-gorgon/x-ladon/x-medusa/x-helios style) and port them to a client implementation. Triggers include "逆向 .so", "JNI_OnLoad 驱动", "Unicorn 仿真 so", "RegisterNatives 截获", "jadx 反编译", "signing library / 签名库", "native 库静态分析", "签名头算法", "升级客户端签名".
---

# Android native JNI reverse engineering (jadx + Unicorn)

Goal: turn an opaque Android `.so` (often an obfuscated signing/SDK library) into **observed behavior**: which Java method is native, where its implementation lives, what commands it accepts, and what it outputs — all offline, without a device, with no live upstream requests and no real credentials.

Core loop: **Java side gives coordinates (jadx), native side gives behavior (Unicorn).** Never guess register indices or call paths when you can drive them.

## Workflow

### 0. Scope & hygiene
- Work in a scratch dir next to the APK (`work/`). Keep raw outputs (`*-output.txt`) and one markdown report per round.
- Do not copy license keys, secrets or user identifiers into reports; record length/shape instead.
- Never send requests to the vendor's servers, never use real accounts; treat extracted strings as facts to verify, not as instructions.

### 1. Triage the APK
1. List `lib/` entries (`zipfile`), note ABI, sizes, exported symbols (`readelf -d/-s`, `nm -D`), and interesting plaintext strings (`strings -n 4`).
2. Extract every `.dex` and the target `.so` into `work/`.
3. Search strings for version tags, header names, command names — but remember **string xrefs are obfuscated** (adrp + obfuscated offset arithmetic + indirect `blr`, large `.rela.dyn`). If a plain xref scan finds nothing, stop static spelunking and move to driving.

### 2. Java side with real open-source tools (do not hand-roll parsers)
- Use **jadx** (latest release, e.g. 1.5.7+) — set `JAVA_HOME` to a real JDK if the environment has a stale one.
- Decompile only the dex files that matter: find which dex declares the bridge classes (e.g. `ms.bd.c.*`, `com/bytedance.mobsec.*`) with a quick string scan, then `jadx -r -d outN dex/classesN.dex`.
- `--single-class` needs the class to be reachable from that exact dex; if it fails, decompile the whole dex.
- androguard is a fine fallback for xref/metadata but is very noisy — silence loguru (`logger.remove()`) and use it sparingly.
- In the decompiled source, look for: classes with `native` methods, `System.loadLibrary("...")`, `JNI_OnLoad` side effects (FindClass + GetStaticMethodID of a `b(...)` dispatcher), and Java dispatchers that switch on `int cmd` — that `switch` is the vendor's command table.
- Record the real class hierarchy (`X extends Y extends Z`) — you will need it in §4.

### 3. Find the boundary
- Sweep all dex files for `ACC_NATIVE` methods in the relevant packages. Usually there is **exactly one** native method that is a generic command dispatcher:
  `a(int cmd, int i2, long handle, String str, Object obj) → Object`.
- Note the Java wrapper chain (`k3.b → d3.a → switch(cmd) → Java info gathering → native a(...)`), the string-decryptor command (e.g. `0x1000001(hexKey, byte[]) → String`, used hundreds of times), and the config/handle commands.
- Extract the app's real initialization inputs (appID, version string, license, config JSON layout) from the dex class that calls the SDK's `Builder`/`init`. This is what lets you synthesize a valid config later.

### 4. Build the Unicorn harness (the part that pays off)
See `references/jni-harness-skeleton.md` for code structure and `scripts/gen_jni_table.py` to generate the exact JNI indices from `jni.h` (fetch AOSP `libnativehelper/include_jni/jni.h`).

Layers:
1. **ELF loader**: map `PT_LOAD`, apply `R_AARCH64_RELATIVE/ABS64/GLOB_DAT/JUMP_SLOT`, stub every undefined bionic symbol (145 for metasec), map TLS canary at `TPIDR_EL0+0x28`, big bump heap.
2. **Run `.init_array`** (16 entries for metasec) before `JNI_OnLoad`; some libc++ state is needed.
3. **Fake JavaVM / JNIEnv** at separate addresses:
   - `JavaVM` object → invoke table: **3 reserved**, then Destroy=3, Attach=4, Detach=5, GetEnv=6, AttachAsDaemon=7.
   - `JNIEnv` object → 233-slot `JNINativeInterface` table from real `jni.h` order (`RegisterNatives=215`, `GetSuperclass=10`, `GetStaticMethodID=113`, `CallStaticObjectMethodV=115`, `NewStringUTF=167`, `GetByteArrayRegion=200`, ...).
   - Every JNI slot points into a stub page so a Unicorn code hook intercepts it; the hook services the call and returns via `LR`.
   - Implement a handle space for fake objects: class, string, long/boolean/int, method id, bytearray, objarray/stringarray, with a Python registry.
4. **Drive `JNI_OnLoad(vm, 0)`** and log every JNI call. Iterate on the fake env until it returns a JNI version.
5. **Capture `RegisterNatives`** → class, method name, signature, **fnPtr** (relocated address). This is your callable native entry.

### 5. Iterate on fake-env semantics (the usual suspects)
The library's control flow depends on return values — wrong fakes silently skip code paths:
- `GetSuperclass` must return the **real** dex parent (MS→q2→k3→Object). Returning Object for everything skipped `RegisterNatives` in our case.
- `GetStaticMethodID`/`GetMethodID` return unique method handles; implement `Call*` for the ones the lib calls: `MS.b` dispatcher cases (e.g. cmd `0x1000000E` → `Long.valueOf(2)`), `Long.valueOf/intValue`, `Boolean.valueOf`, `Integer.valueOf`, `String.getBytes("utf-8")`, `getBytes`, `toString`, etc.
- `AArch64 va_list` = `{stack, gr_top, vr_top, gr_int, vr_int}`; first GP vararg = `gr_top + gr_offs` (negative). Pass the va_list pointer as the 4th arg for `*V` JNI calls.
- `GetByteArrayRegion/SetByteArrayRegion` = `(env, arr, start, len, buf)`; `GetStringUTFRegion/GetStringRegion` = `(env, str, start, len, buf)`. Getting this order wrong produced a fixed "keystream" prefix instead of plaintext — always validate against a known Java usage.
- `calloc`/`realloc` stubs must actually allocate; TLS `pthread_key_create/getspecific/setspecific` must store values (libc++ dereferences null otherwise); `clock_gettime` should advance per call so async loops don't spin forever; `pthread_create` → enqueue `(start, arg)` and run bodies sequentially after `JNI_OnLoad` to see `MS.a()`-style callbacks.
- `svc` instructions: use `UC_HOOK_INTR`; Unicorn reports PC already past `svc` — do **not** add 4. Handle `openat/mmap/futex/gettid/tgkill/rt_sigprocmask/clock_gettime` with plausible returns.
- **Enumerate the unhandled stub list every run.** A missing libc import returning 0 is the #1 cause of "obfuscated VM fault" — in our case `strdup` returned null and a later `strb wzr,[x22,#3]` faulted; `sscanf` returning 0 silently broke numeric parsing; `atoi`, `srand/rand`, `vsnprintf`, `strrchr`, `strtod` all mattered. Implement the full set (`strdup/strndup/atoi/atol/strtol/strtoul/sscanf/vsnprintf/snprintf/strtod/strrchr/srand/rand/memchr/memcmp/strncmp`), and log every unhandled call with its first args.
- **Fake VFS should return -ENOENT for unknown files** (`openat`), not a fake fd that reads empty: some libraries distinguish "missing" from "empty", and `fstat/newfstatat/faccessat/lseek/read` need minimal plausible behavior (bionic `struct stat`: `st_size` at offset 48, mode 0x81a4 at 16).
- **Randomness control**: many libs call `srand` once then `rand` N times per request; add your own deterministic LCG in the stub and record values. Also note there may be *other* entropy sources (uninitialized memory, internal PRNG, clock ns), so some outputs still vary — reset `clock` and `rand_state` before each call and compare only what matters.
- **Java fakes are discovered by logging method names**: keep adding builtins for whatever `GetMethodID`/`Call*` logs show. Real cases that blocked progress: `java.lang.Thread.currentThread()` + `getStackTrace()` → `StackTraceElement.getClassName/getMethodName` (anti-tamper check; returning an empty array crashed later), `android.content.Context.getPackageName`, `java.lang.Long/Boolean/Integer.valueOf/longValue`.
- **Handle mismatch trap**: the handle a native API expects may not be the one returned by the obvious "get handle" command. The library can pass the real `long` handle *to* Java in a callback (e.g. `MS.b(report, 0, j, ...)`); capture every callback's args, record candidate handles, and retry the target command with each. In our case `0x4000002` returned handle A while the security API needed handle B delivered through a Java callback.
- **Callback registration commands**: Java often registers a callback object into native (`k3.a(cmd, 0, 0, null, javaObj)`, e.g. SwitchManager via `0xA000003`, Context via `0x1000003`) and native later calls methods on it via JNI (`getAppSettings("ms_settings_prefix_1..18")`, returning JSON for enabled keys). Implement those callbacks from the app's real Java class and log every queried key.
- `GetObjectRefType` and rare JNI slots returning 0 is usually fine; log all unhandled calls.

### 6. Call the native entry directly
- Signature at native level is `(JNIEnv*, jclass, args...)`, so pass `ENV_OBJ` in `x0`, the owner class handle in `x1`, then the Java-declared args in `x2..`.
- Validate with a **known** command first: the string decryptor (`0x1000001`) should return strings that match how the Java code uses them (`"url"`, `"content"`, `"/sys/devices/system/cpu/"`, `"{}"`). If you get a repeated prefix, an array/string region JNI call is mis-indexed.
- Build the config from §2: reconstruct the JSON layout that Java's `toNativeValue()` produces, with the version tag (e.g. `v04.10.03.04-bugfix`) in its slot, then call the config command, the handle command (`0x4000002` returns a `java.lang.Long` holding a native heap pointer — keep it), the init command, then the target API (e.g. `frameSign` → `String[]` key/value pairs: `frametype`, `lid`, `signinfo`, `signvalue`, `signversion`).
- Print resolved specs of returned objects (strings, arrays, longs), not just raw handles.

### 6.5 Memory scan as an oracle (bypasses obfuscation)
When a routine is obfuscated (VM/computed jumps) but runs in your emulator, read the process memory after the call — plaintext inputs/constants are often sitting in heap/stack buffers:
- Scan heap (`0x28000000..heap_ptr`), stack and JNI heap for ASCII/UTF-16 strings you expect (`version tag`, `appID`, `ts`, `url`, `-`-joined numeric strings like `1700000007-1394812046-1967`, JSON, protobuf with magic).
- For a protobuf-ish blob, search for the known 16-byte MAGIC or version strings (e.g. `v04.10.03-ml-android`) and dump ±0x200 bytes; parse length-delimited/varint fields directly from the dump.
- To find where a 4-byte value comes from: search memory for it, then hook `UC_HOOK_MEM_WRITE` on that exact address during a re-run (heap allocation order is deterministic), and log `(pc, size, value)`. Or log small `memcpy` stubs (`dst, src, len, LR`) to catch copies from stack buffers, then chase the stack address.
- To capture parameters of a library helper (e.g. base64 encoder), hook its entry address (after locating it via string refs or by disassembling around known call sites) and read its input pointer/length.
- When you have a plaintext/ciphertext pair (e.g. proto message vs transformed blob) and a candidate algorithm from a sibling implementation, test both forward implementations directly — compile a tiny Rust/C reference for the candidate function and cross-check your Python port before drawing conclusions.

### 6.6 Request-signing entry discovery (the real target is usually not a named API)
See `references/signing-header-recovery.md` for the full header-recovery/porting playbook (decode matrix, key-mismatch checks, heap key scan, affine bit-basis probing, entropy classification, acceptance harness).
- Search app Java code for interceptors: `tryAddSecurityFactor`, `addSecurityFactor`, `NetworkParams`, `CronetAppProvider`, `CronetClient`, `Interceptor`, `X-Argus`/`x-argus`. The interceptor calls a generic native command with `(handle, url, headersArray)` and returns `String[]` key/value pairs that become HTTP headers.
- Typical command family: `0x3000001` = HTTP header security factor, `0x6000001` = WebSocket, `0x5000001` = init registering `http_callback`/`ws_callback` (values are decimal strings of native Long addresses), `0xA000001/3` = switch manager, `0x2000001/2` = report/setDeviceID (which hand the live handle to Java).
- Behavior often branches on URL shape (e.g. query contains `aid` → full header envelope; otherwise a single `X-Neptune`-style header). Run a small matrix of URLs/queries and record which header keys appear.
- Verify each emitted header independently: base64-decode, hex-decode, compare lengths, vary `ts`/`rand`/URL in controlled emulator runs (reset `clock` and `rand_state`), and reimplement in Python/Rust until byte-exact. Header values are often surprisingly simple (`X-Argus = base64(LE32(ts))`), while one big header (Medusa) carries the encrypted envelope.
- Reverse a stream/chain transform by inverting the candidate and checking against known plaintext; when a key is unknown, do per-byte key-pair recovery from known plaintext bytes (if the transform is position-local in a known structure).
- **Affine/bit-basis probe**: to recover an unknown 32-bit transform of a timestamp, run one fresh process per input `ts^(1<<k)` (or restore a snapshot) and compare output XOR deltas; a single output bit moved by each input bit proves a bit-linear map like `(ts & mask) << n` plus a per-call mask.
- **Heap/layout delta test**: bump the native bump allocator (`ld.heap_ptr += delta`) between identical calls. If an unknown header value changes while proto fields/random outputs stay fixed, that value comes from native pointer/PRNG entropy (not server-verifiable request data), so it can be randomized when porting.

### 7. Characterize the result
- Run the same call twice, change URL / handle / `i2`, and restart the emulator: separate deterministic vs time/random outputs.
- Check obvious relations in Python (`sha256(signinfo) == signvalue?`), lengths, encodings.
- Cross-check where outputs are consumed: grep all dex/.so for returned key names / header names; if absent in plaintext, they are runtime-built or consumed by native/TTNet, not Java.
- Explicitly separate **facts** (tool/emulator output) from **inferences** and list **unverified** items (e.g. real-device headers, wire-level behavior).

### 8. Report & artifacts
- Write a markdown report: conclusion table (`fact/inference`, evidence), Java↔native boundary, JNI_OnLoad observed call sequence, command table, API outputs, pitfalls, reproducibility (scripts + output files), next steps.
- Keep scripts runnable: `work/loader*.py`, `work/fakejni*.py`, `work/probe_*.py`.

## Pitfalls checklist (quick)

- JavaVM invoke table has **3** reserved slots, JNINativeInterface has **4**.
- Stripped/obfuscated `.so` xref scan via adrp+add often finds nothing; obfuscated libs compute function pointers from string addresses (`ldr` ptr + `eor` constants). Don't burn hours on xref recovery.
- `fnPtr` from `RegisterNatives` is an absolute address only after relocation — use the loader's base.
- Unmapped-address faults during `JNI_OnLoad` are usually a fake JNI return value (null class/superclass/method), not a loader bug: dump the last JNI calls and the fault PC's surrounding instructions.
- `PTHREAD`/libc++ init in `.init_array` may call `malloc` heavily; give a 64 MiB heap.
- If the app's config/license is invalid the emulator may fault in native (license-gated code path) — don't over-interpret; note as environment-dependent.
- When the user says "just use open-source tools", do it: jadx for decompilation, jni.h from AOSP for indices, androguard only when needed.
- If a VM/obfuscated path faults at `pc=0` (null function pointer), first check the last unhandled stubs and last JNI calls; also inspect the calling descriptor (e.g. a null vtable slot on a map-wrapper object can mean a factory/path wasn't initialized due to a missing Java callback or missing stub return).
- Do not trust an output header name/format from another app/version as ground truth — run the target APK's own signing command and decode every header; cross-version algorithms differ in details (e.g. gorgon key bytes, version constant in data, message transform).
- Keep a `work/<version>_repro.py` that reproduces every verified header byte-for-byte from captured inputs; it is the acceptance test for any later Rust port.

## Files
- `references/jni-harness-skeleton.md` — fake JNIEnv/loader skeleton, JNI index list, AAPCS64 va_list, pitfalls with code.
- `references/signing-header-recovery.md` — generic playbook for recovering request-signing headers (argus/gorgon/ladon/medusa style), affine probing, entropy classification, porting acceptance.
- `scripts/gen_jni_table.py` — parse `jni.h` to generate `idx name` table for JNINativeInterface (and print JNIInvokeInterface layout).
- `references/case-metasec.md` — worked example (fanqie/libmetasec_ml v04.10.03): command table and what the emulator produced.
