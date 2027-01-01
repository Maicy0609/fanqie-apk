# Worked example: fanqie/libmetasec_ml.so v04.10.03 (com.dragon.read 7.4.7.32)

Outcome after switching to jadx 1.5.7 + a fake-JNI Unicorn harness. No license/secret constants here.

## Coordinates from jadx

- Only one native method in the metasec Java layer (classes15): `ms.bd.c.k3.a(int,int,long,String,Object)Object`.
- `k3.b(...)` → `d3.a(...)` Java dispatcher (switch on `int cmd`): handles `0x10000001..0x10000013`
  device-info callbacks (e.g. `0x1000000E` → `MSC.GetABSwitch()` default 2), ranges → `b3.i` (73+ device
  commands) and `j3.d`.
- `MS extends q2 extends k3` (classes23); `JNI_OnLoad` registers `k3.a` on class `ms/bd/c/k3`.
- Version string: `s4.a` is decrypted by `k3.a(0x1000001, "73dd8b", [...])` → `v04.10.03.04-bugfix`;
  it lands in `u2.toNativeValue()` 17-element JSON array position 5.
- App init (classes26 `com.dragon.read.app.launch.task.e3`): `MSConfig.Builder(appID="1967", license,
  a())`, then `MSManagerUtils.init`. License is a 368-char base64 constant (not copied).
- `k3.a` call-site histogram: `0x1000001`×581, `0x2000001`×18, `0x3000003`×18, `0x8000001`×16, etc.

## Observed JNI_OnLoad (Unicorn)

```
GetEnv -> FindClass MS -> GetSuperclass MS(->ms/bd/c/q2) -> GetSuperclass q2(->ms/bd/c/k3)
RegisterNatives class=ms/bd/c/k3 n=1  a(IIJLjava/lang/String;Ljava/lang/Object;)Ljava/lang/Object; fn=BASE+0x297890
GetStaticMethodID MS.b -> CallStaticObjectMethodV(MS.b, 0x1000000E,0,0,null,null) -> Long(2)
FindClass java/lang/Long -> GetMethodID longValue()J -> CallLongMethodV -> 2
return 0x10006
async thread later: GetStaticMethodID MS.a()V
```

Key fix that unlocked it: `GetSuperclass` must follow the real dex chain (MS→q2→k3→Object). With a
stub that always returned Object, the registration branch was skipped and it looked like the lib
"does not use RegisterNatives".

## Command families (k3.a)

| cmd | role | tested |
|---|---|---|
| `0x1000001` | decrypt Java strings: `(hexKey, byte[]) → String` | ✅ `url`, `MD5`, `xposed`, `content`, `/sys/devices/system/cpu/`, `{}` |
| `0x020000xx` | MSManager API: report, setDevice*, getFeatureHash, getToken, frameSign, ... | frameSign ✅ |
| `0x04000001..4` | config JSON → Boolean, get session handle → Long (native ptr), versionInfo, bool | handle ✅ |
| `0x05000001` | `MSB.a(ctx, i, map)` init: pairs `http_callback`/`ws_callback` = decimal strings of native Long addresses; `i=1` flags=`0x10000002` → returns 0; `i=2` → -1 | ✅ |
| `0x0A000003` | register Java SwitchManager object; native then calls `getAppSettings("ms_settings_prefix_1..18")` | ✅ |
| `0x03000001` | **main request security headers** `(handle, url, headers[]) → String[]` (see below) | ✅ |
| `0x06000001` | WebSocket variant | not exercised |
| `0x06000002/08xxxxxx/09xxxxxx/0Axxxxxx` | internal events / switch manager | partially |

## Request signing `0x3000001` (the real target; v04.10.03)

**Call chain discovered from jadx** (`NetworkParams.tryAddSecurityFactor` → `k3.a(0x3000001, 0, handle, url, headers[])`;
HTTP Cronet/OkHttp calls it on every request):

1. `0x4000001` config JSON (17 elems; appID `1967`, ver `v04.10.03.04-bugfix`, channel, collectMode, etc.)
2. during config native calls `MS.b(0x2000001/0x2000002, 0, j, ...)`; Java registers that `j` as the
   security-factor callback handle — **this `j` (not `0x4000002`'s return) is the handle for `0x3000001`**
3. `0x0A000003` with fake SwitchManager obj (getAppSettings)
4. `0x05000001` flags `0x10000002`, pairs `http_callback`/`ws_callback`
5. `0x3000001` → header pairs

**Branch**: URL query contains `aid` → six headers `X-Argus / X-Gorgon / X-Helios / X-Khronos / X-Ladon / X-Medusa`;
otherwise only `X-Neptune: -8|30:40:47:50:51:59:49:39` (under fake env). `i2` (0..3) has no effect.

| header | status | construction |
|---|---|---|
| `X-Khronos` | ✅ | decimal unix seconds `ts` |
| `X-Argus` | ✅ | `base64(LE32(ts))` — 4 bytes only! |
| `X-Gorgon` | ✅ | `8404+rnd0+rnd1+0000` + 20B cipher; plaintext = `md5(query)[:4] + 00000000 + 00000000 + LE32(0x040a0300) + BE32(ts)`; cipher = same KSA/PRGA/rotate4+bitrev as `v5 generate_v5_gorgon` but key = `[74,0,22,rnd1,71,108,0,rnd0]` (legacy key bytes 0/0 at index 1/6) |
| `X-Helios` | ✅ | `ladon_encrypt(ts, licenseId=1394812046, aid=1967, random4)` (same ladon as project) |
| `X-Ladon` | ✅ formula | `base64(BE32(((ts & 0x0FFFFFFF) << 4) ^ M))`; M = per-call native 32-bit entropy mask (19 free bits V + alternating bit p: `M=(0x55000000\|(V<<4))^(p?0x1F00000F:0)`, verified with single-bit ts basis flips) |
| `X-Medusa` | ✅ full | inner 684B transform = project's `xmxor`, but **fanqie SIGN_KEY differs from lvguo/hongguoTV's v5 key**; recovered 32B key from heap; `marker=0x99` (v5: 0xca); rest of framing/AES identical (see below) |

- New constants: **fanqie license id = 1394812046** (also frameSign `lid`; string `ts-1394812046-1967` seen in heap),
  gorgon version constant `0x040a0300`; medusa message fields `v04.10.03-ml-android`, `0x08140600`, `624`, `v04.10.03.04-bugfix`.
- **X-Medusa solved**: recovered the APK's real 32B SIGN_KEY from native heap (search the le32(nonce) value
  found a 32B block repeated around the nonce; `sm3(key+le32(nonce)+key)` equaled the xmxor key buffer
  next to the transform buffer). With that key: AES key/iv = md5 halves, `plain[31]==1`, full
  decrypt→re-encode byte-identical; inner transform = `xmxor(msg, sm3(SIGN_KEY+le32(nonce)+SIGN_KEY))` exact;
  marker byte = 0x99; packed = rand[3]; nonce = rand[2] (15-bit in emulator → nonce_hi=0);
  check = 0x18000001 | ((qh[0]&63)<<14) | ((f13[0]&63)<<8); flags zero; seed = ~seedword(high bits of nonce).
- **X-Ladon solved structurally**: linear part is strictly `(ts & 0x0FFFFFFF) << 4` (GF(2) affine in ts;
  bit k of ts maps to bit k+4 of BE32(header), bits 28..31 ignored), XOR a 32-bit per-call mask M.
  M is native entropy-derived (changes with heap layout/call sequence, matches X-Gorgon prefix rnd changes,
  not present in any other header/proto field). Observed M has only 19 free bits + a toggle bit p alternating
  with call index. Verified 4/4 samples via `v041003_repro_full.py`.

## X-Medusa field 13 (`f13`) — 16 selector variants

The 20-byte request fingerprint `f13` is `f13V5Variant(query_sm3, body_md5, ts)` selected by
`get_iv(0x20230928, query_sm3) -> body_md5 -> le32(ts) & 15`. For GET/no-body the native SDK uses
**16 zero bytes** as `body_md5` (not `md5("")`).

- **Common 4-byte tail**: APHash variant over `head[:8]` (`h=0x20220420`, even/odd index branches),
  then `out[0] &= 0xdb; out[3] ^= 1`. Verified 4/4 across branches.
- Implemented/verified variants: **branch 12** (SHA-style; seed low8 `194`/`0x9d4a97c2`, schedule
  `[96,1,3,4,0,6,5,2,0,7,7]`, tables at .rodata `0xa6a60` INIT32, `0xa6a80` TT256, `0xa6b80` 64B)
  and **branch 5** (MD5-style; IV/FINAL/K/PAD tables at `0x666d0`, `0x66720`, `0xa6920`, `0xa6a20`).
- Family structure (confirmed by tracing the VM's libc `memcpy` table copies):
  selector `% 3 == 0` -> family0 SHA-style (0,3,6,9,12,15); `% 3 == 1` -> family1 (1,4,7,10,13,
  small tables at `0x666a0`/`0x66780`); `% 3 == 2` -> family2 MD5-style (2,5,8,11,14).
  Per-variant seeds/schedules/order tables for the other 14 variants are embedded in the obfuscated VM
  bytecode, not as plain .rodata tables.
- VM entry seen at `0x102aac34` `(obj, selector, ts)` with input struct at `obj+0x10`
  `{query_sm3[32], body_md5[16], ts u32}`; VM interpreter `0x1017dafc`, f13 bytecode at `0x100a6d20`.
  Patching selector arg (x1) in a code hook forces any variant for experiments.
- Practical fallback until all 16 are devirtualized: tune `_rticket` milliseconds until
  `branch_iv & 15` is 5 or 12 (community implementations only port those two).

## Registration, no-aid, and app profiles (local Unicorn verified)

- **Registration URLs are not special in native**: `0x3000001` branches only on URL scheme and presence of `aid` in the
  query. `device_register` / `app_alert_check` / `registerkey` with `aid=1967` return the same six headers as normal
  API calls, byte-identical under the 1967 profile. Native receives no body and does not emit `x-ss-stub`; callers add
  `MD5(body)` uppercase themselves. `work/v041003_verify_registration.py` verifies all headers/medusa fields.
- **No-aid → X-Neptune**: with a valid scheme and no `aid`, native returns only `X-Neptune: -8|<8 colon-hex bytes>`.
  Deterministic per app/license config, independent of URL/headers/ts/call count; generated during `0x4000001` config
  from decoded license/config tokens. For fanqie 1967 lib: `-8|30:40:47:50:51:59:49:39`; scheme-less `-7|...`;
  failed config `-11|50:51:59`. Official 8662 registration capture uses `-8|50:51:59:30:40:47:49:39` (same 8 tokens,
  first 6 rotated by 3). Treat as per-profile constant.
- **8662 v04.10.03 profile constants** (already in project `sign/v5.rs`): `SIGN_KEY=b23c2a47…26e9489d`,
  license `646637794` (helios + medusa f6), MAGIC `2d4b4fca…22dcc56`, gorgon version `67503104` with key
  `[0x4a,0x40,0x16,hi,0x47,0x6c,1,lo]`, medusa marker `0xca`, f2=5, f9=`0x040a0300`, f21=312 (7.4.3.32/7.4.5.32;
  7.4.7.32 network capture uses 369) and `ARGUS_LICENSE=1611921764`. These are app-level constants; main-chain six
  headers for `aid=8662` should select this 8662 profile rather than fanqie 1967 (`1394812046`/`abd3c178…`/marker `0x99`).

## frameSign (`0x200000A`, args: i2, handle, url)

Returns `String[10]` = 5 pairs: `frametype=""`, `lid="1394812046"`, `signinfo`=96-byte hex,
`signvalue`=32-byte hex, `signversion="1.0"`.

- `i2=0`: differs between consecutive identical calls (time/random).
- `i2=1`: byte-identical across two independent emulator sessions (deterministic).
- Changing URL, handle, or `i2` changes output; handle=0 → empty result.
- `sha256(signinfo) != signvalue`; key names (`frametype/lid/signinfo/signvalue/signversion`) have 0
  plaintext hits across all dex/.so — runtime-built or consumed on the native side.
- App Java only calls `MSManager.report(...)`; no Java callers of `frameSign` in this APK.

## Not verified

- Crypto algorithm of `signinfo`/`signvalue`, real-device behavior (Frida is the next fidelity step).
- Whether the server strictly validates X-Ladon's entropy mask M (it cannot derive M from other
  headers, so a random 19-bit V + toggle p should be portable).
- POST body effect on Gorgon plaintext (second 4B were zero for GET) and X-Ss-Stub coupling.
- Config command `0x4000001` returned null on first call under our fake Java callbacks (true after
  the handle query); an invalid license made the emulated path fault — treat as fake-env /
  license-gating effects, not conclusions about the real device.

## Techniques that cracked the last two gaps

- **Heap scan for the secret around a known nonce**: search for `le32(nonce)` occurrences in heap;
  a 32B block repeated around it gave SIGN_KEY (verified by `sm3(SK+le32(nonce)+SK)` hash matching the
  xmxor key buffer found by matching per-byte fwd constraints).
- **Intermediate buffer write trace**: hook `UC_HOOK_MEM_WRITE` on the transformed-body buffer to see
  the two passes (descending = per-byte substitution into reversed positions; ascending = chain +
  final byte tweak), proving it is exactly xmxor and isolating AES-decrypt bugs from transform bugs.
- **Single-bit ts basis probing**: run one fresh process per input with ts ^ (1<<k), compute output XOR
  deltas; recovering `(ts & 0x0fffffff) << 4` affine map (this also exposed the 19-bit mask structure).
- **Heap-pointer delta sensitivity**: adding delta to the native heap bump pointer changed the
  unknown mask and gorgon nonce together, identifying them as native entropy (pointer/PRNG) rather
  than request-derived fields; also means per-call values can be randomized when porting.
- **Intercept libc `memcpy` stub to trace VM table loads**: the obfuscated VM copies constant tables
  from `.rodata` to stack via the imported `memcpy` (implemented in Python, so Unicorn memory-read
  hooks don't see it). Logging all `(dst, src, len, lr)` copies and filtering for `.rodata` sources
  exposes each selector's constant-table addresses; forcing selector arg x1 then groups variants by
  table sets. Forcing a VM wrapper arg via code hook is also the cheapest way to test variant behavior.

## Harness fixes that unlocked `0x3000001` (in order of appearance)

1. `GetSuperclass` real chain (for RegisterNatives)
2. `MS.b` cmd `0x2000001/0x2000002` must return `Boolean.TRUE` and record arg `j` as `security_handle`
3. fake `Thread.currentThread/getStackTrace/StackTraceElement.getClassName/getMethodName`
4. `strdup` stub (null → fault at `strb wzr,[x22,#3]` in obfuscated VM)
5. `sscanf` stub (silently broke numeric parse of config), `vsnprintf`, `atoi`
6. VFS: openat unknown → `-ENOENT` (lib probes `/mssdk/ml//.msp_*`, `.mss_*`, `.msf3_*`)
7. `0x0A000003` SwitchManager object + `getAppSettings` JSON for `ms_settings_prefix_8`
8. `0x05000001` flags `0x10000002` with `http_callback`/`ws_callback` pairs and the **security_handle**
9. `srand/rand` deterministic LCG (r0 → Helios random4, r2 → Medusa nonce low16)
