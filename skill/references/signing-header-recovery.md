# Recovering APK request-signing headers and porting them to a client

Generalizes the second half of the fanqie/libmetasec work: once a native signing command is callable
under emulation, turn its output into a portable algorithm. No secrets here.

## 1. Locate and drive the request-signing command

- The signer is usually a Java interceptor, not a public API: grep app dex for
  `tryAddSecurityFactor`, `addSecurityFactor`, `NetworkParams`, `Cronet`, `X-Argus`, `x-argus`.
  It calls one generic native command (e.g. `cmd 0x3000001(handle, url, headersArray) -> String[]`).
- Do not guess the `handle`: trace native→Java callbacks (e.g. `MS.b(0x2000001, 0, j, ...)`) and
  record candidate longs; the security command may need the callback-delivered `j`, not the
  handle returned by the obvious get-handle command.
- Run a URL matrix (query with/without `aid`, extra params, different host/path). Record which
  header keys appear; packets often return a completely different envelope on a branch.

## 2. Decode every header first

- Split `String[]` pairs; for each value record length, encoding (`base64` / `hex` / decimal),
  decoded byte length, and first bytes.
- Compare against `ts` (`X-Khronos`) and random-looking fields. Typical results:
  - decimal `ts`;
  - `base64(LE32(ts))` / `base64(BE32(ts))` short headers;
  - a 26-byte hex header = 2-byte prefix + 24-byte cipher (KSA/PRGA with the 2 prefix bytes as key);
  - a 36-byte base64 header = 4 random bytes + block-cipher blocks (Ladon-style);
  - a huge base64 blob = XOR prefix + block cipher (Medusa/AesV5-style) with a protobuf inside.
- Collect 4+ samples across `ts`/rand/URL; build a Python repro (`work/<ver>_repro.py`) and require
  byte-exact equality for every header before porting.

## 3. When a block transform "doesn't match" a sibling implementation

Check parameter/key mismatch before blaming the algorithm:

1. Verify outer encryption with a known invariant: e.g. decrypting an AesV5 payload must yield
   `plain[31] == 1` and re-encrypt must byte-equal the ciphertext. Otherwise key/iv/`SIGN_KEY`
   is wrong (different app or version may use a completely different 32-byte key).
2. Find the real key in native heap. Search process memory for a known value (e.g.
   `le32(nonce)`); a 32-byte block repeated around it can be the app `SIGN_KEY`. Verify by testing
   derived keys (`md5(SK[:16])`, `md5(SK[16:])`, `sm3(SK + le32(nonce) + SK)`) against the cipher
   and the transform key buffer.
3. Capture intermediate buffers with `UC_HOOK_MEM_WRITE` on a range found by scanning heap for the
   decoded output. Two passes (descending index = per-byte substitution into reversed positions;
   ascending index = chain + final byte tweak) reveal an xmxor-style transform and let you compare
   pass outputs with the candidate implementation without mixing AES errors into the transform.
4. Protobuf payload lengths vary run-to-run (varint fields, optional strings). Never hardcode the
   transformed length; parse/serialize dynamically and re-verify per sample.

## 4. Recovering a tiny header's formula (bit-affine probe)

When a 4-byte header changes with `ts` and an unknown mask:

- Run one **fresh emulator process per input** (or restore a full memory snapshot) with
  `ts ^ (1 << k)` for k = 0..31, keep everything else fixed, and XOR each output against the base.
  - If output bit `k+4` flips alone, the map is GF(2)-affine `((ts & mask) << 4) ^ M`.
  - Bits above the shift that never affect output show the mask (`0x0FFFFFFF`).
- Check whether `M` is a constant by testing another process/URL/heap layout. If `M` changes but
  stays unchanged when only `ts` varies, it is a per-call mask, not part of the timestamp formula.
- Analyze bit columns across samples: duplicated/complemented bits reveal structured fields
  (e.g. 19 free entropy bits + a toggle bit) rather than uniform randomness.

## 5. Classify the entropy source (important for server validity)

- **Fresh process** deterministic? → init/session state is deterministic under emulation.
- Reset `rand_state` and `clock`; if an output still changes, it uses another entropy source.
- Bump native heap (`ld.heap_ptr += delta`) between otherwise identical calls:
  - if the unknown mask and another header's random prefix change together while proto/random
    fields stay fixed → pointer/heap/uninitialized-state entropy inside the native PRNG;
  - such values are not derivable from request fields by the server either, so when porting you
    may substitute your own random mask with the same layout.
- Also vary URL length/host/params: URL parsing does extra native allocations, which can shift
  pointer-derived entropy and change the mask even though the URL itself is not the mask input.
- Look for native state signals (call parity toggles, counters, per-call varints) separately from
  pure random fields; they may also alternate the mask's flag bits.

## 6. Port + acceptance checklist

- Maintain a table `header -> formula/parameters`, and a single script asserting all headers on all
  captured samples (e.g. decode→re-encode roundtrip for the big encrypted header).
- List changed constants explicitly for the new APK/version: license id, version code, marker byte,
  proto field constants, key bytes, environment JSON.
- Record known gaps honestly (e.g. server-side validation of a randomized mask, POST-body effect on
  a header) and separate facts from unverified assumptions.
