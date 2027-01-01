#!/usr/bin/env python3
"""Pure-Python f13 family0 (SHA skeleton) for libmetasec_ml v04.10.03.

Selectors 0, 3, 6, 9, 12, 15.  Each branch is the branch-12 skeleton
(``hash_f13_v5`` in fanqie-api-collection ``sign/v5.rs``) with its own
(seed, schedule); INIT / TT / PAD constants are shared.

Parameter recovery: exhaustive search over the structured parameter
space (see f13_family0_notes.md).  Two equivalence classes are worth
knowing when comparing against parameters extracted any other way:

* ``seed`` only matters modulo 128.  Every use is ``(seed+i) & 127``,
  ``(seed+i) & 63``, a rotate by ``seed+ts`` (mod 32) or a shift by
  ``seed+ts`` (mod 8), so e.g. branch 12's published seed 0x9d4a97c2
  is exactly seed 66 here, for every input.
* Schedule entries r6/r7 enter only through Maj(y, st[r6], st[r7]),
  which is symmetric in r6/r7.  The table below canonicalises
  r6 < r7; branch 12's published schedule [96,1,3,4,0,6,5,2,0,7,7]
  is the same function as the [96,1,3,4,0,6,2,5,0,7,7] listed here.

Schedule layout: [rounds, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10]
with r1..r7 a permutation of 7 of the 8 state slots, m the missing
slot, r8 = (m+1) & 7, r9 = m, r10 free.  This structure was read off
the six old-generation variants plus branch 12 and then confirmed by
the search hitting a unique candidate per branch.
"""

import struct

MASK = 0xFFFFFFFF

# Shared constants (.rodata INIT 32B @0xa6a60, TT 256B @0xa6a80;
# identical to INITIAL / HASH_TABLE of the branch-12 implementation).
INIT = [
    0x7ABA4FC8, 0x67166507, 0x6403FA00, 0x340F512F,
    984304912, 3005047866, 2874125293, 2152413264,
]
TT = [
    0xEBB64FAF, 0x07AADCC2, 0xCF3187BF, 0xE01138FF,
    0x6D0BFCFF, 0x5A30A3BE, 0xB41AD638, 0x34180EB8,
    0xF233EB6F, 0xB1A584CC, 0xCCC30DC7, 0x47D1DB51,
    0xD55653DE, 0x70A84FA1, 0x57473C12, 0xF76F0288,
    0x2C077F0A, 0xDA0DCAD0, 0xFBB86F6C, 0xFDC4CF00,
    0x688A020D, 0xE676C6A6, 0x8CD6338B, 0x1A3C8D0E,
    0xCCE8B06B, 0x6AD0ED0B, 0xA0522717, 0xDC71AC83,
    0x2285DB71, 0xD5B4DDA6, 0x736F8650, 0x6560306C,
    0x617CE2A6, 0xE423417E, 0x0A40E143, 0x544E4032,
    0x88DFFB2A, 0x716C1AE0, 0x4C467A88, 0x05B23BB3,
    0xE1D0B866, 0xBAA3DCB8, 0xAE3374D3, 0xC3381A50,
    0x1702F75B, 0xFE6DA368, 0xF0B4CF48, 0x4E0FFBB8,
    0x72AAD10D, 0x26C53A3D, 0xF2BCE0F6, 0xB4557581,
    0x4A257FDD, 0x8C3182A2, 0xAB0B3B86, 0x3D5DFB14,
    0x4F103634, 0xD37B52D7, 0x444EFF16, 0xEB0A33D1,
    0x6CA86F6E, 0x00284BA7, 0x08387CFA, 0x5FB37586,
]
PAD = (0xFA, 0x45, 0x61, 0xD7)

# selector -> (seed mod 128, schedule)
PARAMS = {
    0:  (15,  [100, 4, 0, 2, 5, 6, 1, 3, 0, 7, 7]),
    3:  (13,  [96, 0, 5, 7, 2, 1, 3, 6, 5, 4, 2]),
    6:  (62,  [94, 3, 7, 0, 1, 2, 5, 6, 5, 4, 3]),
    9:  (79,  [97, 2, 6, 1, 5, 3, 4, 7, 1, 0, 4]),
    12: (66,  [96, 1, 3, 4, 0, 6, 2, 5, 0, 7, 7]),
    15: (127, [99, 1, 6, 0, 3, 5, 2, 7, 5, 4, 6]),
}


def _rol(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & MASK if n else x & MASK


def _ror(x, n):
    n &= 31
    return ((x >> n) | (x << (32 - n))) & MASK if n else x & MASK


def f13_tail(head):
    """Common 4-byte tail over the first 8 head bytes (all branches)."""
    h = 0x20220420
    for i, cb in enumerate(head[:8]):
        if i & 1 == 0:
            h = ((h << 7) & MASK) ^ cb ^ (h >> 3) ^ h
        else:
            h = (~((((h << 11) & MASK) | cb) ^ (h >> 5) ^ h)) & MASK
    out = bytearray(struct.pack("<I", h))
    out[0] &= 0xDB
    out[3] ^= 1
    return bytes(out)


def f13_family0_head(selector, query_sm3, body_md5, ts):
    """16-byte head for a family0 selector (0, 3, 6, 9, 12, 15).

    query_sm3: 32 bytes; body_md5: 16 bytes (16 zero bytes when the
    request has no body); ts: u32 seconds.
    """
    if selector not in PARAMS:
        raise ValueError(f"not a family0 selector: {selector!r}")
    if len(query_sm3) != 32 or len(body_md5) != 16:
        raise ValueError("query_sm3 must be 32B and body_md5 16B")
    seed, sched = PARAMS[selector]
    ts &= MASK
    count = (seed + ts) & MASK
    table = [_ror(v, (count + 1) & 31) for v in TT]
    shift = (count + 2) & 7
    pad = bytes((((v | (v << 8)) >> shift) & 0xFF) for v in PAD)
    msg = query_sm3 + body_md5 + struct.pack("<I", ts) + pad \
        + bytes.fromhex("00000000000001a0")
    words = [int.from_bytes(msg[i:i + 4], "big") for i in range(0, 64, 4)]
    for i in range(112):
        x, y = words[i + 1], words[i + 14]
        words.append((words[i] + words[i + 9]
                      + (_rol(x, 14) ^ _rol(x, 25) ^ (x >> 3))
                      + (_rol(y, 13) ^ _rol(y, 15) ^ (y >> 10))) & MASK)
    initial = [_ror(v, count & 31) for v in INIT]
    st = initial[:]
    _, r1, r2, r3, r4, r5, r6, r7, r8, r9, r10 = sched
    for i in range(sched[0]):
        base = seed + i
        n1 = ((st[r3] ^ st[r4]) & st[r1]) ^ st[r3]          # Ch
        x = st[r1]
        n2 = _rol(x, 26) ^ _rol(x, 21) ^ _rol(x, 7)          # Sigma0
        n4 = (words[base & 127] + n1 + n2
              + table[base & 63] + st[r5]) & MASK
        y = st[r2]
        n5 = _rol(y, 30) ^ _rol(y, 19) ^ _rol(y, 10)         # Sigma1
        n6 = (y & st[r6]) | ((y | st[r6]) & st[r7])          # Maj
        old = st[r9]
        st = [st[-1]] + st[:-1]                              # rotate right
        st[r10] = (n5 + n6 + n4) & MASK
        st[r8] = (old + n4) & MASK
    expanded = bytearray()
    for i, v in enumerate(st):
        expanded += ((v + initial[i]) & MASK).to_bytes(4, "big")
    return bytes(a ^ b for a, b in zip(expanded[:16], expanded[16:]))


def f13_family0(selector, query_sm3, body_md5, ts):
    """Full 20-byte f13 (head16 + common tail4) for a family0 selector."""
    head = f13_family0_head(selector, query_sm3, body_md5, ts)
    return head + f13_tail(head)


# Native samples from f13_native_samples.json (same query, zero body).
_SAMPLE_QH = bytes.fromhex(
    "b99a120f18a8f75dbe890080071f8808d1c6ac3123393f4fced7ea1c6df59b11")
_SAMPLES = {
    0:  (1700000015, "1eec5f1038dc5c69cf4bcc0f20ee5b3090891fa2"),
    3:  (1700000024, "fda3eab082e78b9b5104960340fadfd9cae2dfdf"),
    6:  (1700000022, "0bcef795868ca125ce2670cc04efff719234efc1"),
    9:  (1700000009, "5fd7fea94961e6efa69bbf00e063f4e741abfb12"),
    12: (1700000007, "9c8f231d7f5ee8734ed05db2f2024a0d88166e9a"),
    15: (1700000016, "632d13d515959a884287b42bce94780049cabce9"),
}

# Deterministic pseudo-random vectors (random.Random(20270102)) with
# this implementation's outputs, for cross-checking against the native
# VM entry (selector, ts, query_sm3, body_md5, expected f13).  These
# were NOT yet checked against native in the session that recovered
# the parameters (no .so / out26 in the workspace then); see notes.
_RANDOM_VECTORS = [
    (0, 1746952890, '761a4b32b3fe94a118e8f28fee28eeb24b62405aea64c688efd6ca5eaf183e21', '0cdab98c1579269fc99acf840c5deeaa', '79f7932044e76807fb2483d1bd15ff0849767bef'),
    (0, 1712124775, '79c14fc8da942a835cc9f4a9e19c6ff84e16116b02d301a1c38fe4ff33d3b2f3', 'e690065ba3720fd04208a9e669ef556e', '6fb473318da5bc0c726838fe1688eb7cc176ec85'),
    (0, 1663010093, '192d2fe725b40d2b75624d32af5085fde11a2ecd44f044a0143b48a42ad2590a', 'f45d6b79dee4b9c57764984a767faac5', '0a0412d1e3862f7271eb554f7a30f2ba91785d32'),
    (3, 1771770701, '1295ec32d8f8868523647c6ee169e90e0621948d513f15c0e58f44ebf0fc34ae', '95c9a6e9aa746d28336eb0abfec33951', '3af5fbf14583d950356799efdbd1ccd7588a2bb7'),
    (3, 1730586151, '8bece4e4112de847628e2baf33166ad595493cdb1c7c309b41f9af6019297b87', '17f430a40a8da97c5ad8204d7ef3ce66', '7ea95a76b1c39ddfaf5ecdaec525d13248f3b755'),
    (3, 1633223034, '71b2539070a4cee4bccd4a6e96234ceed97cb220337416abf8bf30df6c14a64f', '1f26ee8fa31c1cbdeb57d4dde3fc75e6', '17b4dde453dab987339a45cf73f5ebd5c88be14b'),
    (6, 1737759810, '7185c11b6e8607c7cedc92b5c993dc596160f4442c915a1ed01726f07cc4879d', '25011796b6bdbe028304630e99be5974', '1ee03d8e7f63966daf9bbaf2cccdaa364094ff4d'),
    (6, 1658570470, 'cbd0f23275029a8a2485b479cc437ea69f56aba4df089d3f171e742872be2ad8', 'fda6ef21510bb5f416517c779f42ea8d', '97be95d1c0e4c12ae14dca5d8af13aa59814c825'),
    (6, 1634375498, '085a36ba4da8bcb8469f0c71c6d124a0df59812d08f450fb3e0a224beaf4227b', '72a55fd9accf1c07f8baed9417e4f39d', '62a55d97e661f5856140e45c52fa08bf8009ed54'),
    (9, 1680581421, 'c5517cc4e4de2ac91ce881afff1f5ea7d8f5be795fa043ea8bcc5e5be2f28087', 'a4d4606c121cacf9470be5abb66ef370', 'd4cceaa5552c581b18ac33a1ca7d243611e6cf8b'),
    (9, 1786894666, '19240b504570f4deb33974918a331febd76b5a54cfe052344403547d00a40d81', 'c497fe9e6f1809c3ba54626971738a63', '80e4b3f1e79c7272112e121491496bdd833be9e1'),
    (9, 1674151161, '966ebbeedcc08a6f6112c3b95c3886543e5665d2530066f9d0c3a618cf1d2bc4', 'f5341df9601893716828602c9b3a60a6', '51dd1a2937bbb65ca7e19236cd738e5a509c3d39'),
    (12, 1773816840, 'bdc9e36d7d9b05b3f9e1105edb44ea3a4687f81d4c480d67502297a0bf975f55', 'edcc65bd2edbd9c0c66f88db63f35093', '10dbd618084ec62ea28dec6845e6137702ccdae2'),
    (12, 1658914465, 'b03e091cb66b65896ed1de94fafa2c0c18abb8c37971413bd47e9179c4208cce', '0cd5dbd594cf93ddf820f2e4a2211979', 'c18a1e094b597dfc76203f7c0d96406e9af96ada'),
    (12, 1608783823, 'fca4a35459b7c542d24922730f3adeacd1f429167f3662a2c1728b9d8b628a8e', 'b46753e1ad00c79f5a8d7ecea9012242', 'b38b96616a0926554d5959f1c1a8446a180992af'),
    (15, 1683982212, 'b9cae8f85ab8af36ebcf31f28e34913b78852b82da384f15040e0a7b5f1c71c2', '9d6558c00497e29552c37fe599321dbb', '1ec2abdbb1e6d9359b6848281af613ff4b94787f'),
    (15, 1677020989, '8434e5fe09ee4ad621b1619cf62001a3d2e2356b719359e6ede342da2a854801', '4b33fe8993f4d5cf1e21ad5008febf08', 'e8eb163a84f2c0446d509b3d2edfde8909f117d1'),
    (15, 1750073009, '34e953266433855407b5229ace3c7bf9b1fb58a349c226cf8b1960f9fb06add1', 'fd6e611493535237a070d1f789a8a057', '614aab50b184c99487f83110a60e8390d34c7ed0'),
]


def _self_check():
    ok = True
    for selector, (ts, expected) in sorted(_SAMPLES.items()):
        got = f13_family0(selector, _SAMPLE_QH, bytes(16), ts).hex()
        status = "OK " if got == expected else "FAIL"
        ok &= got == expected
        print(f"branch {selector:2d} ts={ts} {status} {got}")
    for selector, ts, qh, bm, expected in _RANDOM_VECTORS:
        got = f13_family0(selector, bytes.fromhex(qh),
                          bytes.fromhex(bm), ts).hex()
        if got != expected:
            ok = False
            print(f"random vector branch {selector} ts={ts} FAIL {got}")
    print(f"random vectors: {len(_RANDOM_VECTORS)} checked "
          f"(self-consistency; native cross-check pending, see notes)")
    print("ALL OK" if ok else "FAILURES PRESENT")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(_self_check())
