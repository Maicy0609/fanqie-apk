#!/usr/bin/env python3
"""f13 family2 (MD5) branches 2,5,8,11,14 — solved model.

Shared: IV/FINAL/K/PAD tables (f13_v5_full), standard MD5 f order and
shift table, canonical message-index ORDER over the stack array M[16]
at 0x200fa020. Per branch: rotation parameter R and M arrangement.
  iv    = ror32(IV,    ts+R)
  k[i]  = ror32(K[i],  ts+R+1+i//16)
  pad   = ror8(PAD,    ts+R+5)
  final = ror32(FINAL, ts+R+6)
M slot names: w<off> = le32 of input[off:off+4] where
input = query_sm3[32] || body_md5[16] || le32(ts); pad0/pad1 = pad
halves; c1a0 = 0x1a0 constant. Zero slots in the bm=0 trace are the
body words w32/w36/w40/w44, identified by trace_bm.py.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                '..', '..'))
from f13_v5_full import (F13V5_IV, F13V5_FINAL, F13V5_K, F13V5_PAD,  # noqa: E402
                         F13V5_SHIFT, MASK, le32, rol32, ror32, ror8, tail)

ORDER = [0, 14, 13, 12, 11, 10, 9, 7, 8, 6, 5, 4, 3, 2, 1, 15,
         0, 5, 10, 1, 12, 11, 15, 2, 9, 14, 3, 8, 6, 7, 4, 13,
         8, 5, 12, 14, 1, 12, 7, 13, 10, 0, 2, 6, 4, 11, 15, 3,
         8, 6, 15, 5, 13, 9, 10, 2, 2, 14, 7, 12, 4, 1, 11, 3]

# sel -> (R, M slot names); body-word slots identified via trace_bm.py
PARAMS = {
    5: (2, ['w36', 'w20', 'w16', 'w48', 'c1a0', 'w8', 'w4', 'w44',
            'w0', 'pad1', 'w28', 'w40', 'w24', 'pad0', 'w32', 'w12']),
    2: (27, ['w32', 'pad1', 'w20', 'w40', 'w8', 'w12', 'w28', 'w16',
             'pad0', 'w0', 'w24', 'w36', 'w44', 'w48', 'w4', 'c1a0']),
    8: (15, ['w40', 'w4', 'w32', 'w0', 'w20', 'c1a0', 'w24', 'pad0',
             'w12', 'w8', 'w48', 'w36', 'pad1', 'w28', 'w44', 'w16']),
    11: (18, ['w28', 'w40', 'w0', 'w36', 'w12', 'w16', 'w32', 'pad1',
              'pad0', 'c1a0', 'w4', 'w24', 'w48', 'w44', 'w20', 'w8']),
    14: (17, ['w20', 'w4', 'w44', 'pad0', 'w36', 'c1a0', 'w28', 'w48',
              'w40', 'w0', 'w8', 'w16', 'w24', 'w12', 'w32', 'pad1']),
}


def head(sel, qh, bm, ts):
    r, names = PARAMS[sel]
    inp = qh + bm + le32(ts)
    pad = bytes(ror8(b, (ts + r + 5) & 7) for b in F13V5_PAD)
    vals = {'pad0': int.from_bytes(pad[:4], 'little'),
            'pad1': int.from_bytes(pad[4:], 'little'),
            'c1a0': 0x1a0, 'zero': 0}
    for at in range(0, 52, 4):
        vals[f'w{at}'] = int.from_bytes(inp[at:at + 4], 'little')
    m = [vals[n] for n in names]
    iv = [ror32(v, (ts + r) & 31) for v in F13V5_IV]
    a, b, c, d = iv
    for i in range(64):
        if i // 16 == 0:
            f = d ^ (b & (c ^ d))
        elif i // 16 == 1:
            f = c ^ (d & (b ^ c))
        elif i // 16 == 2:
            f = b ^ c ^ d
        else:
            f = c ^ (b | (~d & MASK))
        k = ror32(F13V5_K[i], (ts + r + 1 + i // 16) & 31)
        x = (a + f + m[ORDER[i]] + k) & MASK
        a, b, c, d = d, (b + rol32(x, F13V5_SHIFT[i])) & MASK, b, c
    out = bytearray()
    for i, v in enumerate([a, b, c, d]):
        out += le32(((iv[i] + v) & MASK) ^
                    ror32(F13V5_FINAL[i], (ts + r + 6) & 31))
    return bytes(out)


def f13(sel, qh, bm, ts):
    h = head(sel, qh, bm, ts)
    return h + tail(h)


if __name__ == '__main__':
    import hashlib
    import json
    samples = json.load(open(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), '..', '..',
        'f13_native_samples.json')))
    qh = bytes.fromhex(samples['query_sm3'])
    for s in samples['samples']:
        if s['branch'] in PARAMS:
            got = f13(s['branch'], qh, bytes(16), s['ts']).hex()
            print(s['branch'], s['ts'], got, 'match', got == s['f13'])
