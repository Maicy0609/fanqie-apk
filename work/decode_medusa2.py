import json, base64, struct, hashlib
from aesv5_medusa import AesV5

SIGN_KEY = bytes([0xb2,0x3c,0x2a,0x47,0x0a,0x20,0xd1,0x05,0xdc,0x3f,0x8c,0x44,0x38,0xf8,0x27,0x2e,
                  0xd4,0x6d,0x6c,0x89,0xff,0xdc,0xde,0xdd,0x51,0x08,0x69,0x8d,0x26,0xe9,0x48,0x9d])
def le32(v): return struct.pack('<I', v & 0xFFFFFFFF)
def sm3(b): return hashlib.new('sm3', b).digest()

def rotl(x, n): return ((x << n) | (x >> (8 - n))) & 0xff

def fwd_byte(v, d0, d1):
    t = rotl(v & 0xff, 4)
    t = (t + d0) & 0xff
    t = (t ^ 0xff) ^ d1
    t = (rotl(t & 0xff, 3) + d1) & 0xff
    t = t ^ d0
    return (t ^ 0xff) & 0xff

def xmxor_inv(encoded, key):
    L = len(encoded); F = bytearray(encoded)
    total = sum(F[1:]) & 0xff
    b0 = ((F[0] - total) & 0xff) ^ F[1]
    b1 = F[1]
    # undo last ^= L-2 to get d_last1 (== a_last1)
    a_last1 = F[L-1] ^ F[L-2]
    arr = bytearray(F)
    arr[L-1] = a_last1
    # undo loop descending
    for i in range(L-5, -1, -1):
        temp = (rotl(arr[i+2], 3) ^ arr[i+1] ^ (i + 3)) & 0xff
        arr[i+3] = (arr[i+3] - ((~temp) & 0xff)) & 0xff
    # after loop undo, arr[3..L-2] are pre-loop; arr[L-1]=a_last1; arr[0],arr[1] still post-step3 values
    e_pre = bytearray(L)
    last = a_last1 ^ arr[L-2]
    a0 = (b0 - ((~last) & 0xff)) & 0xff
    a1 = (b1 - ((b0 ^ a_last1 ^ 0xfe) & 0xff)) & 0xff
    a2 = (arr[2] - (((last - a0) ^ b1 ^ 0) if False else ((((last - a0) & 0xff) ^ rotl(b1, 3) ^ 2) & 0xff))) & 0xff
    e_pre[0] = a0; e_pre[1] = a1; e_pre[2] = a2
    e_pre[3:L-1] = arr[3:L-1]
    e_pre[L-1] = a_last1
    # invert per-byte f
    out = bytearray(L)
    for i in range(L):
        d0 = key[(i * 4) & 28]; d1 = key[((i * 4) & 28) + 1]
        target = e_pre[L-1-i]
        for v in range(256):
            if fwd_byte(v, d0, d1) == target:
                out[i] = v; break
    return bytes(out)

def test_xmxor():
    import os
    key = os.urandom(32); data = os.urandom(64)
    # forward from Rust
    L = len(data); enc = bytearray(L)
    for i, val in enumerate(data):
        at = (i*4) & 28
        enc[L-1-i] = fwd_byte(val, key[at], key[at+1])
    last = enc[L-1] ^ enc[L-2]; first = enc[0]
    enc[0] = (((~last) & 0xff) + first) & 0xff
    enc[1] = ((enc[0] ^ enc[L-1] ^ 0xfe) + enc[1]) & 0xff
    enc[2] = (enc[2] + (((last - first) & 0xff) ^ rotl(enc[1], 3) ^ 2)) & 0xff
    for i in range(L-4):
        temp = (rotl(enc[i+2], 3) ^ enc[i+1] ^ (i+3)) & 0xff
        enc[i+3] = (((~temp) & 0xff) + enc[i+3]) & 0xff
    enc[L-1] ^= enc[L-2]
    total = sum(enc[1:]) & 0xff
    enc[0] = ((enc[0] ^ enc[1]) + total) & 0xff
    dec = xmxor_inv(bytes(enc), key)
    print('xmxor roundtrip', dec == data)

def parse_proto(buf, depth=0, limit=200):
    i = 0; n = 0
    while i < len(buf) and n < limit:
        # varint key
        v = 0; sh = 0; j = i
        while j < len(buf):
            b = buf[j]; j += 1
            v |= (b & 0x7f) << sh
            if not (b & 0x80): break
            sh += 7
        field = v >> 3; wt = v & 7
        if field == 0 or wt > 5:
            print('  '*depth + f'BAD key at {i}: {v:#x}'); return
        if wt == 0:
            print('  '*depth + f'f{field} varint {v}')
            i = j
        elif wt == 2:
            ln = 0; sh = 0
            while j < len(buf):
                b = buf[j]; j += 1
                ln |= (b & 0x7f) << sh
                if not (b & 0x80): break
                sh += 7
            if j + ln > len(buf):
                print('  '*depth + f'f{field} len {ln} OVERRUN at {j}'); return
            data = buf[j:j+ln]
            printable = ln > 0 and all(32 <= c < 127 for c in data)
            desc = data.decode('latin1') if printable else data[:24].hex()
            print('  '*depth + f'f{field} bytes[{ln}] {desc[:90]}')
            if not printable and ln > 4 and depth < 3:
                try: parse_proto(data, depth+2, limit=30)
                except Exception: pass
            i = j + ln
        elif wt == 1:
            print('  '*depth + f'f{field} fixed64 {buf[j:j+8].hex()}'); i = j+8
        elif wt == 5:
            print('  '*depth + f'f{field} fixed32 {buf[j:j+4].hex()}'); i = j+4
        n += 1

if __name__ == '__main__':
    test_xmxor()
    H = json.load(open('v041003_capture.json'))['headers']
    raw = base64.b64decode(H['X-Medusa'])
    ts = struct.unpack('<I', bytes([raw[0]^5, raw[1], raw[2], raw[3]]))[0]
    nonce_lo = raw[20] | (raw[21] << 8)
    key = hashlib.md5(SIGN_KEY[:16]).digest(); iv = hashlib.md5(SIGN_KEY[16:]).digest()
    a = AesV5(key, ts)
    source, plain = a.decrypt(raw[24:], iv)
    nonce = nonce_lo | ((source[-2] | (source[-1] << 8)) << 16)
    print('ts', ts, 'nonce', hex(nonce))
    seed_hash = sm3(SIGN_KEY + le32(nonce) + SIGN_KEY)
    high = (nonce >> 16) & 0xff
    seed_word = ((high << 11) | (nonce >> 24)) ^ (high >> 5) ^ high
    seed = le32((~seed_word) & 0xFFFFFFFF)
    t = bytearray(source[9:-2])
    for i in range(len(t)): t[i] ^= seed[3 - (i & 3)]
    t.reverse()
    flags = bytes(t[:8]); rest = bytes(t[8:])
    print('flags', flags.hex())
    msg = xmxor_inv(rest, seed_hash)
    print('msg len', len(msg), 'head', msg[:32].hex())
    open('medusa_msg.bin','wb').write(msg)
    parse_proto(msg)
