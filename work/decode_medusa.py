import json, base64, struct, hashlib
from aesv5_medusa import AesV5

SIGN_KEY = bytes([0xb2,0x3c,0x2a,0x47,0x0a,0x20,0xd1,0x05,0xdc,0x3f,0x8c,0x44,0x38,0xf8,0x27,0x2e,
                  0xd4,0x6d,0x6c,0x89,0xff,0xdc,0xde,0xdd,0x51,0x08,0x69,0x8d,0x26,0xe9,0x48,0x9d])
MAGIC = bytes([0x2d,0x4b,0x4f,0xca,0x49,0x75,0x0d,0x43,0x3f,0xb5,0xae,0x2c,0x22,0x6d,0xcc,0x56])

def le32(v): return struct.pack('<I', v & 0xFFFFFFFF)
def xmxor(data, key):
    return bytes(b ^ key[(len(key)-1-i) % len(key)] for i, b in enumerate(data)) if False else bytes(b ^ key[(len(key)-1-i) % len(key)] for i,b in enumerate(data))

def sm3(b): return hashlib.new('sm3', b).digest()

def decode(H):
    raw = base64.b64decode(H['X-Medusa'])
    ts = struct.unpack('<I', bytes([raw[0]^5, raw[1], raw[2], raw[3]]))[0]
    print('ts from prefix', ts, 'khronos', H['X-Khronos'])
    # verify magic
    mk = bytes(raw[4+i] ^ le32(ts)[i%4] for i in range(16))
    print('magic match:', mk == MAGIC)
    nonce_lo = raw[20] | (raw[21] << 8)
    enc = raw[24:]
    key = hashlib.md5(SIGN_KEY[:16]).digest()
    iv = hashlib.md5(SIGN_KEY[16:]).digest()
    a = AesV5(key, ts)
    source, plain = a.decrypt(enc, iv)
    print('source len', len(source), 'head', source[:16].hex(), 'tail', source[-8:].hex())
    nonce_hi = source[-2] | (source[-1] << 8)
    nonce = nonce_lo | (nonce_hi << 16)
    print('medusa_nonce', hex(nonce))
    marker = source[0]
    packed_nonce = struct.unpack('<I', source[1:5])[0]
    check = struct.unpack('<I', source[5:9])[0]
    print('marker', hex(marker), 'packed_nonce', hex(packed_nonce), 'check', hex(check))
    transformed = source[9:-2]
    seed_input = SIGN_KEY + le32(nonce) + SIGN_KEY
    seed_hash = sm3(seed_input)
    high = (nonce >> 16) & 0xff
    seed_word = ((high << 11) | (nonce >> 24)) ^ (high >> 5) ^ high
    seed = le32((~seed_word) & 0xFFFFFFFF)
    t = bytearray(transformed)
    for i in range(len(t)):
        t[i] ^= seed[3 - (i & 3)]
    t.reverse()
    print('after unseed head:', bytes(t[:16]).hex())
    for flags_len in (8, 4, 0, 12, 16):
        fl = bytes(t[:flags_len])
        rest = bytes(t[flags_len:])
        msg = xmxor(rest, seed_hash)
        # check protobuf plausibility: first byte should be a tag
        print(f'flags_len={flags_len} flags={fl.hex()} msghead={msg[:24].hex()}')
        if msg and msg[0] in (0x0a, 0x08, 0x10, 0x12, 0x2a, 0x52):
            open(f'medusa_msg_{flags_len}.bin','wb').write(msg)
            print('  saved medusa_msg_%d.bin len %d' % (flags_len, len(msg)))
    return source, t

H = json.load(open('v041003_capture.json'))['headers']
decode(H)
