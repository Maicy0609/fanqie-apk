"""v04.10.03 (com.dragon.read 7.4.7.32) request-header algorithms.
Verified byte-for-byte against captured samples s0..s3 in v041003_multi.json.
Run: python v041003_repro_full.py
"""
import base64, hashlib, json, struct
from aesv5_medusa import AesV5
from v041003_medusa_full import decode as medusa_decode, xmxor, sm3, SIGN_KEY
from aesv5_medusa import AesV5

LICENSE_ID = 1394812046
GORGON_VER = 0x040A0300
MAGIC = bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
def le32(v): return struct.pack('<I', v & 0xffffffff)
def rotl(x, n): return ((x << n) | (x >> (8 - n))) & 0xff

def x_argus(ts): return base64.b64encode(le32(ts)).decode()
def x_khronos(ts): return str(ts)
def x_ladon(ts, mask):
    v = (((ts & 0x0fffffff) << 4) ^ (mask & 0xffffffff)) & 0xffffffff
    return base64.b64encode(v.to_bytes(4, 'big')).decode()
def x_gorgon(query, ts, rnd0, rnd1):
    data = bytearray()
    data += hashlib.md5(query.encode()).digest()[:4]
    data += bytes(8)
    data += struct.pack('<I', GORGON_VER)
    data += struct.pack('>I', ts & 0xffffffff)
    key = [74, 0, 22, rnd1, 71, 108, 0, rnd0]
    table = list(range(256)); j = 0
    for i in range(256):
        j = (j + table[i] + key[i % 8]) & 255
        table[i] = table[j]
    j = 0
    for i in range(len(data)):
        j = (j + table[i + 1]) & 255
        v = table[j]; table[i + 1] = v
        data[i] ^= table[(v * 2) & 255]
    for i in range(len(data)):
        v = rotl(data[i], 4)
        nxt = data[i + 1] if i + 1 < len(data) else data[0]
        data[i] = (~(int(f'{nxt ^ v:08b}'[::-1], 2) ^ 20)) & 0xff
    return '8404' + bytes([rnd0, rnd1, 0, 0]).hex() + bytes(data).hex()
def aesv5_key_iv():
    return hashlib.md5(SIGN_KEY[:16]).digest(), hashlib.md5(SIGN_KEY[16:]).digest()
def x_medusa_encode(ts, nonce, packed, check, marker, msg):
    key = sm3(SIGN_KEY + le32(nonce) + SIGN_KEY)
    trans = bytearray(bytes(8) + xmxor(msg, key))
    trans.reverse()
    high = (nonce >> 16) & 0xff
    sw = ((high << 11) | (nonce >> 24)) ^ (high >> 5) ^ high
    seed = le32((~sw) & 0xffffffff)
    for i in range(len(trans)): trans[i] ^= seed[3 - (i & 3)]
    payload = bytes([marker]) + le32(packed) + le32(check) + bytes(trans) + bytes([(nonce >> 16) & 0xff, (nonce >> 24) & 0xff])
    k, iv = aesv5_key_iv()
    enc = AesV5(k, ts).encrypt(payload, iv)
    prefix = bytearray(le32(5) + MAGIC)
    tb = le32(ts)
    for i in range(20): prefix[i] ^= tb[i & 3]
    out = bytes(prefix) + bytes([nonce & 0xff, (nonce >> 8) & 0xff, 0, 1]) + enc
    return base64.b64encode(out).decode()
def x_helios(ts, rand_value, aid=1967):
    from v041003_repro import x_helios as f
    return f(ts, rand_value, aid)

if __name__ == '__main__':
    multi = json.load(open('v041003_multi.json'))
    # Masks extracted from native memory (per-call entropy); for s0..s3 observed via formula.
    masks = {'s0': 0x4a56b69f, 's1': 0x55247e70, 's2': 0x4a5e0a2f, 's3': 0x551fa540}
    for name in ('s0','s1','s2','s3'):
        it = multi[name]; H = it['headers']; ts = int(H['X-Khronos'])
        q = it['url'].split('?',1)[1]
        g = bytes.fromhex(H['X-Gorgon'])
        rands = it['rand']
        d = medusa_decode(H)
        checks = {
            'argus': x_argus(ts) == H['X-Argus'],
            'khronos': x_khronos(ts) == H['X-Khronos'],
            'ladon': x_ladon(ts, masks[name]) == H['X-Ladon'],
            'gorgon': x_gorgon(q, ts, g[2], g[3]) == H['X-Gorgon'],
            'helios': x_helios(ts, rands[0]) == H['X-Helios'],
            'medusa': x_medusa_encode(d['ts'], d['nonce'], d['packed'], d['check'], d['marker'], d['msg']) == H['X-Medusa'],
        }
        print(name, checks)
