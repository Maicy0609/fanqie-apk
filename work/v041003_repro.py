import hashlib, json, struct, base64

LICENSE_ID = 1394812046
VERSION_CODE = 0x040A0300
GORGON_KEY_FIXED = [74, 0, 22, None, 71, 108, 0, None]  # [74,0,22,rnd1,71,108,0,rnd0]

def rotl4(x): return ((x << 4) | (x >> 4)) & 0xff
def revbits(x): return int(f'{x:08b}'[::-1], 2)

def x_argus(ts): return base64.b64encode(struct.pack('<I', ts & 0xffffffff)).decode()
def x_khronos(ts): return str(ts)

def x_gorgon(query: str, ts: int, rnd0: int, rnd1: int) -> str:
    data = bytearray()
    data += hashlib.md5(query.encode()).digest()[:4]
    data += bytes(8)
    data += struct.pack('<I', VERSION_CODE)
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
        v = rotl4(data[i])
        nxt = data[i + 1] if i + 1 < len(data) else data[0]
        data[i] = (~(revbits((nxt ^ v) & 0xff) ^ 20)) & 0xff
    return '8404' + bytes([rnd0, rnd1, 0, 0]).hex() + bytes(data).hex()

def ladon_expand(md5_hex: str):
    ht = bytearray(288); ht[:32] = md5_hex.encode()
    load = lambda off: struct.unpack_from('<Q', ht, off)[0]
    temp = [load(i * 8) for i in range(4)]
    b0, b8 = temp[0], temp[1]; temp = temp[2:]
    M = (1 << 64) - 1
    for i in range(34):
        x9 = b0; x8 = b8
        x8 = ((x8 >> 8) | (x8 << 56)) & M
        x8 = (x8 + x9) & M; x8 ^= i; temp.append(x8)
        x8 ^= ((x9 << 3) | (x9 >> 61)) & M
        ht[(i + 1) * 8:(i + 1) * 8 + 8] = x8.to_bytes(8, 'little')
        b0, b8, temp = x8, temp[0], temp[1:]
    return bytes(ht)

def ladon_block(ht, block):
    d0 = struct.unpack_from('<Q', block, 0)[0]; d1 = struct.unpack_from('<Q', block, 8)[0]
    M = (1 << 64) - 1
    for i in range(34):
        h = struct.unpack_from('<Q', ht, i * 8)[0]
        d1 = h ^ ((d0 + ((d1 >> 8) | (d1 << 56))) & M)
        d0 = d1 ^ ((d0 << 3) | (d0 >> 61)) & M
    return struct.pack('<QQ', d0, d1)

def ladon_encrypt(ts: int, lc_id: int, aid: int, rnd4: bytes) -> bytes:
    data = f'{ts}-{lc_id}-{aid}'.encode()
    md5_hex = hashlib.md5(rnd4 + str(aid).encode()).hexdigest()
    ht = ladon_expand(md5_hex)
    size = len(data); ns = size + (16 - size % 16); pad = ns - size
    inp = data + bytes([pad]) * pad
    out = b''.join(ladon_block(ht, inp[i * 16:i * 16 + 16]) for i in range(ns // 16))
    return rnd4 + out

def x_helios(ts: int, rand_value: int, aid: int = 1967) -> str:
    rnd4 = struct.pack('<I', rand_value & 0xffffffff)
    return base64.b64encode(ladon_encrypt(ts, LICENSE_ID, aid, rnd4)).decode()

if __name__ == '__main__':
    multi = json.load(open('v041003_multi.json'))
    for name in ('s0', 's1', 's2', 's3'):
        item = multi[name]; H = item['headers']; url = item['url']
        q = url.split('?', 1)[1]
        ts = int(H['X-Khronos'])
        rands = item['rand']
        g = bytes.fromhex(H['X-Gorgon']); rnd0, rnd1 = g[2], g[3]
        checks = {
            'argus': x_argus(ts) == H['X-Argus'],
            'khronos': x_khronos(ts) == H['X-Khronos'],
            'gorgon': x_gorgon(q, ts, rnd0, rnd1) == H['X-Gorgon'],
            'helios': x_helios(ts, rands[0]) == H['X-Helios'],
        }
        print(name, checks)
