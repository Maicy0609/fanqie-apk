import hashlib, json, struct

def revbits(x): return int(f'{x:08b}'[::-1], 2)
def rotl4(x): return ((x << 4) | (x >> 4)) & 0xff

def keystream_ksa(key, L):
    table = list(range(256)); j = 0
    for i in range(256):
        j = (j + table[i] + key[i % 8]) & 255
        table[i] = table[j]
    ks = []
    j = 0
    for i in range(L):
        j = (j + table[i+1]) & 255
        v = table[j]; table[i+1] = v
        ks.append(table[(v*2) & 255])
    return ks

def algo_v5(data, key):
    ks = keystream_ksa(key, len(data))
    d = bytearray(a ^ k for a, k in zip(data, ks))
    L = len(d)
    out = bytearray(d)
    for i in range(L):
        v = rotl4(d[i])
        nxt = d[i+1] if i+1 < L else out[0]
        out[i] = (~(revbits((nxt ^ v) & 0xff) ^ 20)) & 0xff
    return bytes(out)

def inv_v5(out, key):
    L = len(out)
    ks = keystream_ksa(key, L)
    xs = [0]*L
    z = revbits(((~out[L-1]) & 0xff) ^ 20)
    xs[L-1] = rotl4(z ^ out[0])
    for i in range(L-2, -1, -1):
        z = revbits(((~out[i]) & 0xff) ^ 20)
        xs[i] = rotl4(z ^ xs[i+1])
    return bytes(x ^ k for x, k in zip(xs, ks))

if __name__ == '__main__':
    multi=json.load(open('v041003_multi.json'))
    H=multi['s0']['headers']; url=multi['s0']['url']; q=url.split('?',1)[1]
    g=bytes.fromhex(H['X-Gorgon']); ts=int(H['X-Khronos'])
    r1=g[2]; r2=g[3]
    key_leg=[74,0,22,r2,71,108,0,r1]
    tail=g[6:]
    data=inv_v5(tail, key_leg)
    print('recovered data:', data.hex() if data else None)
    print('md5(q)[:4]', hashlib.md5(q.encode()).hexdigest()[:8], 'ts_be', struct.pack('>I', ts).hex())
    # also try with tail=g[6:] but maybe prefix is 4 bytes only? test other splits
    for start in (4,6,8):
        tail=g[start:]
        data=inv_v5(tail, key_leg)
        print('split', start, '->', data.hex() if data else None)
