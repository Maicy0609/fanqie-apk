import hashlib, json, struct, base64

def md5(b): return hashlib.md5(b.encode() if isinstance(b,str) else b).digest()

def v5_gorgon(query, body, ts, nonce):
    data = bytearray()
    data += md5(query)[:4]
    data += md5(body)[:4]
    data += bytes(4)
    data += struct.pack('<I', 67503104)
    data += struct.pack('>I', ts & 0xffffffff)
    key = [0x4a, 0x40, 0x16, (nonce >> 8) & 0xff, 0x47, 0x6c, 1, nonce & 0xff]
    table = list(range(256))
    j = 0
    for i in range(256):
        j = (j + table[i] + key[i % 8]) & 255
        table[i] = table[j]
    j = 0
    for i in range(len(data)):
        j = (j + table[i+1]) & 255
        v = table[j]
        table[i+1] = v
        data[i] ^= table[(v*2) & 255]
    for i in range(len(data)):
        v = ((data[i] << 4) | (data[i] >> 4)) & 0xff
        nxt = data[i+1] if i+1 < len(data) else data[0]
        r = (((nxt ^ v) & 0xff))
        # reverse_bits of 8-bit
        rb = int(f'{r:08b}'[::-1], 2)
        data[i] = (~((rb ^ 20) & 0xff)) & 0xff
    out = '8404' + ''.join(f'{b:02x}' for b in [nonce & 0xff, (nonce >> 8) & 0xff, 0x40, 1]) + ''.join(f'{b:02x}' for b in data)
    return out

def legacy_gorgon(param, ts, rnd):
    time_bytes = struct.pack('>I', ts & 0xffffffff)
    data = bytearray(md5(param)[:4] + bytes([0,0,0,0,0,1,7,4]) + time_bytes)
    table = list(range(256))
    r1 = rnd[0]; r2 = rnd[1]
    key = [74, 0, 22, r2, 71, 108, 0, r1]
    j = 0
    for i in range(256):
        j = (j + table[i] + key[i & 7]) & 0xffffffff
        j &= 255
        table[i] = table[j]
    dlen = len(data)
    k = 0
    for i in range(1, dlen+1):
        idx = ((((i-1) ^ 1) + ((i-1) & 1)) << 1) & 255
        tv = table[idx]
        xv = k ^ tv
        k = (((k | tv) << 1) - xv) & 0xffffffff
        idx2 = k & 255
        tv2 = table[idx2]
        table[idx] = tv2
        table[idx2] = tv2
        enc_idx = ((tv2 | tv2) + (tv2 & tv2)) & 255
        data[i-1] = ((data[i-1]) ^ table[enc_idx]) & 0xff
    W2 = 0xFFFFFFAA; W3 = 85; W4 = 51
    for i in range(1, dlen+1):
        val = data[i-1]
        val = ((val >> 4) & 15) | ((val & 15) << 4)
        data[i-1] = val & 255
        if i == dlen:
            data[i-1] = (val ^ data[0]) & 0xff
        else:
            nxt = data[i]
            data[i-1] = ((val | nxt) - (val & nxt)) & 0xff
        val = data[i-1]
        t1 = W2 & (val << 1)
        t2 = W3 & (val >> 1)
        val = t1 | t2
        t3 = (val << 2) & 0xffffffff
        t4 = W4 & (val >> 2)
        mix = (t3 & 0xFFFFFFCF) | t4
        high = (mix >> 4) & 15
        low = mix & 268435455
        mix = ((low << 4) | high) & 0xffffffff
        val = mix ^ ((~dlen) & 0xffffffff)
        data[i-1] = val & 255
    out = bytearray([132, 4, rnd[0], rnd[1], 0, 0]) + data
    return bytes(out).hex()

if __name__ == '__main__':
    multi = json.load(open('v041003_multi.json'))
    for name in ('s0','s1'):
        H = multi[name]['headers']
        g = H['X-Gorgon']
        ts = int(H['X-Khronos']) & 0xffffffff
        url = multi[name]['url']
        q = url.split('?',1)[1] if '?' in url else ''
        print('==', name, 'gorgon', g, 'ts', ts)
        # legacy style with rnd from prefix, try param variants
        rnd = [int(g[4:6],16), int(g[6:8],16)]
        print('  prefix rnd', rnd)
        for param in (q, url, url.split('?')[0], ''):
            out = legacy_gorgon(param, ts, rnd)
            print('  legacy param', repr(param[:30]), 'match', out == g, out[:48])
        # v5 style brute force nonce for query candidates
        prefix_bytes = bytes.fromhex(g[4:8])
        target_tail = g[8:] if False else g[8:]
        # In v5, prefix after 8404 = [nonce_lo, nonce_hi, 40, 01] (4 bytes). observed [xx,yy,00,00]
        obs_nonce = int(g[4:6],16) | (int(g[6:8],16) << 8)
        print('  observed nonce-ish', hex(obs_nonce), 'target tail', g[8:][:20], 'len', len(g[8:]))
        for qv in (q, url, url.split('?')[0]):
            for body in (b'', None):
                out = v5_gorgon(qv, body if body is not None else b'', ts, obs_nonce)
                print('  v5 param', repr(qv[:25]), 'body', body, 'match', out == g, out[:40])
