import hashlib, json, struct

def md5(b): return hashlib.md5(b.encode() if isinstance(b,str) else b).digest()
def rotl4(x): return ((x << 4) | (x >> 4)) & 0xff
def revbits(x): return int(f'{x:08b}'[::-1], 2)

def algo_v5(data, key):
    data = bytearray(data)
    table = list(range(256)); j = 0
    for i in range(256):
        j = (j + table[i] + key[i % 8]) & 255
        table[i] = table[j]
    j = 0
    for i in range(len(data)):
        j = (j + table[i+1]) & 255
        v = table[j]; table[i+1] = v
        data[i] ^= table[(v*2) & 255]
    for i in range(len(data)):
        v = rotl4(data[i])
        nxt = data[i+1] if i+1 < len(data) else data[0]
        data[i] = (~(revbits((nxt ^ v) & 0xff) ^ 20)) & 0xff
    return bytes(data)

def algo_legacy(data, key):
    data = bytearray(data)
    table = list(range(256)); j = 0
    for i in range(256):
        j = (j + table[i] + key[i & 7]) & 255
        table[i] = table[j]
    dlen = len(data); k = 0
    for i in range(1, dlen+1):
        idx = ((((i-1) ^ 1) + ((i-1) & 1)) << 1) & 255
        tv = table[idx]; xv = k ^ tv
        k = (((k | tv) << 1) - xv) & 0xffffffff
        idx2 = k & 255; tv2 = table[idx2]
        table[idx] = tv2; table[idx2] = tv2
        enc_idx = ((tv2 | tv2) + (tv2 & tv2)) & 255
        data[i-1] ^= table[enc_idx]
    W2 = 0xFFFFFFAA; W3 = 85; W4 = 51
    for i in range(1, dlen+1):
        val = data[i-1]
        val = rotl4(val)
        data[i-1] = val
        if i == dlen: data[i-1] = (val ^ data[0]) & 0xff
        else:
            nxt = data[i]; data[i-1] = ((val | nxt) - (val & nxt)) & 0xff
        val = data[i-1]
        t1 = W2 & (val << 1); t2 = W3 & (val >> 1); val = t1 | t2
        mix = ((val << 2) & 0xFFFFFFCF) | (W4 & (val >> 2))
        high = (mix >> 4) & 15; low = mix & 268435455
        mix = ((low << 4) | high) & 0xffffffff
        data[i-1] = (mix ^ ((~dlen) & 0xffffffff)) & 255
    return bytes(data)

multi=json.load(open('v041003_multi.json'))
H=multi['s0']['headers']; url=multi['s0']['url']; q=url.split('?',1)[1]; path=url.split('?')[0]
g=bytes.fromhex(H['X-Gorgon']); ts=int(H['X-Khronos']) & 0xffffffff
obs_tail=g[6:]; r1=g[2]; r2=g[3]
print('obs', g.hex(), 'tail', obs_tail.hex())
key_v5=[0x4a,0x40,0x16,r2,0x47,0x6c,1,r1]
key_leg=[74,0,22,r2,71,108,0,r1]
params={'query':q,'url':url,'path':path,'':''}
for pn,param in params.items():
    for bn,body in (('empty',b''),):
        for layout in ('v5_20','legacy_16'):
            if layout=='v5_20':
                data = md5(param)[:4] + md5(body)[:4] + bytes(4) + struct.pack('<I',67503104) + struct.pack('>I',ts)
            else:
                data = md5(param)[:4] + bytes([0,0,0,0,0,1,7,4]) + struct.pack('>I',ts)
            for an,algo in (('v5',algo_v5),('leg',algo_legacy)):
                for kn,key in (('kv5',key_v5),('kleg',key_leg)):
                    out = algo(data, key)
                    if out == obs_tail:
                        print('MATCH!!', pn, layout, an, kn)
                    elif out[:4] == obs_tail[:4]:
                        print('prefix4 match:', pn, layout, an, kn, out.hex())
print('done')
