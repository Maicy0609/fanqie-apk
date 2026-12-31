import base64, hashlib, struct

def md5(b): return hashlib.md5(b).digest()

def expand_ht(md5_hex):
    ht = bytearray(288)
    ht[:len(md5_hex)] = md5_hex.encode()
    def load(off): return struct.unpack_from('<Q', ht, off)[0]
    temp=[load(i*8) for i in range(4)]
    b0,b8=temp[0],temp[1]
    temp=temp[2:]
    for i in range(34):
        x9=b0; x8=b8
        x8=((x8>>8)|(x8<<56)) & ((1<<64)-1)
        x8=(x8+x9)&((1<<64)-1)
        x8 ^= i
        temp.append(x8)
        ror9=((x9<<3)|(x9>>61)) & ((1<<64)-1)
        x8 ^= ror9
        ht[(i+1)*8:(i+1)*8+8]=x8.to_bytes(8,'little')
        b0=x8; b8=temp[0]; temp=temp[1:]
    return bytes(ht)

def ladon_block(ht, block):
    d0=struct.unpack_from('<Q',block,0)[0]; d1=struct.unpack_from('<Q',block,8)[0]
    M=(1<<64)-1
    for i in range(34):
        h=struct.unpack_from('<Q', ht, i*8)[0]
        rot=((d1>>8)|(d1<<56))&M
        s=(d0+rot)&M
        d1=h^s
        rot=((d0<<3)|(d0>>61))&M
        d0=d1^rot
    return struct.pack('<QQ', d0, d1)

def ladon_encrypt(ts, lc_id, aid, rnd4):
    data=f'{ts}-{lc_id}-{aid}'.encode()
    md5_hex=hashlib.md5(rnd4+str(aid).encode()).hexdigest()
    ht=expand_ht(md5_hex)
    size=len(data); ns=size+(16-size%16); pad=ns-size
    inp=bytes([pad])*ns
    inp=inp[:size]+data+bytes([pad])*(ns-size)  # wrong; fix below
    inp=data+bytes([pad])*pad
    out=b''.join(ladon_block(ht, inp[i*16:i*16+16]) for i in range(ns//16))
    return rnd4+out

# observed X-Helios with clock=1700000000: khronos 1700000007, bytes:
helio = base64.b64decode('AAAAAKOAdTJ+xM4cyqMXPnqtBZWqSTOAhqIS7bqz5N6kXYBt')
print('helio len', len(helio), helio.hex())
for lc in (646637794, 1611921764):
    for aid in (1967, 8662):
        out = ladon_encrypt(1700000007, lc, aid, b'\0\0\0\0')
        print('ladon ts-lc-aid', lc, aid, out.hex()==helio.hex(), out.hex()[:40])
print('helio full', helio.hex())
