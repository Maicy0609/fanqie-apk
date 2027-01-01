import struct, hashlib
MASK=0xffffffff
def rol32(x,n): n&=31; return ((x<<n)|(x>>(32-n)))&MASK if n else x&MASK
def ror32(x,n): n&=31; return ((x>>n)|(x<<(32-n)))&MASK if n else x&MASK
def le32(v): return struct.pack('<I',v&MASK)
def tail(head):
    h=0x20220420
    for i,cb in enumerate(head[:8]):
        if i&1==0:
            h=((h<<7)&MASK)^cb^(h>>3)^h
        else:
            h=(~((((h<<11)&MASK)|cb)^(h>>5)^h))&MASK
    out=bytearray(le32(h))
    out[0]&=0xdb
    out[3]^=1
    return bytes(out)
F13V5_IV=[0x79e0f2fb,0xc8b52570,0xebc2f8cd,0x7c104d93]
F13V5_FINAL=[0x19be4866,0xe85986b4,0xe19b326e,0x71d1d7d4]
F13V5_PAD=bytes([0x84,0x96,0x77,0x9d,0xd4,0x15,0x0b,0xf8])
F13V5_K=[
0xa7aefe20,0x7149f1d6,0x47e4ca07,0xe9b58f67,0x93b924de,0xc614d0f5,0x38afe0ef,0xb2bbad73,
0xe24444c3,0x9d3aec9b,0xdf7b37e4,0xd8b16d40,0xf8ac31b8,0x76b9a90b,0x31d833ee,0x953fce64,
0x6a6b2b48,0x8c138276,0x6d24a010,0x18da124b,0xbbeb82ee,0x39f7ea56,0x149f4fe1,0x229946bc,
0x0327f309,0xf4f50e66,0x62d569aa,0x78419f92,0x4db088a7,0x7430a018,0xf31d88f4,0x2f4ed651,
0x9b13fe59,0x45c5910d,0x374bf0ec,0xd5a5b69e,0xefaceb16,0x714f4811,0x4c98233b,0xc9e6e7b1,
0xd0623b3f,0xdf5e4f6f,0xccb31244,0xaddab856,0x6faf9c9e,0x62804e10,0x6fa7e29d,0x7e429d51,
0xcdb31e01,0xb339e419,0xe497a8a3,0xebeca6bc,0x1746cd57,0xfbf4f54a,0xd5ea2a8b,0xb4f02ed2,
0x0512b192,0xefad4d29,0xd59bec05,0x2a1436e2,0xfaea73c1,0x1ebdbae8,0x8ff257bd,0x2d59351d]
F13V5_ORDER=bytes([
0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
0,10,5,14,3,4,15,13,6,1,12,8,9,7,11,2,
8,10,3,1,14,3,7,2,5,0,13,9,11,4,15,12,
8,9,15,10,2,6,5,13,13,1,7,3,11,14,4,12])
F13V5_SHIFT=bytes([
7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21])
def ror8(v,c): c&=7; return ((v>>c)|(v<<(8-c)))&0xff
def head_md5(qh,bm,ts):
    inp=qh+bm+le32(ts)
    w=lambda at: int.from_bytes(inp[at:at+4],'little')
    pad=bytearray(8)
    for i,b in enumerate(F13V5_PAD): pad[i]=ror8(b,(ts-1)&7)
    m=[w(36),w(32),int.from_bytes(pad[:4],'little'),w(24),
       w(40),w(28),int.from_bytes(pad[4:],'little'),w(44),
       w(0),w(4),w(8),0x1a0,
       w(48),w(16),w(20),w(12)]
    iv=[ror32(v,(ts+2)&31) for v in F13V5_IV]
    a,b,c,d=iv
    for i in range(64):
        if i//16==0: f=d^(b&(c^d))
        elif i//16==1: f=c^(d&(b^c))
        elif i//16==2: f=b^c^d
        else: f=c^(b|(~d&MASK))
        k=ror32(F13V5_K[i],(ts+3+i//16)&31)
        x=(a+f+m[F13V5_ORDER[i]]+k)&MASK
        a,b,c,d=d,(b+rol32(x,F13V5_SHIFT[i]))&MASK,b,c
    state=[a,b,c,d]
    out=bytearray()
    for i in range(4):
        out+=le32(((iv[i]+state[i])&MASK)^ror32(F13V5_FINAL[i],(ts+8)&31))
    return bytes(out)
if __name__=='__main__':
    import json
    from v041003_medusa_full import decode, parse_proto
    q='aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
    qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16)
    j=json.load(open('C:/Users/maicy/AppData/Local/Temp/h_b5.json'))
    H=j['headers']; ts=int(H['X-Khronos']); d=decode(H); msg=dict((f,v) for f,t,v in parse_proto(d['msg']))
    h=head_md5(qh,bm,ts); out=h+tail(h); print('branch5 match',out==msg[13],'calc',out.hex(),'obs',msg[13].hex())
