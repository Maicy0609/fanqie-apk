import json, base64, struct, hashlib
from aesv5_medusa import AesV5
from decode_medusa2 import SIGN_KEY, le32, sm3, rotl, fwd_byte, xmxor_inv

def post_undo(encoded):
    F = bytearray(encoded); L = len(F)
    total = sum(F[1:]) & 0xff
    b0 = ((F[0] - total) & 0xff) ^ F[1]
    b1 = F[1]
    a_last1 = F[L-1] ^ F[L-2]
    arr = bytearray(F); arr[L-1] = a_last1
    for i in range(L-5, -1, -1):
        temp = (rotl(arr[i+2], 3) ^ arr[i+1] ^ ((i+3)&0xff)) & 0xff
        arr[i+3] = (arr[i+3] - ((~temp) & 0xff)) & 0xff
    e = bytearray(L)
    last = a_last1 ^ arr[L-2]
    a0 = (b0 - ((~last) & 0xff)) & 0xff
    a1 = (b1 - ((b0 ^ a_last1 ^ 0xfe) & 0xff)) & 0xff
    a2 = (arr[2] - ((((last - a0) & 0xff) ^ rotl(b1,3) ^ 2) & 0xff)) & 0xff
    e[0]=a0; e[1]=a1; e[2]=a2
    e[3:L-1] = arr[3:L-1]
    e[L-1]=a_last1
    return bytes(e)

if __name__ == '__main__':
    multi=json.load(open('v041003_multi.json'))
    H=multi['s0']['headers']
    raw=base64.b64decode(H['X-Medusa'])
    ts=struct.unpack('<I', bytes([raw[0]^5, raw[1], raw[2], raw[3]]))[0]
    mk=hashlib.md5(SIGN_KEY[:16]).digest(); iv=hashlib.md5(SIGN_KEY[16:]).digest()
    a=AesV5(mk,ts); src,_=a.decrypt(raw[24:],iv)
    nonce=(raw[20]|(raw[21]<<8))|((src[-2]|(src[-1]<<8))<<16)
    high=(nonce>>16)&0xff
    seed_word=((high<<11)|(nonce>>24))^(high>>5)^high
    seed=le32((~seed_word)&0xFFFFFFFF)
    t=bytearray(src[9:-2])
    for i in range(len(t)): t[i]^=seed[3-(i&3)]
    t.reverse()
    rest=bytes(t[8:])
    e = post_undo(rest)
    L=len(e)
    MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
    prefixes=[b'\x0a\x10'+MAGIC, MAGIC, b'\x0a\x30'+MAGIC]
    for pref in prefixes:
        print('try prefix', pref[:8].hex())
        ok=True
        keybytes={}
        for cls in range(8):
            # class corresponds to key offsets (4*cls, 4*cls+1); indices i with (i*4)&28 == 4*cls → i ≡ cls (mod 8)
            cand=None
            for i in range(cls, min(len(pref), L), 8):
                target = e[L-1-i]
                data_byte = pref[i]
                s = set()
                for d0 in range(256):
                    for d1 in range(256):
                        if fwd_byte(data_byte, d0, d1) == target:
                            s.add((d0,d1))
                cand = s if cand is None else (cand & s)
                if not cand: break
            print(' cls', cls, 'cand', list(cand)[:4] if cand else None)
            if not cand: ok=False; break
            keybytes[cls]=cand
        if ok:
            print('KEY RECOVERED!', {k:list(v)[:3] for k,v in keybytes.items()})
            # build key: for each cls put bytes at offsets 4*cls, 4*cls+1 (first candidate if multiple)
            key=bytearray(32)
            for cls,cand in keybytes.items():
                d0,d1=list(cand)[0] if len(cand)==1 else list(cand)[0]
                key[4*cls]=d0; key[4*cls+1]=d1
            msg=xmxor_inv(rest, bytes(key))
            print('decoded head', msg[:48].hex())
            print('ascii', ''.join(chr(c) if 32<=c<127 else '.' for c in msg[:120]))
            break
