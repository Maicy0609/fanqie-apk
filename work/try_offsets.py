import json, base64, struct, hashlib
from aesv5_medusa import AesV5
from decode_medusa2 import SIGN_KEY, le32, sm3, rotl, fwd_byte
from recover_xmxor_key import post_undo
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
MAGIC=bytes.fromhex('2d4b4fca49750d433fb5ae2c226dcc56')
for prefname, pref in (('field+MAGIC', b'\x0a\x10'+MAGIC),):
    for off in range(0, 40):
        rest=bytes(t[off:])
        if len(rest) < 40: continue
        e=post_undo(rest); L=len(e)
        ok=True; sols={}
        for cls in range(8):
            cand=None
            for i in range(cls, min(len(pref), L), 8):
                target=e[L-1-i]; db=pref[i]
                s=set()
                for d0 in range(256):
                    for d1 in range(256):
                        if fwd_byte(db,d0,d1)==target: s.add((d0,d1))
                cand = s if cand is None else (cand & s)
                if not cand: break
            if not cand: ok=False; break
            sols[cls]=cand
        if ok:
            print('FOUND off', off, {k:len(v) for k,v in sols.items()})
            key=bytearray(32)
            for cls,c in sols.items():
                d0,d1=next(iter(c)); key[4*cls]=d0; key[4*cls+1]=d1
            from decode_medusa2 import xmxor_inv
            msg=xmxor_inv(rest, bytes(key))
            print('msg head', msg[:64].hex())
            print('ascii', ''.join(chr(c) if 32<=c<127 else '.' for c in msg[:150]))
            break
    else:
        print('no offset matched for', prefname)
