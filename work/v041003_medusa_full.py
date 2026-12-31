import base64, hashlib, struct
from aesv5_medusa import AesV5
SIGN_KEY = bytes.fromhex('abd3c178a46d39ad4fb312d3d23941c3447c28b7a74153a038708f7aa92f9575')
def sm3(b): return hashlib.new('sm3', b).digest()
def rotl(x,n): return ((x<<n)|(x>>(8-n)))&0xff
def xmxor(data,key):
    L=len(data); enc=bytearray(L)
    for i,v in enumerate(data):
        at=(i*4)&28; d0=key[at]; d1=key[at+1]
        x=(((v<<4)|(v>>4))&0xff); x=(x+d0)&0xff; x=((~x)&0xff)^d1
        x=(((x<<3)|(x>>5))&0xff); x=(x+d1)&0xff; x=x^d0
        enc[L-1-i]=(~x)&0xff
    last=enc[L-1]^enc[L-2]; first=enc[0]
    enc[0]=(((~last)&0xff)+first)&0xff
    enc[1]=((enc[0]^enc[L-1]^0xfe)+enc[1])&0xff
    enc[2]=(enc[2]+((((last-first)&0xff)^rotl(enc[1],3)^2)))&0xff
    for i in range(L-4):
        temp=(rotl(enc[i+2],3)^enc[i+1]^((i+3)&0xff))&0xff
        enc[i+3]=(((~temp)&0xff)+enc[i+3])&0xff
    enc[L-1]^=enc[L-2]
    total=sum(enc[1:])&0xff
    enc[0]=((enc[0]^enc[1])+total)&0xff
    return bytes(enc)
def xmxor_inv(encoded,key):
    L=len(encoded); F=bytearray(encoded)
    total=sum(F[1:])&0xff
    b0=((F[0]-total)&0xff)^F[1]
    b1=F[1]
    a_last1=F[L-1]^F[L-2]
    arr=bytearray(F); arr[L-1]=a_last1
    for i in range(L-5,-1,-1):
        temp=(rotl(arr[i+2],3)^arr[i+1]^((i+3)&0xff))&0xff
        arr[i+3]=(arr[i+3]-((~temp)&0xff))&0xff
    last=a_last1^arr[L-2]
    first_pre=(b0-((~last)&0xff))&0xff  # a0
    a1=(b1-((b0^a_last1^0xfe)&0xff))&0xff
    a2=(arr[2]-(((last-first_pre)&0xff)^rotl(b1,3)^2))&0xff
    epre=bytearray(L)
    epre[0]=first_pre; epre[1]=a1; epre[2]=a2; epre[3:L-1]=arr[3:L-1]; epre[L-1]=a_last1
    out=bytearray(L)
    for i in range(L):
        d0=key[(i*4)&28]; d1=key[((i*4)&28)+1]
        target=epre[L-1-i]; v=0
        for cand in range(256):
            x=(((cand<<4)|(cand>>4))&0xff); x=(x+d0)&0xff; x=((~x)&0xff)^d1
            x=(((x<<3)|(x>>5))&0xff); x=(x+d1)&0xff; x=x^d0
            if ((~x)&0xff)==target: v=cand; break
        out[i]=v
    return bytes(out)
def decode(H):
    raw=base64.b64decode(H['X-Medusa'])
    ts=struct.unpack('<I', bytes([raw[0]^5,raw[1],raw[2],raw[3]]))[0]
    ct=raw[24:]
    key=hashlib.md5(SIGN_KEY[:16]).digest(); iv=hashlib.md5(SIGN_KEY[16:]).digest()
    a=AesV5(key,ts); src,plain=a.decrypt(ct,iv)
    assert plain[31]==1
    marker=src[0]; packed=struct.unpack('<I',src[1:5])[0]; check=struct.unpack('<I',src[5:9])[0]
    trans=bytes(src[9:-2]); nonce_lo=raw[20]|(raw[21]<<8); nonce_hi=src[-2]|(src[-1]<<8)
    nonce=nonce_lo|(nonce_hi<<16)
    high=(nonce>>16)&0xff
    sw=((high<<11)|(nonce>>24))^(high>>5)^high
    seed=struct.pack('<I',(~sw)&0xffffffff)
    t=bytearray(trans)
    for i in range(len(t)): t[i]^=seed[3-(i&3)]
    t.reverse()
    flags=bytes(t[:8]); X=bytes(t[8:])
    xkey=sm3(SIGN_KEY+struct.pack('<I',nonce)+SIGN_KEY)
    msg=xmxor_inv(X,xkey)
    return {'raw':raw,'ts':ts,'src':src,'marker':marker,'packed':packed,'check':check,'nonce':nonce,'flags':flags,'X':X,'msg':msg,'xkey':xkey,'query_hash':None}
def parse_proto(buf):
    out=[]; i=0
    while i<len(buf):
        v=0; sh=0; j=i
        while True:
            b=buf[j]; j+=1; v|=(b&0x7f)<<sh
            if not b&0x80: break
            sh+=7
        f=v>>3; wt=v&7
        if wt==0:
            val=0; sh2=0
            while True:
                b=buf[j]; j+=1; val|=(b&0x7f)<<sh2
                if not b&0x80: break
                sh2+=7
            out.append((f,'v',val)); i=j
        elif wt==2:
            ln=0; sh=0
            while True:
                b=buf[j]; j+=1; ln|=(b&0x7f)<<sh
                if not b&0x80: break
                sh+=7
            data=buf[j:j+ln]; out.append((f,'b',data)); i=j+ln
        elif wt==1:
            out.append((f,'f64',buf[j:j+8])); i=j+8
        elif wt==5:
            out.append((f,'f32',buf[j:j+4])); i=j+4
        else: raise ValueError((f,wt,i))
    return out
if __name__=='__main__':
    import json
    m=json.load(open('v041003_multi.json'))
    for k in ['s0','s1','s2','s3']:
        H=m[k]['headers']; d=decode(H)
        print(k,'ts',d['ts'],'marker',hex(d['marker']),'packed',d['packed'],'check',hex(d['check']),'nonce',hex(d['nonce']),'flags',d['flags'].hex(),'msg head',d['msg'][:12].hex(),'msglen',len(d['msg']))
        fields=parse_proto(d['msg'])
        print('  fields',[(f,t,(len(v) if isinstance(v,bytes) else (hex(v) if isinstance(v,int) else v.hex()))) for f,t,v in fields if f in (3,12,13,14,17,21)])
