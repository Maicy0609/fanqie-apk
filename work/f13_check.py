import re, hashlib, json, struct, base64
from v041003_medusa_full import decode, parse_proto
# parse HASH_TABLE from rust file
src=open('E:/0/fanqie-api-collection/crates/fqapi-core/src/sign/v5_tables.rs').read()
m=re.search(r'pub\(super\) const HASH_TABLE: \[u32; 64\] = \[(.*?)\];', src, re.S)
vals=[int(x.replace('_',''),16) for x in re.findall(r'0x[0-9a-fA-F_]+', m.group(1))]
assert len(vals)==64, len(vals)
HASH_TABLE=vals
MASK=0xffffffff
def rol(x,n): n&=31; return ((x<<n)|(x>>(32-n)))&MASK if n else x&0xffffffff
def ror(x,n): n&=31; return ((x>>n)|(x<<(32-n)))&MASK if n else x&0xffffffff
def get_iv(initial, data):
    v=initial
    for i,b in enumerate(data):
        if i&1==0:
            v=((v>>4)^v^((v<<6)&MASK)^b)&MASK
        else:
            v=(~(((v>>7)^v^((b|(v<<12))&MASK))) )&MASK
    return v
def branch_iv(qh, bm, ts):
    s=get_iv(0x20230928,qh); s=get_iv(s,bm); return get_iv(s,struct.pack('<I',ts))
def sum_md5(data):
    check=0x20220420
    for idx,byte in enumerate(data[:12]):
        shift=3 if idx%2==0 else 5
        temp=((check>>shift)^check)&MASK
        if idx%2==0: check=(byte^((check<<7)&MASK))&MASK
        else: check=(~(byte|((check<<11)&MASK)))&MASK
        check^=temp
    return ((check|4)^0x01000000)&MASK
def hash_f13(qh,bm,ts):
    SEED=0x9d4a97c2; ROUNDS=[96,1,3,4,0,6,5,2,0,7,7]
    INITIAL=[0x7aba4fc8,0x67166507,0x6403fa00,0x340f512f,984304912,3005047866,2874125293,2152413264]
    count=(SEED+ts)&MASK
    table=[ror(v,(count+1)&255) for v in HASH_TABLE]
    shift=(count+2)&7
    pad=bytearray(4)
    for idx,val in enumerate([0xfa,0x45,0x61,0xd7]):
        pad[idx]=(((val|(val<<8))>>shift)&0xff)
    data=qh+bm+struct.pack('<I',ts)+bytes(pad)+bytes([0,0,0,0,0,0,0x01,0xa0])
    words=[int.from_bytes(data[i:i+4],'big') for i in range(0,len(data),4)]
    for index in range(112):
        x=words[index+1]; y=words[index+14]
        val=(words[index]+words[index+9]+(rol(x,14)^rol(x,25)^(x>>3))+(rol(y,13)^rol(y,15)^(y>>10)))&MASK
        words.append(val)
    initial=[ror(v,count&31) for v in INITIAL]
    state=initial[:]
    for index in range(ROUNDS[0]):
        base=(SEED+index)&MASK
        n1=(((state[ROUNDS[3]]^state[ROUNDS[4]])&state[ROUNDS[1]])^state[ROUNDS[3]])&MASK
        x=state[ROUNDS[1]]
        n2=rol(x,26)^rol(x,21)^rol(x,7)
        n4=(words[base&127]+n1+n2+table[base&63]+state[ROUNDS[5]])&MASK
        y=state[ROUNDS[2]]
        n5=rol(y,30)^rol(y,19)^rol(y,10)
        n6=((y&state[ROUNDS[6]])|((y|state[ROUNDS[6]])&state[ROUNDS[7]]))&MASK
        old=state[ROUNDS[9]]
        state=[state[-1]]+state[:-1]  # rotate_right(1) ??
        state[ROUNDS[10]]=(n5+n6+n4)&MASK
        state[ROUNDS[8]]=(old+n4)&MASK
    expanded=bytearray()
    for i,v in enumerate(state):
        expanded+=((v+initial[i])&MASK).to_bytes(4,'big')
    folded=bytes(expanded[i]^expanded[i+16] for i in range(16))
    return folded+(((sum_md5(folded)|0x20)&MASK).to_bytes(4,'little'))
if __name__=='__main__':
    multi=json.load(open('v041003_multi.json'))
    for name in ['s0','s1','s2','s3']:
        it=multi[name]; H=it['headers']; d=decode(H); msg=dict((f,v) for f,t,v in parse_proto(d['msg']))
        q=it['url'].split('?',1)[1]
        ts=int(H['X-Khronos'])
        qh=hashlib.new('sm3', q.encode()).digest()
        bm=hashlib.md5(b'').digest()
        bi=branch_iv(qh,bm,ts)
        f13=hash_f13(qh,bm,ts)
        print(name,'ts',ts,'branch',bi&15,'f13 calc',f13.hex(),'obs',msg[13].hex(),'prefix_match',f13[:16]==msg[13][:16],'tail_match',f13[16:]==msg[13][16:])
