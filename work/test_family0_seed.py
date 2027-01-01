import hashlib, struct, re, json
MASK=0xffffffff
def rol(x,n): n&=31; return ((x<<n)|(x>>(32-n)))&MASK if n else x&MASK
def ror32(x,n): n&=31; return ((x>>n)|(x<<(32-n)))&MASK if n else x&MASK
data=open('libmetasec_ml.so','rb').read()
INIT=list(struct.unpack_from('<8I',data,0xa6a60))
TT=list(struct.unpack_from('<64I',data,0xa6a80))
PAD4=data[0xa6b80:0xa6b84]
q='aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16)
from f13_check import branch_iv
native={}
for line in open('collect_f13.log'):
    m=re.match(r'\d+ ts (\d+) branch (\d+) f13 ([0-9a-f]+)',line)
    if m:
        ts=int(m.group(1)); br=int(m.group(2)); f13=bytes.fromhex(m.group(3)); native.setdefault(br,(ts,f13))
def fam0(seed,ts,sched):
    count=(seed+ts)&MASK
    table=[ror32(v,(count+1)&255) for v in TT]
    shift=(count+2)&7
    pad=bytes((((v|(v<<8))>>shift)&0xff) for v in PAD4)
    msg=qh+bm+struct.pack('<I',ts)+pad+bytes.fromhex('00000000000001a0')
    words=[int.from_bytes(msg[i:i+4],'big') for i in range(0,len(msg),4)]
    for i in range(112):
        x=words[i+1]; y=words[i+14]
        words.append((words[i]+words[i+9]+(rol(x,14)^rol(x,25)^(x>>3))+(rol(y,13)^rol(y,15)^(y>>10)))&MASK)
    init=[ror32(v,count&31) for v in INIT]
    st=init[:]
    for i in range(sched[0]):
        base=(seed+i)&MASK
        n1=((st[sched[3]]^st[sched[4]])&st[sched[1]])^st[sched[3]]
        x=st[sched[1]]; n2=rol(x,26)^rol(x,21)^rol(x,7)
        n4=(words[base&127]+n1+n2+table[base&63]+st[sched[5]])&MASK
        y=st[sched[2]]; n5=rol(y,30)^rol(y,19)^rol(y,10)
        n6=(y&st[sched[6]])|((y|st[sched[6]])&st[sched[7]])
        old=st[sched[9]]
        st=[st[-1]]+st[:-1]
        st[sched[10]]=(n5+n6+n4)&MASK
        st[sched[8]]=(old+n4)&MASK
    ret=bytearray()
    for i,v in enumerate(st): ret+=((v+init[i])&MASK).to_bytes(4,'big')
    return bytes(a^b for a,b in zip(ret[:16],ret[16:]))
sched=[96,1,3,4,0,6,5,2,0,7,7]
for br in [0,3,6,9,12,15]:
    ts,f13=native[br]
    found=[]
    for seed in range(256):
        if fam0(seed,ts,sched)==f13[:16]: found.append(seed)
    print('branch',br,'ts',ts,'seed matches',found)
