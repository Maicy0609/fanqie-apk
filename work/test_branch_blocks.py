import re, struct, hashlib, json
from f13_check import get_iv, branch_iv, sum_md5, MASK, rol, ror, HASH_TABLE
data=open('libmetasec_ml.so','rb').read()
def hash_f13_custom(qh,bm,ts,INITIAL,HASHTABLE,SEED=0x9d4a97c2,ROUNDS=None,PAD=(0xfa,0x45,0x61,0xd7)):
    if ROUNDS is None: ROUNDS=[96,1,3,4,0,6,5,2,0,7,7]
    count=(SEED+ts)&MASK
    table=[ror(v,(count+1)&255) for v in HASHTABLE]
    shift=(count+2)&7
    pad=bytearray(4)
    for idx,val in enumerate(PAD): pad[idx]=(((val|(val<<8))>>shift)&0xff)
    data_=qh+bm+struct.pack('<I',ts)+bytes(pad)+bytes([0,0,0,0,0,0,0x01,0xa0])
    words=[int.from_bytes(data_[i:i+4],'big') for i in range(0,len(data_),4)]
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
        state=[state[-1]]+state[:-1]
        state[ROUNDS[10]]=(n5+n6+n4)&MASK
        state[ROUNDS[8]]=(old+n4)&MASK
    expanded=bytearray()
    for i,v in enumerate(state): expanded+=((v+initial[i])&MASK).to_bytes(4,'big')
    folded=bytes(expanded[i]^expanded[i+16] for i in range(16))
    return folded+(((sum_md5(folded)|0x20)&MASK).to_bytes(4,'little'))
# parse samples from log
samples=[]
for line in open('collect_f13.log'):
    m=re.match(r'\d+ ts (\d+) branch (\d+) f13 ([0-9a-f]+)',line)
    if m: samples.append((int(m.group(1)),int(m.group(2)),bytes.fromhex(m.group(3))))
q='aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16)
for base_shift in [0]:
  for ts,br,obs in samples[:8]:
    off=0xa6a60+(br-12)*0x120
    if off<0 or off+0x120>len(data): print('oob'); continue
    INITIAL=list(struct.unpack_from('<8I',data,off))
    HT=list(struct.unpack_from('<64I',data,off+32))
    out=hash_f13_custom(qh,bm,ts,INITIAL,HT)
    print('br',br,'off',hex(off),'match16',out[:16]==obs[:16],'obs',obs.hex()[:16],'calc',out.hex()[:16])
