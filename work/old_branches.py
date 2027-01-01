import hashlib, struct, re, json
MASK=0xffffffff
def rol(x,n): n&=31; return ((x<<n)|(x>>(32-n)))&MASK if n else x&MASK
def ror32(x,n): n&=31; return ((x>>n)|(x<<(32-n)))&MASK if n else x&MASK
def le32(v): return struct.pack('<I',v&MASK)
# parse native samples from collect log + h_b1,b5
from v041003_medusa_full import decode, parse_proto
q='aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16)
native={}
for line in open('collect_f13.log'):
    m=re.match(r'\d+ ts (\d+) branch (\d+) f13 ([0-9a-f]+)',line)
    if m:
        ts=int(m.group(1)); br=int(m.group(2)); f13=bytes.fromhex(m.group(3))
        native.setdefault(br,(ts,f13))
for fn in ['h_b1.json','h_b5.json']:
    j=json.load(open('C:/Users/maicy/AppData/Local/Temp/'+fn)); H=j['headers']; ts=int(H['X-Khronos']); d=decode(H); msg=dict((f,v) for f,t,v in parse_proto(d['msg']))
    # branch from ts compute later; identify by branch_iv
    from f13_check import branch_iv
    br=branch_iv(qh,bm,ts)&15; native.setdefault(br,(ts,msg[13]))
print('native branches',sorted(native))
old_tt=[0xebb64faf,0x7aadcc2,0xcf3187bf,0xe01138ff,0x6d0bfcff,0x5a30a3be,0xb41ad638,0x34180eb8,0xf233eb6f,0xb1a584cc,0xccc30dc7,0x47d1db51,0xd55653de,0x70a84fa1,0x57473c12,0xf76f0288,0x2c077f0a,0xda0dcad0,0xfbb86f6c,0xfdc4cf00,0x688a020d,0xe676c6a6,0x8cd6338b,0x1a3c8d0e,0xcce8b06b,0x6ad0ed0b,0xa0522717,0xdc71ac83,0x2285db71,0xd5b4dda6,0x736f8650,0x6560306c,0x617ce2a6,0xe423417e,0x0a40e143,0x544e4032,0x88dffb2a,0x716c1ae0,0x4c467a88,0x05b23bb3,0xe1d0b866,0xbaa3dcb8,0xae3374d3,0xc3381a50,0x1702f75b,0xfe6da368,0xf0b4cf48,0x4e0ffbb8,0x72aad10d,0x26c53a3d,0xf2bce0f6,0xb4557581,0x4a257fdd,0x8c3182a2,0xab0b3b86,0x3d5dfb14,0x4f103634,0xd37b52d7,0x444eff16,0xeb0a33d1,0x6ca86f6e,0x00284ba7,0x08387cfa,0x5fb37586]
old_init=[0x7aba4fc8,0x67166507,0x6403fa00,0x340f512f,984304912,3005047866,2874125293,2152413264]
old_seeds=[0xc4a78580,0xb3c0fd39,0xc58c5686,0xc9aa3ba7,0xf5a7adf2,0x963c2ed1]
old_scheds=[
[101,5,7,6,3,2,1,0,5,4,3],
[96,0,6,7,5,3,2,1,5,4,4],
[96,7,6,2,1,4,0,5,4,3,5],
[99,3,6,2,4,5,1,0,0,7,6],
[96,0,5,6,7,3,1,2,5,4,4],
[100,2,0,3,5,4,6,7,2,1,5]]
def old_branch0(iv_v0,ts):
    iv_v1=old_seeds[iv_v0]
    count_v1=(iv_v1+ts+1)&0xff
    count_v2=(iv_v1+ts)&MASK
    tt=[ror32(x,count_v1) for x in old_tt]
    n0=(count_v2+2)&7
    pad=bytes((((v|(v<<8))>>n0)&0xff) for v in [0xfa,0x45,0x61,0xd7])
    init=[ror32(x,count_v2&0xff) for x in old_init]
    data=qh+bm+le32(ts)+pad+bytes.fromhex('00000000000001a0')
    di=[int.from_bytes(data[i:i+4],'big') for i in range(0,len(data),4)]
    for i in range(112):
        x=di[i+1]; y=di[i+14]
        di.append((di[i]+di[i+9]+(rol(x,14)^rol(x,25)^(x>>3))+(rol(y,13)^rol(y,15)^(y>>10)))&MASK)
    r=old_scheds[iv_v0]
    d=init[:]
    for i in range(r[0]):
        base=(iv_v1+i)&MASK
        n010=di[base&127]
        n1=(((d[r[3]]^d[r[4]])&d[r[1]])^d[r[3]])&MASK
        n2=rol(d[r[1]],26)^rol(d[r[1]],21)^rol(d[r[1]],7)
        n4=(n010+n1+n2+tt[base&63]+d[r[5]])&MASK
        n5=rol(d[r[2]],30)^rol(d[r[2]],19)^rol(d[r[2]],10)
        n6=((d[r[2]]&d[r[6]])|((d[r[2]]|d[r[6]])&d[r[7]]))&MASK
        old=d[r[9]]
        d=[d[7]]+d[:7]
        d[r[10]]=(n5+n6+n4)&MASK
        d[r[8]]=(old+n4)&MASK
    ret=bytearray()
    for i in range(8): ret+=((d[i]+init[i])&MASK).to_bytes(4,'big')
    return bytes(a^b for a,b in zip(ret[:16],ret[16:]))
for br in [0,3,6,9,12,15]:
    if br not in native: continue
    ts,f13=native[br]; iv_v0=br//3
    for idx in range(6):
        h=old_branch0(idx,ts)
        if h==f13[:16]: print('branch',br,'matches old branch0 idx',idx)
    print('branch',br,'ts',ts,'native head',f13[:16].hex(),'old idx',iv_v0,old_branch0(iv_v0,ts).hex())
