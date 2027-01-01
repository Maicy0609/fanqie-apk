import sys, json, re, collections
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *
from v041003_medusa_full import decode, parse_proto
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","","","","","", "0","-1","99999","","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)
ctx = jni.new_object('android/content/Context')
call(0x1000003, 0, 0, None, ctx); call(0x4000001, 0, 0, nv, None)
sw = jni.new_object('com/bytedance/mobsec/metasec/core/SwitchManager'); call(0xA000003, 0, 0, None, sw)
call(0x5000001, 0x10000002, 0, None, jni.new_stringarray(['http_callback','12345','ws_callback','67890']))
sh = jni.security_handle
URL='https://api.fqnovel.com/reading/bookapi/book/?aid=1967&version_code=74732&version_name=7.4.7.32&device_id=7501234567890'
hdr=jni.new_stringarray(['user-agent','x'])
def pairs_of(sp):
    out=[]
    for hh in sp[1]:
        s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
    return dict(zip(out[0::2], out[1::2]))
cur={'sel':None,'n0':None,'n1':None}
def h_entry(uc,address,size,user):
    cur['n0']=len(getattr(ld,'all_memcpy',[])); uc.reg_write(UC_ARM64_REG_X1, cur['sel'])
def h_ret(uc,address,size,user):
    if cur['n1'] is None: cur['n1']=len(getattr(ld,'all_memcpy',[]))
ld.uc.hook_add(UC_HOOK_CODE, h_entry, None, 0x102aac34, 0x102aac34)
ld.uc.hook_add(UC_HOOK_CODE, h_ret, None, 0x102b3b90, 0x102b3b90)
for sel in [1,2]:
    cur.update(sel=sel,n0=None,n1=None); ld.clock=1700000000
    n=call_k3(jni, 0x3000001, 0, sh, URL, hdr); H=pairs_of(jni.resolve(n)); d=decode(H); msg=dict((f,v) for f,t,v in parse_proto(d['msg']))
    copies=getattr(ld,'all_memcpy',[])[cur['n0']:cur['n1']]
    agg=collections.Counter()
    for dst,src,nn,lr in copies:
        agg[(src-0x10000000 if 0x10000000<=src<0x10400000 else ('heap' if 0x28000000<=src<0x29000000 else ('stack' if 0x20000000<=src<0x20100000 else hex(src))), nn, hex(lr))]+=1
    print('SEL',sel,'f13',msg[13].hex(),'total copies',len(copies))
    for k,c in agg.most_common(25): print(' ',k,c)
