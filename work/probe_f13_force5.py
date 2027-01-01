import sys, json, re, struct, hashlib
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *
from v041003_medusa_full import decode, parse_proto
from f13_v5_full import head_md5, tail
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
def hook(uc, address, size, user):
    print('forcing selector 12->5, was x1=',uc.reg_read(UC_ARM64_REG_X1))
    uc.reg_write(UC_ARM64_REG_X1,5)
ld.uc.hook_add(UC_HOOK_CODE, hook, None, 0x102aac34, 0x102aac34)
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
sp=jni.resolve(r); out=[]
for hh in sp[1]:
    s2=jni.resolve(hh); out.append(s2[1] if s2 and s2[0]=='string' else repr(s2))
H=dict(zip(out[0::2], out[1::2]))
d=decode(H); msg=dict((f,v) for f,t,v in parse_proto(d['msg']))
q=URL.split('?',1)[1]; qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16); ts=int(H['X-Khronos'])
expect=head_md5(qh,bm,ts)+tail(head_md5(qh,bm,ts))
print('native forced f13',msg[13].hex())
print('expected branch5',expect.hex(), msg[13]==expect)
