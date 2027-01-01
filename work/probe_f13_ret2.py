import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *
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
st={}
def hook_entry(uc, address, size, user):
    st['entry']=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(9)]
    st['lr']=uc.reg_read(UC_ARM64_REG_LR)
def hook_ret(uc, address, size, user):
    if 'entry' in st and 'ret' not in st:
        st['ret']=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(9)]
        stk=bytes(uc.mem_read(0x200f0000,0x10000))
        idx=stk.find(bytes.fromhex('9c8f231d7f5ee873'))
        st['f13_at']=hex(0x200f0000+idx) if idx>=0 else None
        idx2=stk.find(bytes.fromhex('1d238f9c'))
        st['f13le_at']=hex(0x200f0000+idx2) if idx2>=0 else None
        # also check x0 object memory offsets around
        st['x0mem_after']=bytes(uc.mem_read(st['entry'][0],0x80))
        st['input_after']=bytes(uc.mem_read(0x2800f630,0x48))
ld.uc.hook_add(UC_HOOK_CODE, hook_entry, None, 0x102aac34, 0x102aac34)
ld.uc.hook_add(UC_HOOK_CODE, hook_ret, None, 0x102b3b90, 0x102b3b90)
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
print('entry', [hex(x) for x in st.get('entry',[])], 'lr', hex(st.get('lr',0)))
print('ret', [hex(x) for x in st.get('ret',[])])
print('f13_at',st.get('f13_at'),'f13le_at',st.get('f13le_at'))
print('x0_after',st.get('x0mem_after',b'').hex())
print('input_after',st.get('input_after',b'').hex())
