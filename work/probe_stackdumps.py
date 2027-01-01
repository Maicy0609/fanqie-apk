import sys, json, re, struct, hashlib, time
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
    if 'entry' in st: return
    st['allregs']=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(29)]
    st['sp']=uc.reg_read(UC_ARM64_REG_SP); st['lr']=uc.reg_read(UC_ARM64_REG_LR)
    st['x29']=uc.reg_read(UC_ARM64_REG_X29)
    st['regions']=[]
    for b,e,pr in uc.mem_regions():
        if b==0x28000000: sz=((ld.heap_ptr+0x20000)-b+0xffff)&~0xffff
        else: sz=(e-b+1)
        if sz>16*1024*1024: continue
        try: st['regions'].append((b,sz,bytes(uc.mem_read(b,sz))))
        except Exception: pass
    st['inpptr']=struct.unpack('<Q', bytes(uc.mem_read(st['allregs'][0]+0x10,8)))[0]
ld.uc.hook_add(UC_HOOK_CODE, hook_entry, None, 0x102aac34, 0x102aac34)
ld.clock=1700000000
t0=time.time(); r=call_k3(jni, 0x3000001, 0, sh, URL, hdr); print('full call',round(time.time()-t0,1))
def direct(sel, ts, qh, bm):
    uc=ld.uc
    for b,sz,data in st['regions']: uc.mem_write(b,data)
    inp=bytearray(0x60); inp[:32]=qh; inp[32:48]=bm; inp[48:52]=struct.pack('<I',ts)
    uc.mem_write(st['inpptr'], bytes(inp))
    uc.reg_write(UC_ARM64_REG_SP, st['sp'])
    for i in range(29):
        v=st['allregs'][i]
        if i==1: v=sel
        elif i==2: v=ts
        uc.reg_write(UC_ARM64_REG_X0+i, v & 0xffffffffffffffff)
    uc.reg_write(UC_ARM64_REG_X29, st['x29']); uc.reg_write(UC_ARM64_REG_LR, st['lr'])
    n0=len(getattr(ld,'all_memcpy',[]))
    t0=time.time(); uc.emu_start(0x102aac34, st['lr'], count=800_000_000); dt=time.time()-t0
    out=bytes(uc.mem_read(0x28016070,20))
    copies=getattr(ld,'all_memcpy',[])[n0:]
    tab={}
    for dst,src,n,lr in copies:
        if n>=8 and 0x10066000<=src<0x1012a000:
            tab[(src,n)]=bytes(uc.mem_read(src,min(n,64)))
    print('STACK_DUMPS', sel)
    for dst,src,n,lr in copies:
        if n>=8 and 0x10066000<=src<0x1012a000:
            print(' dst',hex(dst),'src_off',hex(src-0x10000000),'n',n,'after',bytes(uc.mem_read(dst,min(n,64))).hex())
    return out,dt,tab
q=URL.split('?',1)[1]; qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16); ts=1700000007
for sel in [12]:
    out,dt,tab=direct(sel,ts,qh,bm)
    print('SEL',sel,'out',out.hex(),'dt',round(dt,2))
    for (src,n),data in sorted(tab.items()):
        print('  table src',hex(src+n-0x10000000),'n',n,'data',data.hex())
