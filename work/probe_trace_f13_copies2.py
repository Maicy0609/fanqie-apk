import sys, json, re, struct, hashlib, time
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_READ
import collections
from unicorn import UC_HOOK_CODE
from unicorn.arm64_const import *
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
st={}
def hook_entry(uc, address, size, user):
    if 'entry' in st: return
    st['entry']=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(9)]
    st['allregs']=[uc.reg_read(UC_ARM64_REG_X0+i) for i in range(29)]
    st['sp']=uc.reg_read(UC_ARM64_REG_SP)
    st['x29']=uc.reg_read(UC_ARM64_REG_X29)
    st['lr']=uc.reg_read(UC_ARM64_REG_LR)
    st['regions']=[]
    for b,e,pr in uc.mem_regions():
        if b==0x28000000:
            sz=((ld.heap_ptr+0x20000)-b+0xffff)&~0xffff
        else:
            sz=(e-b+1)
        if sz>16*1024*1024:
            print('skip',hex(b),sz); continue
        try: st['regions'].append((b,sz,bytes(uc.mem_read(b,sz))))
        except Exception as ex: print('skipread',hex(b),ex)
    print('snapshot regions',len(st['regions']),'total',sum(sz for b,sz,d in st['regions']))
    inpptr=struct.unpack('<Q', bytes(uc.mem_read(st['entry'][0]+0x10,8)))[0]
    st['inpptr']=inpptr
    st['inp']=bytes(uc.mem_read(inpptr,0x60))
    st['obj']=bytes(uc.mem_read(st['entry'][0],0x80))
ld.uc.hook_add(UC_HOOK_CODE, hook_entry, None, 0x102aac34, 0x102aac34)
ld.clock=1700000000
t0=time.time(); r=call_k3(jni, 0x3000001, 0, sh, URL, hdr); t1=time.time()
print('full call',t1-t0,'inpptr',hex(st['inpptr']))
def direct(sel, ts, qh, bm):
    uc=ld.uc
    for b,sz,data in st['regions']: uc.mem_write(b,data)
    inp=bytearray(0x60)
    inp[:32]=qh; inp[32:48]=bm; inp[48:52]=struct.pack('<I',ts)
    uc.mem_write(st['inpptr'], bytes(inp))
    uc.reg_write(UC_ARM64_REG_SP, st['sp'])
    for i in range(29):
        v=st['allregs'][i]
        if i==1: v=sel
        elif i==2: v=ts
        uc.reg_write(UC_ARM64_REG_X0+i, v & 0xffffffffffffffff)
    uc.reg_write(UC_ARM64_REG_X29, st['x29'])
    uc.reg_write(UC_ARM64_REG_LR, st['lr'])
    print('BEFORE inp+40',bytes(uc.mem_read(st['inpptr']+0x40,20)).hex(),'at 28016070',bytes(uc.mem_read(0x28016070,20)).hex())
    n0=len(getattr(ld,'all_memcpy',[]))
    t0=time.time()
    cnt=collections.Counter()
    def on_read(ucu, access, address, size, value, user):
        cnt[address]+=1
    hh=uc.hook_add(UC_HOOK_MEM_READ, on_read, None, 0x10066000, 0x1012a000)
    try:
        uc.emu_start(0x102aac34, st['lr'], count=800_000_000)
    except Exception as e:
        print('FAULT',e,'pc',hex(uc.reg_read(UC_ARM64_REG_PC)),'x29',hex(uc.reg_read(UC_ARM64_REG_X29)))
        for i in range(29): print('x%d'%i,hex(uc.reg_read(UC_ARM64_REG_X0+i)),end=' ') 
        print('\nsp',hex(uc.reg_read(UC_ARM64_REG_SP)),'lr',hex(uc.reg_read(UC_ARM64_REG_LR)))
    dt=time.time()-t0
    out=bytes(uc.mem_read(st['inpptr']+0x40,20))
    print('AFTER 28016070',bytes(uc.mem_read(0x28016070,20)).hex())
    copies=getattr(ld,'all_memcpy',[])[n0:]
    print('copies',len(copies))
    for dst,src,n,lr in copies:
        if 0x10066000<=src<0x1012a000 or 0x10066000<=dst<0x1012a000:
            print('copy',hex(dst),'<-',hex(src),'n',n,'lr',hex(lr),'data',bytes(ld.uc.mem_read(src,min(n,32))).hex())
    pass #
    addrs=[]; runs=[]
    for a in addrs:
        if runs and a<=runs[-1][1]+8: runs[-1][1]=a; runs[-1][2]+=cnt[a]
        else: runs.append([a,a,cnt[a]])
    print('runs',[(hex(a),hex(b),c) for a,b,c in runs[:50]])
    uc.hook_del(hh)
    print('end pc',hex(uc.reg_read(UC_ARM64_REG_PC)),'x0',hex(uc.reg_read(UC_ARM64_REG_X0)))
    # search stack+heap for expected f13
    for lo,hi in [(0x200f0000,0x20100000),(0x28000000,0x28040000),(0x27000000,0x27040000)]:
        try:
            d=bytes(uc.mem_read(lo,hi-lo)); idx=d.find(bytes.fromhex('9c8f231d7f5ee873'))
            if idx>=0: print('found f13 at',hex(lo+idx))
        except Exception: pass
    return out, dt
q=URL.split('?',1)[1]; qh=hashlib.new('sm3',q.encode()).digest(); bm=bytes(16); ts=1700000007
out,dt=direct(12,ts,qh,bm); print('sel12',out.hex(),'dt',dt)
print('expect12 9c8f231d7f5ee8734ed05db2f2024a0d88166e9a')
exp5=head_md5(qh,bm,ts)+tail(head_md5(qh,bm,ts))
# skip sel5
