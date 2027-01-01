import sys, json, re, struct, base64, collections
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_READ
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
cnt=collections.Counter()
def on_read(uc, access, address, size, value, user):
    cnt[address]+=1
ld.uc.hook_add(UC_HOOK_MEM_READ, on_read, None, 0x10066000, 0x100a8000)
ld.clock=1700000000
r=call_k3(jni, 0x3000001, 0, sh, URL, hdr)
print('unique read addrs', len(cnt), 'total', sum(cnt.values()))
# summarize contiguous runs
addrs=sorted(cnt)
runs=[]
for a in addrs:
    if runs and a<=runs[-1][1]+8: runs[-1][1]=a; runs[-1][2]+=cnt[a]
    else: runs.append([a,a,cnt[a]])
print('runs', len(runs))
for a,b,c in runs[:80]: print(hex(a),hex(b),'reads',c)
# dump reads in key areas
for lo,hi in [(0x100666d0,0x10066780),(0x100a6900,0x100a6c20)]:
    print('area',hex(lo),hex(hi))
    for a in addrs:
        if lo<=a<hi: print(hex(a), 'x',cnt[a], 'val', bytes(ld.uc.mem_read(a,4)).hex())
