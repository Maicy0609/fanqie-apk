import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UcError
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
ld.clock = 1700000000
r = call_k3(jni, 0x3000001, 0, sh, URL, jni.new_stringarray(['user-agent','com.dragon.read/74732 (Linux; U; Android 12; zh_CN)']))
print('sf done', hex(r))
# scan heap and stack for ascii strings of interest
heap_lo, heap_hi = 0x28000000, ld.heap_ptr
regions = [('heap', heap_lo, heap_hi), ('stack', 0x200f0000, 0x20100000), ('jniheap', 0x27000000, jni.heap_ptr)]
pats = [b'1700000007', b'v04.10.03', b'7.4.7.32', b'1967', b'-', b'android', b'ml-android']
for name, lo, hi in regions:
    data = bytes(ld.uc.mem_read(lo, hi-lo))
    print('=== region', name, hex(lo), hex(hi), 'size', len(data))
    # find ascii strings len>=6 containing digits or 'v04'
    for m in re.finditer(rb'[ -~]{6,}', data):
        s = m.group()
        if b'1700000007' in s or b'v04' in s or b'7.4.7' in s or re.fullmatch(rb'[\d\-]{8,}', s):
            print('  @', hex(lo+m.start()), s[:160])
