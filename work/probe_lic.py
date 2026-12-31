import sys, json
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear(); return call_k3(jni, cmd, i2, j, s, obj)

def go(label, lic):
    cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
    nv = json.dumps(cfg, separators=(',',':'))
    a = jni.resolve(call(0x4000001, 0, 0, nv, None))
    print(label, "cfg1=", a, flush=True)
    h = jni.resolve(call(0x4000002, 0, 0, '1967', None))
    handle = h[1] if h and h[0]=='long' else 0
    sa = jni.new_stringarray([])
    b = jni.resolve(call(0x5000001, 0x20000000, 0, None, sa))
    a2 = jni.resolve(call(0x4000001, 0, 0, nv, None))
    r = call(0x200000A, 1, handle, 'https://api.fqnovel.com/x', None)
    sp = jni.resolve(r)
    n = len(sp[1]) if sp and sp[0]=='objarray' else sp
    print(label, 'cfg1=', a, 'handle=', hex(handle) if handle else 0, 'init=', b, 'cfg2=', a2, 'frameSignArrLen=', n)

go('badlicense', 'AAAA')
go('emptylicense', '')
