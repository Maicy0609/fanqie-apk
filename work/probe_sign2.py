import sys, json, re
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)

def run(label, cmd, i2=0, j=0, s=None, obj=None, maxlog=0):
    jni.log.clear()
    r = call_k3(jni, cmd, i2, j, s, obj)
    spec = jni.resolve(r)
    print(f'--- {label}: cmd={cmd:#x} i2={i2:#x} j={j:#x} -> {r:#x} {str(spec)[:300]}')
    if maxlog:
        for l in jni.log[:maxlog]: print('   ', l)
    return r, spec

def to_str(spec):
    if spec and spec[0]=='string': return spec[1]
    return None

cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
r,spec = run('cfg init', 0x4000001, 0, 0, nv, None, maxlog=6)
r2,spec2 = run('get handle(appID)', 0x4000002, 0, 0, '1967', None, maxlog=4)
handle = spec2[1] if spec2 and spec2[0]=='long' else 0
print('handle =', hex(handle))
pairs = ['device_id','7501234567890','install_id','7501234567891']
sa = jni.new_stringarray(pairs)
run('init 0x5000001 flags=0x20000000', 0x5000001, 0x20000000, 0, None, sa, maxlog=10)
for i2 in (0,1,2,3):
    run(f'frameSign i2={i2}', 0x200000A, i2, handle, 'https://api.fqnovel.com/reading/bookapi/book/', None, maxlog=10)
run('getToken', 0x2000007, 0, handle, None, None, maxlog=6)

def dump_array(spec):
    out=[]
    if spec and spec[0]=='objarray':
        for h in spec[1]:
            sp=jni.resolve(h)
            out.append(sp[1] if sp and sp[0]=='string' else repr(sp))
    return out

print('=== frameSign pairs ===')
for i2 in (0,1,2,3):
    r,spec = run(f'frameSign i2={i2}', 0x200000A, i2, handle, 'https://api.fqnovel.com/reading/bookapi/book/', None)
    arr = dump_array(spec)
    print('   pairs:', list(zip(arr[0::2], arr[1::2])))
