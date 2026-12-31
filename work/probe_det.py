import sys, json, re, hashlib
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
nv = json.dumps(cfg, separators=(',',':'))
def call(cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    return call_k3(jni, cmd, i2, j, s, obj)
call(0x4000001, 0, 0, nv, None)
h_spec = jni.resolve(call(0x4000002, 0, 0, '1967', None))
handle = h_spec[1]
print('handle', hex(handle))
sa = jni.new_stringarray(['device_id','7501234567890','install_id','7501234567891'])
print('init 0x5000001 ->', jni.resolve(call(0x5000001, 0x20000000, 0, None, sa)))
print('cfg init again ->', jni.resolve(call(0x4000001, 0, 0, nv, None)))
handle2 = jni.resolve(call(0x4000002, 0, 0, '1967', None))[1]

def fs(i2, handle, url):
    r = call(0x200000A, i2, handle, url, None)
    spec = jni.resolve(r)
    if not (spec and spec[0]=='objarray'):
        return None
    pairs = {}
    items = spec[1]
    for k in range(0, len(items), 2):
        a = jni.resolve(items[k]); b = jni.resolve(items[k+1])
        pairs[a[1] if a else '?'] = b[1] if b else '?'
    return pairs

URL1 = 'https://api.fqnovel.com/reading/bookapi/book/'
URL2 = 'https://api.fqnovel.com/reading/bookapi/directory/?book_id=123456'
res = []
for label, args in [
    ('A1', (0, handle, URL1)),
    ('A2', (0, handle, URL1)),
    ('B url2', (0, handle, URL2)),
    ('C h2', (0, handle2, URL1)),
    ('D h=0', (0, 0, URL1)),
    ('E i2=1', (1, handle, URL1)),
    ('F t-url', (0, handle, 'https://api.fqnovel.com/reading/bookapi/chapter/')),
]:
    p = fs(*args)
    res.append((label, p))
    print(label, '->', {k: (v[:32]+'...' if len(v)>40 else v) for k,v in (p or {}).items()})
print()
# relations
a = res[0][1]
si = bytes.fromhex(a['signinfo']); sv = bytes.fromhex(a['signvalue'])
print('len signinfo', len(si), 'len signvalue', len(sv))
print('sha256(signinfo bytes) == signvalue ?', hashlib.sha256(si).hexdigest() == a['signvalue'])
print('sha256(signinfo hex)   == signvalue ?', hashlib.sha256(a['signinfo'].encode()).hexdigest() == a['signvalue'])
print('sha256(signvalue) ?', hashlib.sha256(sv).hexdigest()[:16])
print('same A1==A2 ?', res[0][1]==res[1][1])
print('A1==B(url2) ?', res[0][1]==res[2][1])
print('A1==C(handle2) ?', res[0][1]==res[3][1])
print('A1==D(handle=0) ?', res[0][1]==res[4][1])
print('A1==E(i2=1) ?', res[0][1]==res[5][1])
