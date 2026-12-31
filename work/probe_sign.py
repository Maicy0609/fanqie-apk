import sys, json
sys.path.insert(0,'.')
from call_native import boot, call_k3
from dexparse import Dex
ld, jni = boot()

# license string from classes26 e3.java (kept out of reports)
import re
src=open('out26/sources/com/dragon/read/app/launch/task/e3.java', encoding='utf-8').read()
lic=re.search(r'new MSConfig\.Builder\(AppProperty\.getAppIdString\(\), "([^"]+)"', src).group(1)
print('license len', len(lic))

cfg = ["1967","","",lic,"v04.10.03.04-bugfix","xiaomi","","","","", "0","-1","99999","7501234567890","0", [], []]
native_value = json.dumps(cfg, separators=(',',':'), ensure_ascii=False)
print('native_value len', len(native_value))

def step(label, cmd, i2=0, j=0, s=None, obj=None):
    jni.log.clear()
    r = call_k3(jni, cmd, i2, j, s, obj)
    spec = jni.resolve(r)
    print(f'--- {label}: cmd={cmd:#x} -> {r:#x} {spec!r}')
    for l in jni.log[:40]: print('   ', l)
    return r, spec

r,spec = step('cfg init 0x4000001', 0x4000001, 0, 0, native_value, None)
r2,spec2 = step('get handle 0x4000002', 0x4000002, 0, 0, None, None)
