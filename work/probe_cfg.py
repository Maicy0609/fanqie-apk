import sys, json
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
def dec(s, bs):
    arr = jni.new_bytearray(bytes(bs))
    r = call_k3(jni, 0x1000001, 0, 0, s, arr)
    sp = jni.resolve(r)
    return sp[1] if sp and sp[0]=='string' else None
print('s4.a =', repr(dec('73dd8b', [48,97,67,94,86,37,122,66,102,122,118,101,90,18,18,114,50,27,45])))
