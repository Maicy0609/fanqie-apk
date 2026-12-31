import sys
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
jni.trace_all=True
tests = [
    ('1ab283', [110]),
    ('073fee', [52,39,76]),
    ('32972d', [15,20,31]),
    ('1ab283', [110]),
    ('862895', [49,36,78,95,3,38]),
    ('a3f033', [115,62,27,80,9,42,118]),
    ('300fe3', [109,33,90,1,21,32,53,7,104,53,39,33,12,1,67,55,36,20,108,121,33,34,86,93]),
    ('d5a5d5', [110,42]),
]
for s, bs in tests:
    jni.log.clear()
    arr = jni.new_bytearray(bytes(bs))
    r = call_k3(jni, 0x1000001, 0, 0, s, arr)
    spec = jni.resolve(r)
    print(f'{s} {bs} -> {spec!r}')
    if len(bs)==1:
        for l in jni.log: print('   ', l)
