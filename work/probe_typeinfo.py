import sys, struct
sys.path.insert(0,'.')
from call_native import boot
ld, jni = boot()
def rdq(a):
    try: return struct.unpack('<Q', ld.uc.mem_read(a,8))[0]
    except: return None
def rds(a):
    try:
        out=bytearray()
        while True:
            b=bytes(ld.uc.mem_read(a+len(out),1))
            if b==b'\x00' or len(out)>120: break
            out+=b
        return out.decode('latin1')
    except: return None
for base in (0x103d4900, 0x103d4920, 0x103d4940, 0x103d4960):
    qs=[rdq(base+i*8) for i in range(4)]
    print(hex(base), [hex(q) if q else q for q in qs])
    for q in qs:
        if q and 0x10000000 <= q < 0x10470000:
            s = rds(q)
            if s and all(32<=ord(c)<127 for c in s) and len(s)>2:
                print('   -> str', repr(s))
# find typeinfo names containing "basic_" near .data.rel.ro region references
import re
data=open('libmetasec_ml.so','rb').read()
for m in re.finditer(rb'[ -~]{8,}', data[0x66000:0x12a000]):
    s=m.group().decode('latin1')
    if any(k in s for k in ('basic_string','unordered_map','vector','function','shared_ptr','basic_ios','locale')):
        pass
print('total strings sample done')
