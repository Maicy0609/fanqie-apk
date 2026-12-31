import sys, struct
sys.path.insert(0,'.')
from call_native import boot
ld, jni = boot()
base=0x103d4800
for i in range(0, 0x400, 8):
    v=struct.unpack('<Q', ld.uc.mem_read(base+i,8))[0]
    if v: print(f'+{i:#05x} ({base+i:#x}): {v:#x}')
