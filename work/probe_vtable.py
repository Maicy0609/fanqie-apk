import sys, json, re, struct
sys.path.insert(0,'.')
from call_native import boot, call_k3
ld, jni = boot()
for base in (0x103d4910,):
    print('mem at', hex(base))
    for i in range(0, 0x60, 8):
        v = struct.unpack('<Q', ld.uc.mem_read(base+i, 8))[0]
        print(f'  +{i:#04x}: {v:#x}')
# also check relocations related to this area
import zipfile
raw = open('libmetasec_ml.so','rb').read()
REL_START=0x1d60; REL_SIZE=0x639a8
cnt=0
for off in range(REL_START, REL_START+REL_SIZE, 24):
    r_off, r_info, r_add = struct.unpack_from('<QQq', raw, off)
    if 0x3d4910 <= r_off < 0x3d4970:
        print('reloc', hex(r_off), hex(r_info), hex(r_add & 0xFFFFFFFFFFFFFFFF), 'type', r_info & 0xffffffff)
        cnt+=1
print('relocs in range', cnt)
