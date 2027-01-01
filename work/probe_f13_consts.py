import sys, json, re, struct, base64
sys.path.insert(0,'.')
from call_native import boot, call_k3
from unicorn import UC_HOOK_MEM_READ
from unicorn.arm64_const import *
ld, jni = boot()
pat=bytes.fromhex('c84fba7a0765166700fa03642f510f34104dab3a3a641db3edab4fab50384b80')
def scan(pat):
    hits=[]
    for b,e,pr in ld.uc.mem_regions():
        sz=e-b+1
        if sz>16*1024*1024: continue
        try: data=bytes(ld.uc.mem_read(b,sz))
        except Exception: continue
        i=0
        while True:
            i=data.find(pat,i)
            if i<0: break
            hits.append(b+i); i+=1
    return hits
hits=scan(pat)
print('INITIAL pattern hits:', [hex(h) for h in hits[:20]])
# also search HASH_TABLE first words
pat2=(0xebb64faf).to_bytes(4,'little')+ (0x07aadcc2).to_bytes(4,'little')
print('HASH_TABLE hits:', [hex(h) for h in scan(pat2)[:20]])
