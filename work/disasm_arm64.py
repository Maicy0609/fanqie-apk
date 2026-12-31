import sys, capstone
from elftools.elf.elffile import ELFFile
f=open('libmetasec_ml.so','rb'); ef=ELFFile(f)
def read(vaddr,size):
    for seg in ef.iter_segments():
        if seg['p_type']=='PT_LOAD':
            va=seg['p_vaddr']; fs=seg['p_filesz']
            if va<=vaddr<va+fs:
                off=seg['p_offset']+(vaddr-va); f.seek(off); return f.read(min(size, va+fs-vaddr))
    return b''
base=0x10000000
def dis(addr,count=40,back=0x40):
    start=addr-back
    code=read(start-base, back+count*4)
    md=capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    for ins in md.disasm(code, start):
        mark='>>' if ins.address==addr else '  '
        print(f'{mark}{ins.address:#x}: {ins.mnemonic:8s} {ins.op_str}')
        if ins.address>=addr+count*4: break
if __name__=='__main__':
    for a in [int(x,16) for x in sys.argv[1:]]:
        print('===', hex(a)); dis(a)
