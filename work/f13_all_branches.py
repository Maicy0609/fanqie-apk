"""f13 all 16 branches pure computation + verification vs native samples.
family0 SHA skeleton (0,3,6,9,12,15), family1 Whirlpool-like (1,4,7,10,13),
family2 MD5 skeleton (2,5,8,11,14). Run: python3 f13_all_branches.py"""
import json, os, sys
HERE=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,HERE)
sys.path.insert(0,os.path.join(HERE,'f13_family2','vm_trace'))
sys.path.insert(0,os.path.join(HERE,'f13_family1'))
from f13_family0 import f13_family0
import family2_model
from family1 import family1
FAM={**{s:0 for s in (0,3,6,9,12,15)},**{s:1 for s in (1,4,7,10,13)},**{s:2 for s in (2,5,8,11,14)}}
def f13(sel,qh,bm,ts):
    f=FAM[sel]
    return f13_family0(sel,qh,bm,ts) if f==0 else family1(sel,ts,qh,bm) if f==1 else family2_model.f13(sel,qh,bm,ts)
if __name__=='__main__':
    d=json.load(open(os.path.join(HERE,'f13_native_samples.json')))
    qh=bytes.fromhex(d['query_sm3']); bm=bytes(16); ok=0
    for s in sorted(d['samples'],key=lambda x:x['branch']):
        got=f13(s['branch'],qh,bm,s['ts']).hex(); m=got==s['f13']; ok+=m
        print(s['branch'],s['ts'],got,'match',m)
    print(f'{ok}/16 ALL_MATCH' if ok==16 else f'{ok}/16 FAIL')
