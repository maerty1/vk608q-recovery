from pathlib import Path
from itertools import combinations
import bchlib

RAW_PATH=Path('outputs/nvr_before_restore_raw_136MiB.bin')
with RAW_PATH.open('rb') as f:
    raw=f.read(0x440000)

def sector(page,half):
    p=page*2176
    return raw[p+1024*half:p+1024*(half+1)],raw[p+2048+64*half:p+2048+64*(half+1)]

def remainder(a,b):
    while a.bit_length()>=b.bit_length():
        a ^= b<<(a.bit_length()-b.bit_length())
    return a

def gcd(a,b):
    while b:
        a,b=b,remainder(a,b)
    return a

def codewords(t, pages, blank):
    eccbytes=t*14//8
    metabytes={8:18,24:22}[t]
    sectors=[sector(page,half) for page in pages for half in range(2)]
    reference=sector(blank,0)
    def word(data,spare):
        return int.from_bytes(data+spare[:metabytes+eccbytes],'big')
    offset=word(*reference)
    return [word(*s)^offset for s in sectors], reference

def infer(t,pages,blank):
    words,reference=codewords(t,pages,blank)
    degree=14*t
    possibles=set()
    for a,b in combinations(words,2):
        if a and b and a!=b:
            h=gcd(a,b)
            if h.bit_length()==degree+1:
                possibles.add(h)
                break
            if h.bit_length()>degree+1:
                for c in words:
                    g=gcd(h,c)
                    if g.bit_length()==degree+1:
                        possibles.add(g)
                        break
                if possibles:break
    if not possibles:
        return None
    g,=possibles
    print('generator',t,hex(g),'exact sample codewords',sum(remainder(w,g)==0 for w in words),'of',len(words))
    for p in range(0x4001,0x8000,2):
        if remainder(g,p):continue
        try:bch=bchlib.BCH(t,p)
        except RuntimeError:continue
        parity=int.from_bytes(bch.encode(b'\x01'),'big')
        if parity==g^(1<<degree):
            print('primitive',hex(p),'mask',reference[1][{8:18,24:22}[t]:{8:18,24:22}[t]+bch.ecc_bytes].hex())
            return (p,reference)
    raise ValueError('No narrow-sense BCH match')

if __name__=='__main__':
    print(infer(24,range(64,87),0x120000//2048))
    print(infer(8,range(0,13),0x6800//2048))
