from pathlib import Path
import itertools
import math
raw=Path('outputs/nvr_before_restore_raw_136MiB.bin').open('rb').read(0x440000)
def sector(off,half):
    start=off//2048*2176
    return raw[start+1024*half:start+1024*(half+1)],raw[start+2048+64*half:start+2048+64*(half+1)]
bitrev=bytes(int(f'{b:08b}'[::-1],2) for b in range(256))
def forms(x):
    yield 'norm',x
    yield 'revbits',x.translate(bitrev)
    yield 'revbytes',x[::-1]
    yield 'revboth',x[::-1].translate(bitrev)
    for w in (2,4,8):
        y=b''.join(x[i:i+w][::-1] for i in range(0,len(x),w))
        yield f'word{w}',y
        yield f'word{w}_bits',y.translate(bitrev)
def polyforms(x):
    return {k:int.from_bytes(v,'big') for k,v in forms(x)}
def xor(a,b):
    return bytes(x^y for x,y in zip(a,b))
def gcd(a,b):
    while b:
        if a.bit_length()<b.bit_length():
            a,b=b,a
        while a.bit_length()>=b.bit_length():
            a^=b<<(a.bit_length()-b.bit_length())
        a,b=b,a
    return a
def reps(mode,half,offs):
    width,start,base=mode
    blanc,blank_oob=sector(base,half)
    assert blanc==b'\xff'*1024
    return [(polyforms(xor(data,blanc)),polyforms(xor(oob[start:start+width],blank_oob[start:start+width]))) for data,oob in [sector(off,half) for off in offs]]
for mode,offs in [((42,22,0x120000),(0x20000,0x20800,0x21000,0x21800,0x22000)),((14,18,0x6800),(0,0x800,0x1000,0x1800,0x2000))]:
    print(mode,flush=True)
    d1,d2,*others=reps(mode,0,offs)
    bits=8*mode[0]
    best=[]
    for dk,pk,n in itertools.product(d1[0],d1[1],range(33)):
        shift=bits+8*n
        h=gcd(d1[0][dk]<<shift|d1[1][pk],d2[0][dk]<<shift|d2[1][pk])
        if h.bit_length()>64:
            print('FIRST',dk,pk,n,h.bit_length()-1,hex(h),flush=True)
            for dd,pp in others:
                h=gcd(h,dd[dk]<<shift|pp[pk])
            print('FINAL',dk,pk,n,h.bit_length()-1,hex(h),flush=True)
        best.append((h.bit_length(),dk,pk,n))
    print('best',sorted(best,reverse=True)[:5],flush=True)
