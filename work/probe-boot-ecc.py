import pathlib
import bchlib
import itertools

raw=next(pathlib.Path('outputs').glob('*raw_136MiB.bin')).open('rb').read(0x440000)
bitrev=bytes(int(f'{b:08b}'[::-1],2) for b in range(256))
def transforms(x):
    yield 'normal',x
    yield 'reverse_bits',x.translate(bitrev)
    yield 'reverse_bytes',x[::-1]
    yield 'reverse_both',x.translate(bitrev)[::-1]
    for width in (2,4,8):
        y=b''.join(x[i:i+width][::-1] for i in range(0,len(x),width))
        yield f'word{width}',y
        yield f'word{width}_bits',y.translate(bitrev)
def xor(x,y):
    return bytes(a^b for a,b in zip(x,y))
def page(off):
    pos=(off//2048)*2176
    return raw[pos:pos+2048],raw[pos+2048:pos+2176]

for strength, sample in [(24,(0x20000,0x20800,0x21000,0x21800,0x120000)),(8,(0,0x800,0x4800))]:
    codec=bchlib.BCH(strength,m=14)
    print('mode',strength,hex(codec.prim_poly),codec.ecc_bytes)
    offsets=([22,86] if strength==24 else [18,82])
    for o,p in itertools.combinations(sample,2):
        da,pa=page(o); db,pb=page(p)
        for s,e in enumerate(offsets):
            ecc=xor(pa[e:e+codec.ecc_bytes],pb[e:e+codec.ecc_bytes])
            if ecc==bytes(len(ecc)):continue
            rels=[(s*1024,(s+1)*1024)]
            if strength==8:rels.extend((i*512,(i+1)*512) for i in range(4))
            for start,end in rels:
                sector=xor(da[start:end],db[start:end])
                ecc_forms={v:k for k,v in transforms(ecc)}
                for dl,d in transforms(sector):
                    for extra in range(33):
                        parity=codec.encode(d+bytes(extra))
                        if parity in ecc_forms: print('MATCH',hex(o),hex(p),'data offset',start,end,dl,'ECC at',e,ecc_forms[parity],'additional bytes',extra)
