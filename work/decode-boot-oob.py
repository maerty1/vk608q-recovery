from pathlib import Path
import collections
import bchlib

raw_path=Path('outputs/nvr_before_restore_raw_136MiB.bin')
with raw_path.open('rb') as stream:
    raw=stream.read(0x440000)
gold_path=Path.home()/'Downloads'/'nvr_full_dump_128M.GOLDEN_BACKUP.bin'
with gold_path.open('rb') as stream:
    golden=stream.read(0x400000)

def xor(left,right):
    return bytes(a^b for a,b in zip(left,right,strict=True))

def frame(page,half):
    start=page*2176
    return raw[start+1024*half:start+1024*(half+1)],raw[start+2048+64*half:start+2048+64*(half+1)]

def make_codec(t,p,n,blank_page):
    codec=bchlib.BCH(t,p)
    data,spare=frame(blank_page,0)
    mask=spare[n:n+codec.ecc_bytes]
    assert data+spare[:n]==b'\xff'*(1024+n)
    return codec,n,mask

def handle(codec,metabytes,mask,original,spare):
    orig_ecc=spare[metabytes:metabytes+codec.ecc_bytes]
    main_and_header=original+spare[:metabytes]
    message=bytearray(x^255 for x in main_and_header)
    ecc=bytearray(xor(orig_ecc,mask))
    corrected=codec.decode(data=message,recv_ecc=ecc)
    if corrected<0:
        return None,None,None
    locations=codec.errloc
    codec.correct(data=message,ecc=ecc)
    assert codec.encode(message)==ecc
    decoded=bytes(x^255 for x in message)
    spare_checked=decoded[1024:]+xor(ecc,mask)+spare[metabytes+codec.ecc_bytes:]
    return decoded[:1024],spare_checked,locations

codecs={8:make_codec(8,0x5803,18,13),24:make_codec(24,0x5803,22,0x120000//2048)}
corrected_data=bytearray()
corrected_raw=bytearray()
counts=collections.Counter()
failures=[]
changes=[]
for page in range(0x400000//2048):
    mode=8 if page<16 else 24
    codec,n,mask=codecs[mode]
    data_blocks=[]
    spare_blocks=[]
    for half in (0,1):
        offset=page*2048+half*1024
        original,spare=frame(page,half)
        if original==b'\xff'*1024 and spare==b'\xff'*64:
            h,p=original,spare
            counts[(mode,'erased')]+=1
        else:
            h,p,locations=handle(codec,n,mask,original,spare)
            if h is None:
                counts[(mode,'failed')]+=1
                failures.append(offset)
                h,p=original,spare
            else:
                counts[(mode,'clean' if not locations else 'corrected')]+=1
                for idx,(x,y) in enumerate(zip(original,h,strict=True)):
                    if x!=y:
                        changes.append((offset+idx,x,y))
        data_blocks.append(h)
        spare_blocks.append(p)
    corrected_data.extend(b''.join(data_blocks))
    corrected_raw.extend(b''.join(data_blocks+spare_blocks))
print('Stats',dict(counts))
print('Failures before 0x240000',[hex(x) for x in failures if x<0x240000])
print('Failures remaining',len([x for x in failures if x>=0x240000]))
print('Data diff from raw',len(changes),[(hex(lo),sum(lo<=a<hi for a,_,_ in changes)) for lo,hi in [(0,0x20000),(0x20000,0x99da8),(0xa0000,0x119da8),(0x120000,0x240000),(0x240000,0x400000)]])
for lo,hi in [(0,0x20000),(0x20000,0x99da8),(0xa0000,0x119da8),(0x120000,0x240000),(0x240000,0x400000)]:
    delta=[(hex(lo+i),a,b) for i,(a,b) in enumerate(zip(golden[lo:hi],corrected_data[lo:hi])) if a!=b]
    print(hex(lo),hex(hi),'differ from GOLDEN',len(delta),delta[:6])
left=corrected_data[0x20000:0x99da8]
right=corrected_data[0xa0000:0x119da8]
print('Boot copies differ after ECC:',sum(a!=b for a,b in zip(left,right)))
print('Post-correction unused tails',corrected_data[0x99da8:0x99db8].hex(),corrected_data[0x119da8:0x119db8].hex())
Path('work/first4-ecc-decoded-data.bin').write_bytes(corrected_data)
Path('work/first4-ecc-decoded-oob.bin').write_bytes(corrected_raw)
