from pathlib import Path
import collections
import functools
import itertools
import struct
import zlib
from ubireader.ubifs.misc import decompress

original = Path('outputs/VK608Q_NAND_BOOT_128MiB.bin').read_bytes()
raw = Path('outputs/nvr_before_restore_raw_136MiB.bin').read_bytes()
raw_data = b''.join(raw[i:i+2048] for i in range(0,len(raw),2176))
magic = b'\x31\x18\x10\x06'
zone = [('sys0',0x400000,0x3800000),('sys1',0x3800000,0x6c00000)]

def ubcrc(node):
    return (zlib.crc32(node[8:]) ^ 0xffffffff) ^ int.from_bytes(node[4:8],'little')

def identity(node):
    inode,key=struct.unpack_from('<II',node,24)
    return inode,key>>29,key & ((1<<29)-1)

def decode(node):
    size,codec,_=struct.unpack_from('<IHH',node,40)
    if not 0<size<=4096 or codec not in (0,1,2,3):
        return None
    try:
        data=decompress(codec,size,node[48:])
        return data if data and len(data)==size else None
    except Exception:
        return None

def nodes(image,lo,hi):
    for peb in range(lo,hi,0x20000):
        block=image[peb:peb+0x20000]
        pos=block.find(magic,0x1000)
        while 0<=pos<=len(block)-48:
            length,kind=struct.unpack_from('<IB',block,pos+16)
            if 48<=length<=len(block)-pos and pos%8==0 and kind==1:
                yield peb+pos,block[pos:pos+length]
            pos=block.find(magic,pos+4)

@functools.lru_cache(maxsize=64)
def syndromes(length):
    states={1<<n:32+n for n in range(32)}
    state=0xedb88320
    for index in range(length*8-1,63,-1):
        states[state]=index
        state=(state>>1) ^ (0xedb88320 if state&1 else 0)
    return states

def repair(node):
    failure=ubcrc(node)
    if not failure:
        yield node,()
        return
    table=syndromes(len(node))
    positions=[]
    if failure in table:
        positions.append((table[failure],))
    for syndrome,bit in table.items():
        other=table.get(syndrome^failure)
        if other is not None and other>bit:
            positions.append((bit,other))
    for bits in positions:
        corrected=bytearray(node)
        for bit in bits:
            corrected[bit//8] ^= 1<<(bit%8)
        assert not ubcrc(corrected)
        yield bytes(corrected),bits

valid=collections.defaultdict(set)
bad=collections.defaultdict(list)
headers=set()
for source,image in [('gold',original),('raw',raw_data)]:
    for name,lo,hi in zone:
        inode_ids=set()
        parsed=list(nodes(image,lo,hi))
        for at,node in parsed:
            if not ubcrc(node):
                data=decode(node)
                inode,typ,index=identity(node)
                if data and typ==1 and index==0 and data[:4]==b'\x27\x05\x19\x56':
                    hdr=data[:64]
                    if zlib.crc32(hdr[:4]+bytes(4)+hdr[8:])==int.from_bytes(hdr[4:8],'big'):
                        inode_ids.add(inode)
                        headers.add(hdr)
        print(source,name,'kernel inode',inode_ids)
        for at,node in parsed:
            inode,typ,index=identity(node)
            if inode not in inode_ids or typ!=1 or index>1025:
                continue
            if not ubcrc(node):
                data=decode(node)
                if data: valid[index].add(data)
            else:
                bad[index].append((source,name,at,node))
assert len(headers)==1
hdr=headers.pop()
size=int.from_bytes(hdr[12:16],'big')
needed=(size+64+4095)//4096
missing=set(range(needed))-valid.keys()
assert all(len(values)==1 for values in valid.values())
print('Initial missing',sorted(missing))
recovered=collections.defaultdict(set)
for index in sorted(missing):
    for source,name,at,node in bad[index]:
        for fixed,bits in repair(node):
            if identity(node)!=identity(fixed):
                continue
            if struct.unpack_from('<IB',fixed,16)!=(len(fixed),1):
                continue
            decoded=decode(fixed)
            if decoded and len(decoded)==min(4096,size+64-index*4096):
                recovered[index].add(decoded)
                print(index,source,name,hex(at),'bits',bits)
print('Remaining',sorted(missing-recovered.keys()),'ambiguous',[(i,len(v)) for i,v in recovered.items() if len(v)>1])
all_pieces=dict(valid)|dict(recovered)
if all(i in all_pieces for i in range(needed)):
    uncertain=[i for i in range(needed) if len(all_pieces[i])>1]
    print('Combinations',[(i,len(all_pieces[i])) for i in uncertain])
    if len(uncertain)<=12:
        for comb in itertools.product(*(all_pieces[i] for i in uncertain)):
            chosen=dict(zip(uncertain,comb))
            output=b''.join(chosen.get(i,next(iter(all_pieces[i]))) for i in range(needed))[:64+size]
            if output[:64]==hdr and zlib.crc32(output[64:])==int.from_bytes(hdr[24:28],'big'):
                print('WHOLE uImage CRC OK')
                Path('work/uImage.recovered').write_bytes(output)
                break
