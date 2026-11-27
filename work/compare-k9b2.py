from pathlib import Path
import collections
import hashlib
import struct
import zlib
from ubireader.ubifs.misc import decompress

base=Path.home()/'Downloads'/'unpacked_k9b2'
files={p.name:p.read_bytes() for p in base.iterdir() if not p.name.startswith('_')}
chunks=collections.defaultdict(set)
for name,data in files.items():
    for start in range(0,len(data)-4095,4096):
        chunk=data[start:start+4096]
        if len(set(chunk))>1:
            chunks[hashlib.sha256(chunk).digest()].add(name)

image=Path('outputs/VK608Q_NAND_BOOT_128MiB.bin').read_bytes()
magic=b'\x31\x18\x10\x06'
recovered_kernels=collections.defaultdict(list)
raw=Path('outputs/nvr_before_restore_raw_136MiB.bin').read_bytes()
raw_data=b''.join(raw[i:i+2048] for i in range(0,len(raw),2176))
for origin, image in [('candidate',image),('raw',raw_data)]:
    for partition,start,end in [('sys0',0x400000,0x3800000),('sys1',0x3800000,0x6c00000)]:
        found=collections.Counter()
        valid_uimage=[]
        inode_chunks=collections.defaultdict(dict)
        file_names=set()
        good=bad=0
        for peb in range(start,end,0x20000):
            block=image[peb:peb+0x20000]
            if block[:4]!=b'UBI#':
                continue
            pos=block.find(magic,0x1000)
            while 0<=pos<=len(block)-24:
                _,expected,_,length,kind,_,_=struct.unpack_from('<IIQIBB2s',block,pos)
                if 24<=length<=len(block)-pos and kind<=13 and pos%8==0:
                    node=block[pos:pos+length]
                    if zlib.crc32(node[8:])^0xffffffff!=expected:
                        bad+=1
                    else:
                        good+=1
                        if kind==2 and length>=56:
                            file_names.add(node[56:].split(b'\0',1)[0])
                        if kind==1 and length>=48:
                            size,codec,_=struct.unpack_from('<IHH',node,40)
                            if 0<size<=4096 and codec in (0,1,2,3):
                                try:
                                    decoded=decompress(codec,size,node[48:])
                                except Exception:
                                    decoded=None
                                if decoded and len(decoded)==size:
                                    found.update(chunks.get(hashlib.sha256(decoded).digest(),()))
                                    inode, key = struct.unpack_from('<II',node,24)
                                    sequence, = struct.unpack_from('<Q',node,8)
                                    index = key & ((1<<29)-1)
                                    existing = inode_chunks[inode].get(index)
                                    if key>>29 == 1 and (existing is None or sequence>existing[0]):
                                        inode_chunks[inode][index]=(sequence,decoded)
                                    if decoded[:4]==b'\x27\x05\x19\x56' and len(decoded)>=64:
                                        hdr=decoded[:64]
                                        if zlib.crc32(hdr[:4]+bytes(4)+hdr[8:])==int.from_bytes(hdr[4:8],'big'):
                                            valid_uimage.append((hex(peb+pos),inode,hdr))
                pos=block.find(magic,pos+4)
        for at,inode,hdr in valid_uimage:
            _,_,_,length,load,_,expected=struct.unpack_from('>7I',hdr)
            needed=(64+length+4095)//4096
            pieces=inode_chunks[inode]
            recovered_kernels[hdr].append((origin+":"+partition,pieces))
            missing=[i for i in range(needed) if i not in pieces]
            print(partition,'kernel',at,hdr[32:].split(b'\0',1)[0],hex(load),length,
              'missing chunks',len(missing),'of',needed,'K9B2 header exact',hdr==files['uImage'][:64])
            if not missing:
                kernel=b''.join(pieces[i][1] for i in range(needed))[:64+length]
                print('kernel payload CRC OK:',len(kernel)==64+length and zlib.crc32(kernel[64:])==expected)
            else:
                original_matches = sum(
                    files['uImage'][i*4096:i*4096+4096]==data
                    for i,(_,data) in pieces.items() if i<needed and len(data)==4096
                )
                print('K9B2 chunks matching same kernel offset:',original_matches)
        print('Filename uImage in valid directory node:',b'uImage' in file_names)
        print('K9B2 exact 4 KiB data-node matches:',dict(found))

for hdr, copies in recovered_kernels.items():
    if len(copies) < 2:
        continue
    size=int.from_bytes(hdr[12:16],'big')
    needed=(size+64+4095)//4096
    merged=collections.defaultdict(set)
    for _, pieces in copies:
        for index, (_, data) in pieces.items():
            if index<needed:
                merged[index].add(data)
    print("Matching local headers:", [label for label,_ in copies],
          "missing:", needed-len(merged),
          "conflicting:",sum(len(values)>1 for values in merged.values()))
