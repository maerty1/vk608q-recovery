from pathlib import Path
import hashlib
import struct
import zlib

prefix_size, early_end = 0x400000, 0x120000
gold_path = Path.home() / 'Downloads' / 'nvr_full_dump_128M.GOLDEN_BACKUP.bin'
snapshot_path = Path('work/recovered-full-readback.bin')
snapshot_hash = 'b129465e914a884a4661c9e69b29c5e0bce48a22abd2399523fc97e2e2b92f4b'
with gold_path.open('rb') as f:
    golden = f.read(prefix_size)
with snapshot_path.open('rb') as f:
    assert hashlib.file_digest(f,'sha256').hexdigest() == snapshot_hash
    f.seek(0)
    previous = f.read(prefix_size)
    f.seek(0x6c00000)
    kernel_first = f.read(0x400000)

decoded = Path('work/first4-ecc-decoded-data.bin').read_bytes()
with Path('work/first4-ecc-decoded-oob.bin').open('rb') as f:
    decoded_raw = f.read(early_end // 2048 * 2176)
with Path('outputs/nvr_before_restore_raw_136MiB.bin').open('rb') as f:
    original_raw = f.read(len(decoded_raw))

profiles = [
    (0x8000, 18, 14, int('122eaf2236d97dff3d97dea433b7d',16), 13),
    (early_end, 22, 42, int('1e584c01b0058e8ecddf3be6deb438138197b7c6376fbb4f057b528891123c0c42fcf9bf1a08882582f05',16), 16),
]

def remainder(word, generator):
    while word.bit_length() >= generator.bit_length():
        word ^= generator << (word.bit_length() - generator.bit_length())
    return word

def word(data, page, half, meta_n, parity_n):
    start = page * 2176
    sector = data[start+half*1024:start+(half+1)*1024]
    oob = start + 2048 + half*64
    return sector, data[oob:oob+meta_n+parity_n]

assert len(decoded_raw) == len(original_raw)
expected_changes = ((0,0x20000,4),(0x20000,0x99da8,27),(0xa0000,0x119da8,18))
assert golden[:early_end] == previous[:early_end]
first_page = 0
for end, meta_n, parity_n, generator, blank in profiles:
    origin = int.from_bytes(b''.join(word(original_raw,blank,0,meta_n,parity_n)),'big')
    checked, changed = 0, 0
    for page in range(first_page,end//2048):
        for half in (0,1):
            data,spare = word(decoded_raw,page,half,meta_n,parity_n)
            offset = page*2048+half*1024
            assert data == decoded[offset:offset+1024]
            before = b''.join(word(original_raw,page,half,meta_n,parity_n))
            after = data+spare
            if after == b'\xff'*len(after):
                assert before==after
                continue
            assert remainder(int.from_bytes(after,'big')^origin,generator)==0
            if before!=after:
                assert remainder(int.from_bytes(before,'big')^origin,generator)!=0
                changed += 1
            checked += 1
    print(f'{first_page*2048:#x}–{end:#x}: {checked} sectors independently verified, {changed} corrected')
    first_page = end//2048

assert decoded[0x20000:0x99da8] == decoded[0xa0000:0x119da8]
assert all(decoded[off:off+4] == b'PERF' for off in (0,0x20000,0xa0000))
deltas=[i for i,(a,b) in enumerate(zip(previous[:early_end],decoded[:early_end],strict=True)) if a!=b]
assert len(deltas)==49
for lo,hi,count in expected_changes:
    assert sum(lo<=i<hi for i in deltas)==count
assert sum((previous[i]^decoded[i]).bit_count() for i in deltas)==49

candidate = decoded[:early_end] + previous[early_end:]
out = Path('outputs/VK608Q_BOOT_RECOVERED_4MiB.bin')
out.write_bytes(candidate)
result = out.read_bytes()
assert len(result) == prefix_size and result == candidate
assert result[early_end:] == previous[early_end:]
for at in (0x240000,0x260000):
    env=result[at:at+0x20000]
    assert zlib.crc32(env[4:])==int.from_bytes(env[:4],'little')
    assert b'nand read 0x82000000 0x6c00000 0x400000' in env
kernel = kernel_first + result[0x3e0000:0x3e2000]
size=struct.unpack_from('>I',kernel,12)[0]
assert zlib.crc32(kernel[:4]+bytes(4)+kernel[8:64]) == int.from_bytes(kernel[4:8],'big')
assert zlib.crc32(kernel[64:64+size]) == int.from_bytes(kernel[24:28],'big')
assert kernel[:64+size]==Path('outputs/VK608Q_uImage_recovered').read_bytes()
print('U-Boot copies identical:',len(result[0x20000:0x99da8]),'bytes per copy')
print('Image size',len(result),'SHA256',hashlib.sha256(result).hexdigest())
