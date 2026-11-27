from pathlib import Path
import hashlib
import struct
import zlib

source = Path('outputs/VK608Q_NAND_BOOT_128MiB.bin').read_bytes()
assert hashlib.sha256(source).hexdigest() == '3d86a9f98c46a5831f0ad8c2dd7f1c15ef28d37ad1260289fd91318431c6b847'
raw = Path('outputs/nvr_before_restore_raw_136MiB.bin').read_bytes()
kernel = Path('work/uImage.recovered').read_bytes()

def check_kernel(data):
    magic, hcrc, _, data_size, load, entry, dcrc = struct.unpack_from('>7I', data)
    assert magic == 0x27051956 and len(data) == 64 + data_size
    assert load == entry == 0x80008000
    assert zlib.crc32(data[:4]+bytes(4)+data[8:64]) == hcrc
    assert zlib.crc32(data[64:]) == dcrc
    return hcrc, dcrc

hcrc, dcrc = check_kernel(kernel)
base = 0x82000000
spans = [(0x6c00000, 0x400000), (0x3e0000, 0x2000)]
image = bytearray(source)
cursor = 0
commands = ['nand device 0']
for address, length in spans:
    assert address % 0x20000 == length % 2048 == 0
    assert source[address:address+length] == b'\xff' * length
    for page in range(address//2048,(address+length)//2048):
        p = page * 2176
        assert raw[p:p+2048] == b'\xff'*2048
        if page % 64 == 0:
            assert raw[p+2048] == 255
    image[address:address+length] = kernel[cursor:cursor+length].ljust(length,b'\xff')
    commands.append(f'nand read {base+cursor:#x} {address:#x} {length:#x}')
    cursor += length
assert cursor-2048 < len(kernel) <= cursor
commands.append(f'bootm {base:#x}')
bootcmd = ('bootcmd='+'; '.join(commands)+';').encode()

env_start, env_size = 0x240000, 0x20000
env = source[env_start:env_start+env_size]
assert env == source[env_start+env_size:env_start+2*env_size]
assert zlib.crc32(env[4:]) == int.from_bytes(env[:4],'little')
settings = env[4:env.index(b'\0\0',4)].split(b'\0')
assert b'verify=y' in settings and sum(x.startswith(b'bootcmd=') for x in settings)==1
edited = [bootcmd if item.startswith(b'bootcmd=') else item for item in settings]
body = (b'\0'.join(edited)+b'\0\0').ljust(env_size-4,b'\0')
env_crc = zlib.crc32(body)
new_env = struct.pack('<I',env_crc)+body
image[env_start:env_start+2*env_size] = new_env*2

path = Path('outputs/VK608Q_RAW_NAND_RECOVERED_128MiB.bin')
path.write_bytes(image)
readback = path.read_bytes()
assert len(readback) == len(source) == 134217728
for off in (env_start,env_start+env_size):
    assert zlib.crc32(readback[off+4:off+env_size])==int.from_bytes(readback[off:off+4],'little')
    assert bootcmd in readback[off+4:off+env_size].split(b'\0')
assembled = b''.join(readback[off:off+n] for off,n in spans)[:len(kernel)]
assert assembled == kernel
assert check_kernel(assembled) == (hcrc,dcrc)
ranges = sorted(spans+[(env_start,2*env_size)])
cursor = 0
for off,n in ranges:
    assert readback[cursor:off]==source[cursor:off]
    cursor = off+n
assert readback[cursor:]==source[cursor:]
Path('outputs/VK608Q_uImage_recovered').write_bytes(assembled)
print(bootcmd.decode())
print(f'kernel header CRC={hcrc:08x}, payload CRC={dcrc:08x}, environment CRC={env_crc:08x}')
print('kernel bytes',len(assembled),'SHA256',hashlib.sha256(assembled).hexdigest())
print('image bytes',len(readback),'SHA256',hashlib.sha256(readback).hexdigest())
