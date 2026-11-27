from pathlib import Path
import hashlib
import struct
import zlib

source = Path('outputs/VK608Q_reconstructed_128MiB.bin')
candidate = source.read_bytes()
assert len(candidate) == 0x8000000
assert hashlib.sha256(candidate).hexdigest() == 'd85543c135a92e0cf9920b4f8c6484bbcd33ce80a11fd6cb8d6bd909882bd3b2'
start, size = 0x240000, 0x20000
direct = b'bootcmd=mtdparts;ubi part flash_sys0;ubifsmount ubi:sys0;ubifsload 0x82000000 uImage;bootm 0x82000000;'
known = (Path.home()/'Downloads'/'uboot_env_NAND_BOOT_256k.bin').read_bytes()
assert direct in known[:size].split(b'\0')
env = candidate[start:start+size]
assert env == candidate[start+size:start+2*size]
assert zlib.crc32(env[4:]) == int.from_bytes(env[:4], 'little')
terminator = env.index(b'\0\0',4)
settings = env[4:terminator].split(b'\0')
assert sum(x.startswith(b'bootcmd=') for x in settings) == 1
new_settings = [direct if x.startswith(b'bootcmd=') else x for x in settings]
assert b'mtdparts=mtdparts=nandflash0:4m(boot),52m(flash_sys0),52m(flash_sys1)' in new_settings
tail = env[terminator+2:]
assert not any(tail)
payload = (b'\0'.join(new_settings) + b'\0\0').ljust(size-4,b'\0')
new_env = struct.pack('<I', zlib.crc32(payload)) + payload
output = Path('outputs/VK608Q_NAND_BOOT_128MiB.bin')
output.write_bytes(candidate[:start] + new_env*2 + candidate[start+2*size:])
readback = output.read_bytes()
assert len(readback)==len(candidate)
assert readback[:start]==candidate[:start] and readback[start+2*size:]==candidate[start+2*size:]
for at in (start,start+size):
    contents = readback[at:at+size]
    crc, = struct.unpack('<I',contents[:4])
    assert zlib.crc32(contents[4:])==crc
    assert contents[4:contents.index(b'\0\0',4)].split(b'\0')==new_settings
    print(f'{at:#x} CRC32 {crc:08x}')
print(direct.decode())
print(len(readback),hashlib.sha256(readback).hexdigest())

local_dtb = candidate[0x300000:]
magic, length = struct.unpack_from('>II',local_dtb)
assert magic==0xd00dfeed
Path('work/nand-partition.dtb').write_bytes(local_dtb[:length])
