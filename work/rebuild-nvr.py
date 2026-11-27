from pathlib import Path
import collections
import hashlib
import struct
import zlib

downloads = Path.home() / 'Downloads'
golden = (downloads / 'nvr_full_dump_128M.GOLDEN_BACKUP.bin').read_bytes()
raw = Path('outputs/nvr_before_restore_raw_136MiB.bin').read_bytes()
env = (downloads / 'uboot_env_ORIGINAL_golden_256k.bin').read_bytes()
block_size = 0x20000
assert len(golden) == 0x8000000 and len(raw) == 65536 * 2176 and len(env) == 2 * block_size
assert hashlib.sha256(golden).hexdigest() == '05db0f96f7a71c69a67062842df77bb3357c789aa9f3d98b0f413526a355dc96'
raw_data = b''.join(raw[i:i+2048] for i in range(0, len(raw), 2176))

def crc(data):
    return zlib.crc32(data) ^ 0xffffffff

def valid_header(header, magic):
    return len(header) == 64 and header[:4] == magic and header[4] == 1 and crc(header[:60]) == int.from_bytes(header[60:], 'big')

def inspect(block):
    ec = block[:64]
    if ec[:4] != b'UBI#':
        return 'other', None
    vid_at, data_at = struct.unpack_from('>II', ec, 16)
    if not valid_header(ec, b'UBI#'):
        return 'EC', None
    if not (64 <= vid_at and vid_at + 64 <= data_at < block_size):
        return 'geometry', None
    vid = block[vid_at:vid_at+64]
    if vid == b'\xff' * 64:
        return 'empty', None
    if not valid_header(vid, b'UBI!'):
        return 'VID', None
    if vid[5] == 2 or vid[6]:
        size, _, _, checksum = struct.unpack_from('>IIII', vid, 20)
        if not 0 < size <= block_size-data_at:
            return 'size', None
        payload = (data_at, data_at+size)
        return ('checked' if crc(block[slice(*payload)]) == checksum else 'data'), payload
    return 'dynamic', None

failures = {'EC', 'VID', 'geometry', 'size', 'data'}
checks = {'empty', 'dynamic', 'checked'}
def partition(offset):
    return sum(offset >= boundary for boundary in (0x400000, 0x3800000, 0x6c00000))

def payload_key(offset, block):
    vid_at, _ = struct.unpack_from('>II', block, 16)
    vid = block[vid_at:vid_at+64]
    vol, lnum = struct.unpack_from('>II', vid, 8)
    size = int.from_bytes(vid[20:24], 'big')
    checksum = int.from_bytes(vid[32:36], 'big')
    return partition(offset), vol, lnum, size, checksum

donors = collections.defaultdict(list)
for offset in range(0, len(raw_data), block_size):
    block = raw_data[offset:offset+block_size]
    status, payload = inspect(block)
    marker = raw[(offset // 2048) * 2176 + 2048]
    if status == 'checked' and marker == 255:
        donors[payload_key(offset, block)].append((offset, block[slice(*payload)]))

image = bytearray(golden)
patch_sources = {}
changes = []
unresolved = []
for offset in range(0, len(golden), block_size):
    original = golden[offset:offset+block_size]
    replacement = raw_data[offset:offset+block_size]
    before, original_payload = inspect(original)
    if before not in failures:
        continue
    after, payload = inspect(replacement)
    differences = [i for i, (a, b) in enumerate(zip(original, replacement)) if a != b]
    vid_at, data_at = struct.unpack_from('>II', replacement, 16)
    marker = raw[(offset // 2048) * 2176 + 2048]
    # A CRC-validated header can fix the same physical block when every
    # byte outside the faulty header is identical in both source images.
    header_span = {'EC': (0, 64), 'VID': (vid_at, vid_at+64)}.get(before)
    header_fix = header_span and differences and all(header_span[0] <= i < header_span[1] for i in differences)
    # Exact matching headers establish identical volume, LEB and sequence.
    # Require every changed byte to be covered by the known payload CRC.
    payload_fix = before == 'data' and after == 'checked' and payload and original[:data_at] == replacement[:data_at] and all(payload[0] <= i < payload[1] for i in differences)
    if marker == 255 and after in checks and (header_fix or payload_fix):
        image[offset:offset+block_size] = replacement
        patch_sources[offset] = replacement
        changes.append((offset, before, len(differences)))
        continue
    if before == 'data':
        matches = donors[payload_key(offset, original)]
        if matches and len({payload_bytes for _, payload_bytes in matches}) == 1:
            donor_offset, donor_payload = matches[0]
            start, end = original_payload
            fixed = original[:start] + donor_payload + original[end:]
            assert inspect(fixed)[0] == 'checked'
            image[offset:offset+block_size] = fixed
            patch_sources[offset] = fixed
            changes.append((offset, f'data from raw {donor_offset:#x}', sum(a!=b for a,b in zip(fixed,original))))
            continue
    unresolved.append((offset, before, after, len(differences), differences[:6]))

def env_valid(data):
    return all(zlib.crc32(data[i+4:i+block_size]) == int.from_bytes(data[i:i+4], 'little') for i in (0,block_size))

assert env_valid(env)
env_start = 0x240000
assert all(i < env_start or i >= env_start+len(env) for i,_,_ in changes)
image[env_start:env_start+len(env)] = env
print('PATCHES',[(hex(o),reason,n) for o,reason,n in changes])
print('UNRESOLVED',[(hex(o),before,after,n,positions) for o,before,after,n,positions in unresolved])
print('ENV changes',sum(a!=b for a,b in zip(golden[env_start:env_start+len(env)],env)))
print('ENV bootcmd',[s.decode() for s in env[:block_size].split(b'\0') if s.startswith(b'bootcmd=')])
for name, data in [('golden',golden),('candidate',image)]:
    print(name, collections.Counter(inspect(data[o:o+block_size])[0] for o in range(0,len(data),block_size)))
out=Path('outputs/VK608Q_reconstructed_128MiB.bin')
out.write_bytes(image)
readback=out.read_bytes()
assert len(readback)==0x8000000 and env_valid(readback[env_start:env_start+len(env)])
changed_blocks={env_start,env_start+block_size}|{o for o,_,_ in changes}
for o in range(0,len(readback),block_size):
    if o in (env_start,env_start+block_size):
        source, begin = env, o-env_start
    elif o in changed_blocks:
        source, begin = patch_sources[o], 0
        assert inspect(readback[o:o+block_size])[0] in checks
    else:
        source, begin = golden, o
    assert readback[o:o+block_size]==source[begin:begin+block_size]
print('SHA256',hashlib.sha256(readback).hexdigest())
