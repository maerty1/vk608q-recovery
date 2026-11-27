from pathlib import Path
import struct
import subprocess
import tempfile


INIT = r"""#!/bin/sh
/bin/busybox mknod /vk-kmsg c 1 11
echo '<6>VKWEB probe started, chaining to native init' > /vk-kmsg
/vk-web-probe </dev/null >/dev/null 2>&1 &
exec /init "$@"
"""

PROBE = r"""#!/bin/sh
b=/bin/busybox
response=/vk-http-response
cr=$(printf '\r')
"$b" sleep 2
/sbin/ifconfig lo 127.0.0.1 netmask 255.0.0.0 up
echo "<6>VKWEB configuring loopback returned $?" > /vk-kmsg
/vk-http &
server=$!
"$b" sleep 1
/vk-http 18888 > "$response"
client_status=$?
kill "$server" 2>/dev/null
IFS= read -r header < "$response"
if [ "$client_status" -eq 0 ] && [ "${header%"$cr"}" = 'HTTP/1.0 200 OK' ]; then
    echo '<6>VKWEB loopback HTTP self-test OK (HTTP/1.0 200 OK)' > /vk-kmsg
else
    echo "<4>VKWEB loopback HTTP self-test failed (client exit $client_status)" > /vk-kmsg
fi
s=0
while [ "$s" -lt 36 ]; do
    for port in 80 8080; do
        /vk-http "$port" > "$response"
        IFS= read -r header < "$response"
        case "$header" in
            HTTP/*)
                echo "<6>VKWEB HTTP 127.0.0.1:$port ${header%"$cr"}" > /vk-kmsg
                exit 0
                ;;
        esac
    done
    if [ $((s % 4)) -eq 0 ]; then
        echo "<6>VKWEB retry $s without HTTP status" > /vk-kmsg
        "$b" awk 'NR > 1 && $4 == "0A" {print "<6>VKWEB TCP_LISTEN " $2}' /proc/net/tcp /proc/net/tcp6 > /vk-kmsg
    fi
    s=$((s + 1))
    "$b" sleep 3
done
echo '<6>VKWEB no HTTP status after 36 probes' > /vk-kmsg
"""


def newc(items):
    stream = bytearray()
    for ino, (name, data) in enumerate([*items, ("TRAILER!!!", b"")], 1):
        key = name.encode() + bytes(1)
        fields = (
            ino, 0o100755 if data else 0, 0, 0, 1, 0, len(data),
            0, 0, 0, 0, len(key), 0,
        )
        stream += b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
        stream += key
        stream += bytes(-len(stream) % 4)
        stream += data
        stream += bytes(-len(stream) % 4)
    return stream


def build_http_probe(source):
    # The ARM code is position independent and needs no runtime or linker.
    with tempfile.TemporaryDirectory() as directory:
        obj = Path(directory) / "web_sanity.o"
        subprocess.run(["clang", "--target=armv7-linux-gnueabi", "-c", source, "-o", obj], check=True)
        data = obj.read_bytes()
    if data[:6] != b"\x7fELF\x01\x01":
        raise ValueError("Expected a little-endian ELF32 object")
    sections, = struct.unpack_from("<I", data, 32)
    size, count, strings_index = struct.unpack_from("<HHH", data, 46)
    strings, = struct.unpack_from("<I", data, sections + strings_index * size + 16)
    text = None
    for offset in range(sections, sections + count * size, size):
        name, kind, _, _, start, length = struct.unpack_from("<6I", data, offset)
        if kind in (4, 9) and length:
            raise ValueError("HTTP probe assembly must be free of relocations")
        if data[strings + name:].startswith(b".text\0"):
            text = data[start:start + length]
    if not text:
        raise ValueError("No executable ARM code found")
    base, page = 0x10000, 0x1000
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    header = struct.pack("<HHIIIIIHHHHHH", 2, 40, 1, base + page, 52, 0, 0x05000000,
                         52, 32, 1, 0, 0, 0)
    filesize = page + len(text)
    segment = struct.pack("<8I", 1, 0, base, base, filesize, filesize, 5, page)
    return (ident + header + segment).ljust(page, b"\0") + text


def build(output):
    source = Path(__file__).with_name("web_sanity.s")
    output.write_bytes(newc([
        ("vk-test-init", INIT.encode()),
        ("vk-web-probe", PROBE.encode()),
        ("vk-http", build_http_probe(source)),
    ]))


if __name__ == "__main__":
    path = Path(__file__).with_name("vk-web-probe.cpio")
    build(path)
    print(path)
