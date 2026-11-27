import argparse
import json
import ipaddress
import mmap
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time


WORK = Path(__file__).resolve().parent
OUTPUTS = WORK.parents[1] / "outputs"
KERNEL_ENTRY = 0x80008000
APPENDED_DTB = KERNEL_ENTRY + 0x3fe530
DRIVER_NAND_READY = 0xc04126c8
ADD_MTD_PARTITIONS = 0xc04033e4
PARTITION_STORAGE = 0xcf000800
MOUNT_NAME_READY = 0xc01f9c78
EXEC_RESULT = 0xc01f2834
DO_EXIT = 0xc011e414
MODULE_INIT_CALL = 0xc0197308
LOAD_MODULE = 0xc0188e10
PROBE_INITRD = 0x89000000
BIND_CALL = 0xc04c8d40
BIND_RESULT = 0xc04c8d44
LISTEN_RESULT = 0xc04c8dc0
MILESTONES = {
    0xc01013c0: "gic_handle_irq",
    0xc0802cb8: "populate_rootfs",
    0xc0802914: "unpack_to_rootfs",
    0xc03fcfe4: "ahci_reset_controller",
    0xc01109b8: "free_initmem",
    0xc01015e8: "run_init_process",
    0xc0236f80: "load_elf_binary",
    0xc01f28b4: "setup_new_exec",
    0xc0107614: "ret_to_user",
    0xc020cde8: "do_mount",
    0xc020dce8: "mount_result",
    0xc0416820: "ubi_attach_mtd_dev",
    0xc02a62c8: "ubifs_mount",
    0xc0400078: "add_mtd_device",
    0xc01f280c: "do_execve",
    0xc020ed40: "seq_read_copy",
    0xc020ef04: "seq_read_copy",
    0xc01ea0f0: "opened_file",
    0xc0418330: "mtd_lookup",
    0xc0139cdc: "kernel_restart",
    0xc019681c: "panic",
}


class GDB:
    def __init__(self, sock):
        self.sock = sock
        self.pending = bytearray()

    def send(self, command):
        data = command.encode("ascii")
        self.sock.sendall(b"$" + data + b"#%02x" % (sum(data) & 0xff))

    def receive(self):
        while True:
            start = self.pending.find(b"$")
            end = self.pending.find(b"#", start + 1) if start >= 0 else -1
            if end >= 0 and len(self.pending) >= end + 3:
                data = self.pending[start + 1:end]
                checksum = int(self.pending[end + 1:end + 3], 16)
                del self.pending[:end + 3]
                if sum(data) & 0xff != checksum:
                    raise RuntimeError("GDB packet checksum mismatch")
                self.sock.sendall(b"+")
                return data.decode("ascii")
            data = self.sock.recv(4096)
            if not data:
                raise EOFError("QEMU closed the GDB connection")
            self.pending.extend(data)

    def ask(self, command):
        self.send(command)
        response = self.receive()
        if response.startswith("E") and len(response) == 3:
            raise RuntimeError(f"GDB rejected {command.split(':')[0]}: {response}")
        return response

    def breakpoint(self, address, add):
        assert self.ask(f"{'Z' if add else 'z'}1,{address:x},4") == "OK"

    def regs(self):
        # The ARM core registers r0-r15 form the first 64 bytes of a 'g' reply.
        return struct.unpack("<16I", bytes.fromhex(self.ask("g")[:128]))

    def read(self, address, size):
        return bytes.fromhex(self.ask(f"m{address:x},{size:x}"))

    def write(self, address, data):
        for offset in range(0, len(data), 768):
            block = data[offset:offset + 768]
            assert self.ask(f"M{address + offset:x},{len(block):x}:{block.hex()}") == "OK"

    def word(self, address):
        return struct.unpack("<I", self.read(address, 4))[0]

    def set_regs(self, changes):
        register_data = bytearray.fromhex(self.ask("g"))
        for index, value in changes.items():
            struct.pack_into("<I", register_data, index * 4, value)
        assert self.ask("G" + register_data.hex()) == "OK"

    def string(self, address, limit=64):
        if not address:
            return b""
        try:
            return self.read(address, min(limit, 0x1000 - address % 0x1000)).split(bytes(1))[0]
        except RuntimeError:
            return f"<unreadable {address:#x}>".encode()

    def task(self, sp):
        task = self.word((sp & ~0x1fff) + 0xc)
        pid = self.word(task + 0x2cc)
        nr = self.word(pid + 0x1c) if pid else 0
        comm = self.string(task + 0x37c, 16).decode(errors="replace")
        return nr, comm


def connect(sock, path):
    for _ in range(100):
        try:
            sock.connect(str(path))
            return
        except (FileNotFoundError, ConnectionRefusedError):
            time.sleep(0.05)
    raise TimeoutError(f"QEMU did not open {path}")


def describe_handoff(gdb, address):
    data = gdb.read(address, 1024)
    if data[:4] == b"\xd0\x0d\xfe\xed":
        print("U-Boot hands off an FDT", flush=True)
        return
    offset = 0
    while offset + 8 <= len(data):
        words, tag = struct.unpack_from("<II", data, offset)
        if not words or words < 2 or offset + words * 4 > len(data):
            break
        payload = data[offset + 8:offset + words * 4]
        print(f"Handoff tag {tag:#010x}, {len(payload)} bytes", flush=True)
        if tag & 0xffff0000 == 0x484b0000 and len(payload) <= 32:
            print(f"Handoff tag {tag:#010x} words: {payload.hex(' ')}", flush=True)
        if tag == 0x54410009:
            print("Handoff command line: " + payload.split(bytes(1), 1)[0].decode(), flush=True)
        offset += words * 4
    print(f"Handoff partition DTB header: {gdb.read(0x8f000000, 12).hex(' ')}", flush=True)


def prepare_virt_dtb(dtb):
    """Adapt the verified guest's device tree to QEMU virt and its single CPU."""
    edits = [
        ("-r", "/cpus/cpu@1"),
        ("-t", "x", "/cpus/cpu@0", "reg", "0"),
        ("-t", "x", "/interrupt-controller@00200000", "reg", "8000000", "10000", "8010000", "10000"),
        ("-d", "/timer", "clock-frequency"),
        ("", "/timer", "always-on"),
        ("-t", "x", "/timer", "interrupts", "1", "d", "104", "1", "e", "104",
         "1", "b", "104", "1", "a", "104"),
    ]
    for node in (
        "/dw_apb_timer@1A000000", "/dwc2@10d00000", "/dwc2@10e00000",
        "/rtc@1A800000", "/sata@27000000", "/scu@00200000",
        "/uart@0x18200000", "/uart@0x18300000", "/uart@0x18400000",
    ):
        edits.append(("-t", "s", node, "status", "disabled"))
    for option, *args in edits:
        options = [option] if option else []
        if option == "-t":
            options.append(args.pop(0))
        subprocess.run(["fdtput", *options, str(dtb), *args], check=True)


def stage_web_probe(gdb, atags, dtb, probe, scratch):
    image = probe.read_bytes()
    assert image.startswith(b"070701") and len(image) <= 0x10000
    gdb.write(PROBE_INITRD, image)
    source = gdb.read(atags, 1024)
    tags = bytearray()
    offset = 0
    command_line_edited = False
    while offset + 8 <= len(source):
        words, tag = struct.unpack_from("<II", source, offset)
        if not words:
            break
        end = offset + words * 4
        assert 2 <= words and end <= len(source)
        if tag == 0x54410009:
            cmdline = source[offset + 8:end].split(bytes(1), 1)[0].split()
            cmdline = [arg for arg in cmdline if arg != b"noinitrd"] + [b"rdinit=/vk-test-init"]
            content = b" ".join(cmdline) + bytes(1)
            content += bytes(-len(content) % 4)
            tags += struct.pack("<II", 2 + len(content) // 4, tag) + content
            command_line_edited = True
        elif tag not in (0x54410005, 0x54420005):
            tags += source[offset:end]
        offset = end
    assert command_line_edited
    tags += struct.pack("<IIIIII", 4, 0x54420005, PROBE_INITRD, len(image), 0, 0)
    assert len(tags) <= len(source)
    gdb.write(atags, tags)
    patched_dtb = scratch / "webprobe.dtb"
    patched_dtb.write_bytes(dtb.read_bytes())
    for name, address in (("linux,initrd-start", PROBE_INITRD), ("linux,initrd-end", PROBE_INITRD + len(image))):
        subprocess.run(["fdtput", "-t", "x", str(patched_dtb), "/chosen", name, f"{address:x}"], check=True)
    return patched_dtb


def capture(start_dt, name, seconds, plugin, inspect_ability, partition_dtb, bootmode_ubifs, register_mtd, tasks, nand, trace_app, inspect_vppu=False, web_probe=None, trace_net=False, virt_dtb=False):
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="vki-") as directory:
        scratch = Path(directory)
        qmp, gdb_path, memory = [scratch / item for item in ("qmp", "gdb", "mem")]
        uart = OUTPUTS / f"VK608Q_QEMU_{name}_UART.log"
        command = [
            "qemu-system-arm", "-accel", "tcg,thread=single", "-M", "virt,gic-version=2",
            "-cpu", "cortex-a7", "-m", "2G", "-display", "none", "-monitor", "none",
            "-nic", "none", "-serial", "null", "-S", "-gdb", f"unix:{gdb_path},server=on,wait=off",
            "-qmp", f"unix:{qmp},server=on,wait=off",
            "-device", f"loader,file={WORK / 'uboot-stage.bin'},addr=0x81600100,force-raw=on,cpu-num=0",
            "-plugin", f"{plugin.resolve()},nand={nand.resolve()},uart={uart}",
        ]
        with (WORK / f"init-{name}.stderr").open("wb") as stderr, subprocess.Popen(command, stderr=stderr) as qemu:
            try:
                with socket.socket(socket.AF_UNIX) as gdb_sock, socket.socket(socket.AF_UNIX) as qmp_sock:
                    connect(qmp_sock, qmp)
                    connect(gdb_sock, gdb_path)
                    qmp_sock.settimeout(15)
                    gdb_sock.settimeout(15)
                    gdb = GDB(gdb_sock)

                    with qmp_sock.makefile("rwb") as stream:
                        stream.readline()

                        def qmp_command(cmd, **args):
                            stream.write(json.dumps({"execute": cmd, "arguments": args}).encode() + b"\n")
                            stream.flush()
                            while line := stream.readline():
                                response = json.loads(line)
                                if "return" in response:
                                    return response["return"]
                                if "error" in response:
                                    raise RuntimeError(response["error"])
                            raise EOFError("QEMU closed QMP")

                        def memsave(address, length):
                            result = qmp_command("human-monitor-command", **{
                                "command-line": f'memsave {address:#x} {length:#x} "{memory}"'
                            })
                            if result:
                                raise RuntimeError(result)
                            data = memory.read_bytes()
                            assert len(data) == length
                            return data

                        qmp_command("qmp_capabilities")
                        gdb.breakpoint(KERNEL_ENTRY, True)
                        print("Entry stop", gdb.ask("c"), flush=True)
                        regs = gdb.regs()
                        assert regs[15] == KERNEL_ENTRY
                        gdb.breakpoint(KERNEL_ENTRY, False)
                        print(f"Kernel entry r2={regs[2]:#x}, appended DTB={APPENDED_DTB:#x}", flush=True)
                        describe_handoff(gdb, regs[2])
                        if partition_dtb:
                            data = partition_dtb.read_bytes()
                            assert data[:4] == b"\xd0\x0d\xfe\xed" and len(data) <= 0x600
                            gdb.write(0x8f000000, data.ljust(0x600, b"\0"))
                            assert gdb.read(0x8f000000, 8) == data[:8]
                            print(f"RAM-only partition DTB: {partition_dtb.name}", flush=True)
                        header = gdb.read(APPENDED_DTB, 8)
                        assert header[:4] == b"\xd0\x0d\xfe\xed"
                        dtb_size = int.from_bytes(header[4:], "big")
                        print(f"Appended DTB size {dtb_size}", flush=True)
                        if virt_dtb:
                            assert 40 <= dtb_size <= 0x10000
                            start_dt = scratch / "virt.dtb"
                            start_dt.write_bytes(memsave(APPENDED_DTB, dtb_size))
                            prepare_virt_dtb(start_dt)
                        if start_dt:
                            if web_probe:
                                start_dt = stage_web_probe(gdb, regs[2], start_dt, web_probe, scratch)
                                print("Staged RAM-only boot probe for guest loopback HTTP", flush=True)
                            gdb.write(APPENDED_DTB, start_dt.read_bytes())
                            assert gdb.read(APPENDED_DTB, 8) == start_dt.read_bytes()[:8]
                            print(f"RAM-only DTB: {start_dt.name}", flush=True)
                        for address in MILESTONES:
                            gdb.breakpoint(address, True)
                        if register_mtd:
                            gdb.breakpoint(DRIVER_NAND_READY, True)
                        if trace_app:
                            gdb.breakpoint(DO_EXIT, True)
                        if trace_net:
                            for address in (BIND_CALL, BIND_RESULT, LISTEN_RESULT):
                                gdb.breakpoint(address, True)
                        end = time.monotonic() + seconds
                        mount_calls = 0
                        exec_calls = 0
                        seq_reads = 0
                        ability_saved = False
                        mode_set = False
                        open_events = 0
                        mtd_events = 0
                        mounts = {}
                        exec_results = {}
                        module_probe_enabled = False
                        binds = {}
                        while time.monotonic() < end:
                            gdb_sock.settimeout(max(0.1, end - time.monotonic()))
                            gdb.send("c")
                            try:
                                stop = gdb.receive()
                            except TimeoutError:
                                break
                            regs = gdb.regs()
                            pc = regs[15]
                            if pc in (BIND_CALL, BIND_RESULT, LISTEN_RESULT):
                                pid, comm = gdb.task(regs[13])
                                if pc == BIND_CALL and 8 <= regs[2] <= 128:
                                    sockaddr = gdb.read(regs[1], regs[2])
                                    family, = struct.unpack_from("<H", sockaddr)
                                    if family in (2, 10) and len(sockaddr) >= (8 if family == 2 else 24):
                                        port, = struct.unpack_from(">H", sockaddr, 2)
                                        address = ipaddress.ip_address(sockaddr[4:8] if family == 2 else sockaddr[8:24])
                                        binds[pid] = f"{address}:{port}"
                                elif pc == BIND_RESULT and pid in binds:
                                    result, = struct.unpack("<i", struct.pack("<I", regs[0]))
                                    print(f"TCP/IP bind PID={pid} {comm} endpoint={binds.pop(pid)} result={result}", flush=True)
                                elif pc == LISTEN_RESULT:
                                    sock = gdb.word(regs[4] + 0x14)
                                    port, family = struct.unpack("<HH", gdb.read(sock + 14, 4))
                                    result, = struct.unpack("<i", struct.pack("<I", regs[0]))
                                    print(f"Socket listen PID={pid} {comm} family={family} port={port} result={result}", flush=True)
                                gdb.breakpoint(pc, False)
                                gdb.ask("s")
                                gdb.breakpoint(pc, True)
                                continue
                            if pc == LOAD_MODULE:
                                pointer, length = struct.unpack("<II", gdb.read(regs[0], 8))
                                if 52 <= length <= 8 * 1024 * 1024:
                                    elf = memsave(pointer, length)
                                    if elf[:6] == b"\x7fELF\x01\x01":
                                        offset = struct.unpack_from("<I", elf, 32)[0]
                                        entsize, count, string_index = struct.unpack_from("<HHH", elf, 46)
                                        if entsize == 40 and offset + count * entsize <= length and string_index < count:
                                            names, _ = struct.unpack_from("<II", elf, offset + entsize * string_index + 16)
                                            for section in range(count):
                                                header = offset + entsize * section
                                                name_at = names + struct.unpack_from("<I", elf, header)[0]
                                                section_name = elf[name_at:elf.index(b"\0", name_at)]
                                                if section_name == b".gnu.linkonce.this_module":
                                                    info = struct.unpack_from("<I", elf, header + 16)[0] + 12
                                                    module = elf[info:elf.index(b"\0", info)].decode()
                                                    print(f"Captured guest module {module!r} ({length} bytes)", flush=True)
                                                    if module in ("vppu", "sccoef_calc", "vpu", "fyfb"):
                                                        (WORK / f"guest-{module}.ko").write_bytes(elf)
                                                    break
                                gdb.breakpoint(pc, False)
                                gdb.ask("s")
                                gdb.breakpoint(pc, True)
                                continue
                            if pc == MODULE_INIT_CALL:
                                module = gdb.string(regs[4] + 0xc)
                                gdb.breakpoint(pc, False)
                                if inspect_vppu and module == b"vppu":
                                    print(f"VPPU init pointer {regs[0]:#x}, struct module {regs[4]:#x}", flush=True)
                                    (WORK / "vppu-load-module-layout.bin").write_bytes(gdb.read(regs[4], 512))
                                gdb.ask("s")
                                gdb.breakpoint(pc, True)
                                continue
                            if pc == DO_EXIT:
                                pid, comm = gdb.task(regs[13])
                                if comm in ("tar", "ded", "master", "insmod", "hik_dsp", "netOpenProc", "hik_dsp_logo"):
                                    print(f"Guest exit PID={pid} comm={comm} status={regs[0] >> 8} signal={regs[0] & 0x7f}", flush=True)
                                gdb.breakpoint(pc, False)
                                gdb.ask("s")
                                gdb.breakpoint(pc, True)
                                continue
                            if register_mtd and pc == DRIVER_NAND_READY:
                                # The native probe has finished nand_scan_tail and stored its master MTD pointer.
                                master = regs[10]
                                geometry = gdb.read(master, 32)
                                assert struct.unpack_from("<Q", geometry, 8)[0] == 0x8000000
                                assert struct.unpack_from("<II", geometry, 16) == (0x20000, 2048)
                                parts = ((b"flash_sys0", 0x400000, 0x3400000),
                                         (b"flash_sys1", 0x3800000, 0x3400000),
                                         (b"data_config", 0x7000000, 0x1000000))
                                records = bytearray()
                                names = bytearray()
                                for label, offset, size in parts:
                                    pointer = PARTITION_STORAGE + 32 * len(parts) + len(names)
                                    records += struct.pack("<I4xQQII", pointer, size, offset, 0x400, 0)
                                    names += label + bytes(1)
                                gdb.write(PARTITION_STORAGE, records + names)
                                gdb.breakpoint(pc, False)
                                gdb.breakpoint(ADD_MTD_PARTITIONS, True)
                                gdb.set_regs({0: master, 1: PARTITION_STORAGE, 2: len(parts), 14: pc, 15: ADD_MTD_PARTITIONS})
                                assert gdb.regs()[15] == ADD_MTD_PARTITIONS
                                gdb.breakpoint(ADD_MTD_PARTITIONS, False)
                                gdb.breakpoint(0xc04034c4, True)
                                # Registration calls add_mtd_device three times. Ignore its stop during the nested call.
                                gdb.breakpoint(0xc0400078, False)
                                gdb.ask("c")
                                assert gdb.regs()[15] == 0xc04034c4
                                gdb.breakpoint(0xc04034c4, False)
                                gdb.breakpoint(pc, True)
                                gdb.ask("c")
                                assert gdb.regs()[15] == pc and gdb.regs()[0] == 0
                                gdb.breakpoint(pc, False)
                                gdb.set_regs(dict(enumerate(regs)))
                                print("QEMU-only: registered read-only MTD 0=flash_sys0, 1=flash_sys1, 2=data_config", flush=True)
                                continue
                            if pc == MOUNT_NAME_READY:
                                name_ptr = regs[0]
                                if name_ptr < 0xfffff001:
                                    print(f"UBIFS target {gdb.string(gdb.word(name_ptr))!r}", flush=True)
                                gdb.breakpoint(pc, False)
                                continue
                            if pc == EXEC_RESULT:
                                pid, comm = gdb.task(regs[13])
                                if pid in exec_results:
                                    result, = struct.unpack("<i", struct.pack("<I", regs[0]))
                                    print(f"Application exec result: PID={pid} path={exec_results.pop(pid)!r} result={result}", flush=True)
                                gdb.breakpoint(pc, False)
                                if exec_results:
                                    gdb.ask("s")
                                    gdb.breakpoint(pc, True)
                                continue
                            if pc not in MILESTONES:
                                print(f"Unexpected stop {stop}, PC={pc:#x}", flush=True)
                                break
                            comment = ""
                            if pc == 0xc01015e8:
                                comment = f" path={gdb.string(regs[0]).decode()} task={gdb.task(regs[13])}"
                            if pc == 0xc0107614:
                                pc_usr, cpsr_usr = struct.unpack("<II", gdb.read(regs[13] + 60, 8))
                                comment = f" task={gdb.task(regs[13])} user_pc={pc_usr:#x} saved_cpsr={cpsr_usr:#x}"
                            if pc == 0xc020cde8:
                                pid, comm = gdb.task(regs[13])
                                source, target, kind = map(gdb.string, regs[:3])
                                comment = f" task={pid}:{comm} source={source!r} target={target!r} type={kind!r}"
                                if register_mtd and kind == b"ubifs":
                                    gdb.set_regs({3: regs[3] | 1})
                                    comment += " (QEMU-only MS_RDONLY)"
                                if kind == b"ubifs":
                                    gdb.breakpoint(MOUNT_NAME_READY, True)
                                mounts[pid] = (source, kind)
                            if pc == 0xc020dce8:
                                pid, comm = gdb.task(regs[13])
                                result = struct.unpack("<i", struct.pack("<I", regs[0]))[0]
                                comment = f" task={pid}:{comm} source_and_type={mounts.pop(pid, None)} result={result}"
                                mount_calls += 1
                            if pc == 0xc01f280c:
                                task = gdb.task(regs[13])
                                path = gdb.string(gdb.word(regs[0]))
                                comment = f" task={task} path={path!r}"
                                if inspect_vppu and not module_probe_enabled and path.endswith(b"/loadfy10.sh"):
                                    gdb.breakpoint(MODULE_INIT_CALL, True)
                                    gdb.breakpoint(LOAD_MODULE, True)
                                    module_probe_enabled = True
                                if path == b"/home/start.sh" or path.startswith(b"/home/app/exec/"):
                                    if not exec_results:
                                        gdb.breakpoint(EXEC_RESULT, True)
                                    exec_results[task[0]] = path
                                exec_calls += 1
                            if pc == 0xc01ea0f0:
                                pid, comm = gdb.task(regs[13])
                                path = gdb.string(gdb.word(regs[6]), 256)
                                if path.startswith((b"/dev/mtd", b"/dev/ubi")) or (trace_app and (path.endswith(b".tar.lzma") or (comm == "insmod" and path.endswith(b".ko")))):
                                    value = struct.unpack("<i", struct.pack("<I", regs[0]))[0]
                                    result = value if -4095 <= value < 0 else 0
                                    print(f"Device open {path!r} task={pid}:{comm} result={result}", flush=True)
                                open_events += 1
                            if pc == 0xc0418330:
                                value = struct.unpack("<i", struct.pack("<I", regs[0]))[0]
                                number = gdb.word(regs[13] + 4)
                                result = value if -4095 <= value < 0 else 0
                                print(f"UBI lookup MTD {number}: result={result}", flush=True)
                                mtd_events += 1
                            seq_read = MILESTONES[pc] == "seq_read_copy"
                            if seq_read:
                                seq_reads += 1
                                data = gdb.read(regs[1], min(regs[2], 4096))
                                fields = [line.strip() for line in data.splitlines()
                                          if b"BOOTMODE" in line or b"BOOTPART" in line]
                                if fields:
                                    print(f"Runtime /proc/hkvs/ability boot fields: {fields!r}", flush=True)
                                    if bootmode_ubifs and not mode_set:
                                        show = gdb.word(gdb.word(regs[4] + 0x48) + 0xc)
                                        ability = gdb.word(regs[4] + 0x54)
                                        mode = ability + 0x1784
                                        expected_instruction = 0xe5930784  # ldr r0, [r3, #0x784]
                                        assert gdb.word(show + 0x898) == expected_instruction
                                        before = gdb.word(mode)
                                        if before != 4:
                                            assert before == 0
                                            gdb.write(mode, struct.pack("<I", 4))
                                            assert gdb.word(mode) == 4
                                            print(f"QEMU-only BOOTMODE field {mode:#x}: 0 -> 4 (ubifs)", flush=True)
                                        else:
                                            print(f"Native BOOTMODE field {mode:#x}: 4 (ubifs) before any override", flush=True)
                                        mode_set = True
                                    if inspect_ability and not ability_saved:
                                        show = gdb.word(gdb.word(regs[4] + 0x48) + 0xc)
                                        page = show & ~0xfff
                                        for address in range(page - 0x6000, page + 0x14000, 0x1000):
                                            try:
                                                block = b"".join(gdb.read(address + i, 512) for i in range(0, 4096, 512))
                                            except RuntimeError:
                                                continue
                                            (WORK / f"ability-page-{address:x}.bin").write_bytes(block)
                                        private = gdb.word(regs[4] + 0x54)
                                        if private:
                                            (WORK / "ability-private.bin").write_bytes(gdb.read(private, 512))
                                        print(f"Ability seq private {private:#x}", flush=True)
                                        print(f"Ability seq show callback {show:#x}, saved page {page:#x}", flush=True)
                                        ability_saved = True
                            elif pc not in (0xc01ea0f0, 0xc0418330):
                                print(f"Reached {MILESTONES[pc]} ({pc:#x}){comment}", flush=True)
                            gdb.breakpoint(pc, False)
                            if pc == 0xc0139cdc:
                                break
                            repeat = ((pc in (0xc020cde8, 0xc020dce8) and mount_calls < 24)
                                      or (pc == 0xc01f280c and exec_calls < 560)
                                      or (pc == 0xc01ea0f0 and open_events < 3500)
                                      or (pc == 0xc0418330 and mtd_events < 12)
                                      or (seq_read and seq_reads < 150))
                            if repeat:
                                gdb.ask("s")
                                gdb.breakpoint(pc, True)
                        qmp_command("stop")
                        registers = qmp_command("human-monitor-command", **{"command-line": "info registers"})
                        print("\n".join(registers.splitlines()[:8]), flush=True)

                        size, pointer = struct.unpack("<II", memsave(0xc0c0bc98, 8))
                        first, last = struct.unpack("<II", memsave(0xc0c49dc0, 8))
                        assert 0 < size <= 16 * 1024 * 1024 and first < size and last < size
                        dump = memsave(pointer, size)
                        if tasks:
                            qmp_command("pmemsave", val=0x80000000, size=0x28000000, filename=str(memory))
                            with memory.open("rb") as ram, mmap.mmap(ram.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                                def read_word(address):
                                    assert 0xc0000000 <= address < 0xe8000000
                                    return struct.unpack_from("<I", mapped, address - 0xc0000000)[0]

                                head = 0xc0c06680 + 0x1f4
                                node = read_word(head)
                                seen = set()
                                while node != head and node not in seen:
                                    seen.add(node)
                                    task = node - 0x1f4
                                    pid = read_word(task + 0x2cc)
                                    number = read_word(pid + 0x1c) if pid else 0
                                    name_start = task + 0x37c - 0xc0000000
                                    comm = mapped[name_start:name_start + 16].split(bytes(1), 1)[0]
                                    print(f"Guest task PID={number} comm={comm.decode(errors='replace')}", flush=True)
                                    node = read_word(node)
            finally:
                qemu.terminate()
                qemu.wait(timeout=5)

    output = []
    while first != last:
        timestamp, length, text_len, dict_len = struct.unpack_from("<QHHH", dump, first)
        if length == 0 and first > last:
            first = 0
            continue
        if not 20 + text_len + dict_len <= length <= size - first or length % 4:
            raise ValueError(f"Invalid printk record at {first:#x}")
        data = dump[first + 20:first + 20 + text_len]
        output.append(f"[{timestamp / 1e9:12.6f}] {data.decode('utf-8', errors='replace')}")
        first = (first + length) % size
    (OUTPUTS / f"VK608Q_QEMU_{name}_KERNEL.log").write_text("\n".join(output) + "\n")
    print(f"Captured {len(output)} kernel records", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    dtb_source = parser.add_mutually_exclusive_group()
    dtb_source.add_argument("--dtb", type=Path)
    dtb_source.add_argument("--virt-dtb", action="store_true", help="Adapt the stock DTB in guest RAM for QEMU virt.")
    parser.add_argument("--name", required=True)
    parser.add_argument("--seconds", type=float, default=14)
    parser.add_argument("--plugin", type=Path, default=WORK / "molchip-nand.dylib")
    parser.add_argument("--inspect-ability", action="store_true")
    parser.add_argument("--partition-dtb", type=Path)
    parser.add_argument("--bootmode-ubifs", action="store_true")
    parser.add_argument("--register-mtd", action="store_true")
    parser.add_argument("--tasks", action="store_true")
    parser.add_argument("--nand", type=Path, default=OUTPUTS / "VK608Q_QEMU_UBIFS_RECOVERED_128MiB.bin")
    parser.add_argument("--trace-app", action="store_true")
    parser.add_argument("--inspect-vppu", action="store_true")
    parser.add_argument("--web-probe", type=Path)
    parser.add_argument("--trace-net", action="store_true")
    args = parser.parse_args()
    if args.nand.stat().st_size != 128 * 1024 * 1024:
        parser.error("expected 128 MiB NAND data image")
    if args.web_probe and not (args.dtb or args.virt_dtb):
        parser.error("--web-probe requires --dtb or --virt-dtb")
    capture(args.dtb, args.name, args.seconds, args.plugin, args.inspect_ability,
            args.partition_dtb, args.bootmode_ubifs, args.register_mtd, args.tasks,
            args.nand, args.trace_app, args.inspect_vppu, args.web_probe, args.trace_net,
            args.virt_dtb)
