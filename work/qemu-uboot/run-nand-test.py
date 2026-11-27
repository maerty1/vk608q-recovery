import argparse
from pathlib import Path
import struct
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description="Boot a VK608Q U-Boot copy with read-only NAND emulation.")
    parser.add_argument("--seconds", type=float, help="Host time limit for QEMU.")
    parser.add_argument("--trace", action="store_true", help="Record translated ARM instructions.")
    parser.add_argument("--vppu", action="store_true", help="Boot Linux with the VPPU model and check HTTP.")
    parser.add_argument("--boot-prefix", type=Path, help="Override the path to the recovered 4 MiB prefix.")
    parser.add_argument("--nand", type=Path, help="Override the path to the recovered 128 MiB NAND image.")
    args = parser.parse_args()
    if args.trace and args.vppu:
        parser.error("--trace is for the U-Boot test. --vppu records a Linux trace automatically.")
    directory = Path(__file__).resolve().parent
    outputs = directory.parent.parent / "outputs"
    prefix = args.boot_prefix or outputs / "VK608Q_BOOT_RECOVERED_4MiB.bin"
    recovered = prefix.read_bytes()
    if len(recovered) != 4 * 1024 * 1024 or recovered[0x20000:0x20004] != b"PERF":
        raise ValueError("Expected the recovered 4 MiB VK608Q boot prefix")
    stage = directory / "uboot-stage.bin"
    stage.write_bytes(recovered[0x20100:0x99da8])
    entry, = struct.unpack_from("<I", recovered, 0x20004)
    default_image = "VK608Q_QEMU_APP_INDEX_RECOVERED_128MiB.bin" if args.vppu else "VK608Q_RAW_NAND_RECOVERED_128MiB.bin"
    nand = (args.nand or outputs / default_image).resolve()
    if nand.stat().st_size != 128 * 1024 * 1024:
        raise ValueError("Expected a 128 MiB NAND image without OOB")

    include = Path(subprocess.check_output(["brew", "--prefix", "qemu"], text=True).strip()) / "include"
    glib = subprocess.check_output(["pkg-config", "--cflags", "--libs", "glib-2.0"], text=True).split()
    plugin = directory / ("molchip-vppu.dylib" if args.vppu else "molchip-nand.dylib")
    source = directory / ("molchip-linux.c" if args.vppu else "molchip-nand.c")
    defines = ["-DQEMU_MODEL_VPPU"] if args.vppu else []
    subprocess.run([
        "clang", "-Wall", "-Wextra", "-O2", "-dynamiclib", "-undefined", "dynamic_lookup",
        *defines, "-I", str(include), str(source), *glib, "-lz", "-o", str(plugin),
    ], check=True)

    if args.vppu:
        outputs.mkdir(exist_ok=True)
        subprocess.run([sys.executable, str(directory / "build_web_probe.py")], check=True)
        trace = directory / "vppu-trial.trace"
        with trace.open("w") as log:
            subprocess.run([
                sys.executable, str(directory / "trace-init.py"), "--name", "VPPU", "--virt-dtb",
                "--plugin", str(plugin), "--nand", str(nand), "--trace-net", "--tasks",
                "--web-probe", str(directory / "vk-web-probe.cpio"),
                "--seconds", str(110 if args.seconds is None else args.seconds),
            ], stdout=log, check=True)
        print(f"VPPU trace: {trace}")
        return

    uart = directory / "nand-trial.uart"
    command = [
        "qemu-system-arm", "-accel", "tcg,thread=single", "-M", "virt",
        "-cpu", "cortex-a7", "-m", "2G", "-display", "none", "-monitor", "none",
        "-nic", "none", "-serial", "null",
        "-device", f"loader,file={stage},addr={entry:#x},force-raw=on,cpu-num=0",
        "-plugin", f"{plugin},nand={nand},uart={uart}",
    ]
    if args.trace:
        command.extend(("-d", "in_asm,guest_errors", "-D", str(directory / "nand-trial.trace")))
    with (directory / "nand-trial.log").open("wb") as stderr:
        with subprocess.Popen(command, stderr=stderr) as process:
            try:
                status = process.wait(timeout=12 if args.seconds is None else args.seconds)
            except subprocess.TimeoutExpired:
                process.terminate()
                status = process.wait(timeout=5)
            if status:
                raise SystemExit(status)


if __name__ == "__main__":
    main()
