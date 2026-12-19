# Copyright (C) Microsoft Corporation. All rights reserved.
"""Shared cross-build and newc archive support for the two Linux init programs."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import time
from functools import partial
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TARGET = "x86_64-unknown-linux-musl"


def argument_parser(description: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=REPO_ROOT / "build" / "portable",
        help="Portable build root (default: build/portable)",
    )
    return parser


def read_manifest(build_dir: Path) -> dict:
    manifest_path = build_dir / "cache" / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Missing {manifest_path}; run tools/portable/fetch_assets.py first."
        )
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def find_llvm_tool(name: str, *, portable: bool = False) -> Path:
    # Only the portable guest also searches versioned Linux installations.
    packages = ("llvm@21", "lld@21", "llvm", "lld", "llvm@22", "lld@22")
    versions = (21, 20, 19, 18) if portable else ()
    directories = [Path("/opt/homebrew/opt") / pkg / "bin" for pkg in packages]
    directories.extend(Path(f"/usr/lib/llvm-{v}/bin") for v in versions)
    for directory in directories:
        tool = directory / name
        if tool.is_file():
            return tool
    for candidate in [name] + [f"{name}-{v}" for v in versions]:
        found = shutil.which(candidate)
        if found:
            return Path(found)
    raise FileNotFoundError(f"Required LLVM tool not found: {name}")


def sdk_compile_flags(sdk: Path, *extra_flags: str) -> list[str]:
    return [
        f"--gcc-toolchain={sdk}",
        *extra_flags,
        f"-B{sdk}",
        "-isysroot", str(sdk),
        "-isystem", str(sdk / "include" / "c++" / "v1"),
        "-isystem", str(sdk / "include"),
    ]


def compile_object(compiler: Path, flags: list[str], src: Path, obj: Path) -> None:
    cmd = [str(compiler), *flags, "-c", str(src), "-o", str(obj)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode:
        raise RuntimeError(
            f"Compile failed for {src}:\nCMD: {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}"
        )


def write_cpio_newc_initrd(init_bin: Path, out_img: Path) -> None:
    buf = bytearray()

    def append_entry(name: bytes, data: bytes, mode: int, mtime: int) -> None:
        # newc stores ino, mode, uid, gid, nlink, mtime, size, dev and rdev pairs, namesize and check.
        fields = (1, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(name), 0)
        header = "070701" + "".join(f"{n:08X}" for n in fields)
        assert len(header) == 110
        buf.extend(header.encode("ascii"))
        for part in (name, data):
            buf.extend(part)
            buf.extend(b"\0" * (-len(buf) % 4))

    append_entry(b"init\0", init_bin.read_bytes(), 0o100755, int(time.time()))
    append_entry(b"TRAILER!!!\0", b"", 0, 0)
    out_img.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_img.with_suffix(out_img.suffix + ".tmp")
    tmp.write_bytes(buf)
    tmp.replace(out_img)


def verify_cpio_newc(img_path: Path, expected_init_size: int) -> list[dict]:
    raw = img_path.read_bytes()
    off = 0
    entries = []
    while off < len(raw):
        if off + 110 > len(raw):
            raise ValueError(f"Truncated CPIO header at offset {off}")
        hdr = raw[off : off + 110].decode("ascii")
        if hdr[:6] != "070701":
            raise ValueError(f"Invalid CPIO magic at {off}: {hdr[:6]!r}")
        mode = int(hdr[14:22], 16)
        uid = int(hdr[22:30], 16)
        gid = int(hdr[30:38], 16)
        filesize = int(hdr[54:62], 16)
        namesize = int(hdr[94:102], 16)
        off += 110

        name_raw = raw[off : off + namesize]
        if not name_raw.endswith(b"\0"):
            raise ValueError("CPIO entry name missing NUL terminator")
        name = name_raw[:-1].decode("utf-8")
        off = (off + namesize + 3) & ~3
        if name == "TRAILER!!!":
            break

        file_data = raw[off : off + filesize]
        if len(file_data) != filesize:
            raise ValueError(f"Truncated CPIO data for {name}")
        off = (off + filesize + 3) & ~3
        entries.append(
            {
                "name": name,
                "mode": oct(mode),
                "uid": uid,
                "gid": gid,
                "size": filesize,
                "sha256": hashlib.sha256(file_data).hexdigest(),
            }
        )
    else:
        raise ValueError("CPIO archive missing TRAILER!!!")

    if len(entries) != 1 or entries[0]["name"] != "init":
        raise ValueError(f"Unexpected CPIO entries: {entries}")
    entry = entries[0]
    if entry["mode"] != oct(0o100755) or entry["uid"] != 0 or entry["gid"] != 0:
        raise ValueError(f"Unexpected init metadata: {entry}")
    if entry["size"] != expected_init_size:
        raise ValueError(f"CPIO init size mismatch: {entry['size']} != {expected_init_size}")
    return entries


def verify_static_x86_64_elf(init_path: Path, readelf: Path, binary_name: str = "init") -> str:
    out = subprocess.run(
        [str(readelf), "-h", "-l", str(init_path)],
        check=True, capture_output=True, text=True,
    ).stdout
    if "ELF64" not in out or "Advanced Micro Devices X86-64" not in out:
        raise RuntimeError(f"Not an x86_64 ELF64 binary:\n{out}")
    if "INTERP" in out or "DYNAMIC" in out:
        raise RuntimeError(f"{binary_name} binary is NOT statically linked (found INTERP/DYNAMIC):\n{out}")
    return out


class Builder:
    """LLVM tools and output paths for one init binary."""

    def __init__(self, build_dir: Path, *, portable: bool = False):
        name = "portable_init" if portable else "init"
        self.work_dir = build_dir / f"{name}_build"
        self.binary = self.work_dir / name
        self.debug = self.work_dir / f"{name}.debug"
        self.portable = portable
        self.pad = " " if portable else ""

        find = partial(find_llvm_tool, portable=portable)
        if not portable:
            self.clang = find("clang")
        self.clangxx = find("clang++")
        if not portable:
            self.llvm_ar = find("llvm-ar")
        self.strip = find("llvm-strip")
        self.readelf = find("llvm-readelf")
        self.lld = find("ld.lld")

    def prepare(self, clean: bool, *, subdir: str = "") -> Path:
        if clean and self.work_dir.exists():
            shutil.rmtree(self.work_dir)
        directory = self.work_dir / subdir
        directory.mkdir(parents=True, exist_ok=True)
        return directory

    def link(
        self, sdk: Path, objects: list[Path], flags: list[str], libraries: tuple[str, ...] = ()
    ) -> None:
        lib = sdk / "lib"
        cmd = [
            str(self.clangxx),
            "-o", str(self.debug),
            str(lib / "crti.o"),
            str(lib / "crt1.o"),
            *map(str, objects),
            str(lib / "crtn.o"),
            "-target", TARGET,
            f"--gcc-toolchain={sdk}",
            f"-B{sdk}",
            "-isysroot", str(sdk),
            "-nostartfiles",
            "--no-standard-libraries",
            f"-fuse-ld={self.lld}",
            f"-L{lib}",
            f"-L{lib / 'linux'}",
            *flags,
            "-Wl,--start-group",
            *libraries,
            "-lc++",
            "-lc++abi",
            "-lunwind",
            "-l:libc.a",
            "-lclang_rt.builtins-x86_64",
            "-Wl,--end-group",
        ]
        print(f"[link] {self.pad}Linking {self.debug.name} via {self.lld.name}...")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode:
            raise RuntimeError(f"Link failed:\n{proc.stdout}\n{proc.stderr}")
        subprocess.run([str(self.strip), str(self.debug), "-o", str(self.binary)], check=True)

    def pack(self, out_img: Path) -> None:
        size = self.binary.stat().st_size
        init_sha = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        print(
            f"[elf]  {self.pad}{self.binary} ({size:,} bytes stripped; "
            f"{self.debug.stat().st_size:,} bytes debug; sha256={init_sha[:16]}...)"
        )
        verify_static_x86_64_elf(self.binary, self.readelf, self.binary.name)
        detail = ", no INTERP/DYNAMIC" if self.portable else ""
        print(f"[elf]  {self.pad}llvm-readelf verification PASSED (ELF64 x86_64 static executable{detail})")

        write_cpio_newc_initrd(self.binary, out_img)
        entries = verify_cpio_newc(out_img, size)
        img_sha = hashlib.sha256(out_img.read_bytes()).hexdigest()
        print(
            f"[cpio] {self.pad}{out_img} ({out_img.stat().st_size:,} bytes, sha256={img_sha[:16]}...) "
            f"verified: {entries[0]}"
        )
