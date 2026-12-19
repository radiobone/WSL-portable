#!/usr/bin/env python3
"""Cross-compile upstream src/linux/init to static x86_64-unknown-linux-musl ELF
and pack uncompressed CPIO newc initrd.img on macOS.

Mirrors CMakeLists.txt + cmake/FindLINUXBUILD.cmake + tools/create-initrd.ps1.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    import initrd
else:
    from . import initrd


def parse_cmake_sources(cmake_path: Path) -> list[Path]:
    text = cmake_path.read_text(encoding="utf-8")
    m = re.search(r"set\s*\(\s*SOURCES\s+([^)]+)\)", text)
    if not m:
        raise RuntimeError(f"Could not parse set(SOURCES ...) in {cmake_path}")
    result: list[Path] = []
    for item in m.group(1).split():
        item = item.strip('"')
        if not item or item.startswith("#"):
            continue
        item = item.replace("${CMAKE_CURRENT_LIST_DIR}/", "")
        src = (cmake_path.parent / item).resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Source file listed in {cmake_path} not found: {src}")
        result.append(src)
    return result


def main() -> int:
    parser = initrd.argument_parser("Cross-compile upstream src/linux/init and pack initrd.img")
    parser.add_argument(
        "--version",
        default="2.7.0.0",
        help="WSL_PACKAGE_VERSION string (default: 2.7.0.0)",
    )
    parser.add_argument("--clean", action="store_true", help="Force full recompile")
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(2, os.cpu_count() or 4),
        help="Parallel compile jobs",
    )
    args = parser.parse_args()

    build_dir: Path = args.build_dir
    manifest = initrd.read_manifest(build_dir)
    gen_dir = build_dir / "generated"
    loc_header = gen_dir / "Localization.h"
    if not loc_header.is_file():
        generator = initrd.REPO_ROOT / "tools" / "portable" / "gen_localization.py"
        subprocess.run([sys.executable, str(generator), "--out", str(loc_header)], check=True)

    builder = initrd.Builder(build_dir)
    paths = manifest["paths"]
    linuxsdk = Path(paths["linuxsdk_x86_64"])
    wsldeps = Path(paths["wsldeps_native"]) / "include"
    gsl_inc = Path(paths["gsl_include"])
    json_inc = Path(paths["nlohmann_json_include"])

    ver_parts = args.version.split(".")
    if len(ver_parts) != 4:
        raise ValueError(f"Expected 4-part version string, got {args.version}")
    ver_major, ver_minor, ver_rev, _ = ver_parts

    linux = initrd.REPO_ROOT / "src" / "linux"
    shared = initrd.REPO_ROOT / "src" / "shared"
    common_flags = [
        *initrd.sdk_compile_flags(linuxsdk, "-fpic"),
        "-isystem", str(gsl_inc),
        "-isystem", str(wsldeps / "lxcore"),
        "-isystem", str(wsldeps / "schemas"),
        "-I", str(linux / "inc"),
        "-I", str(linux / "mountutil"),
        "-I", str(linux / "plan9"),
        "-I", str(shared / "configfile"),
        "-I", str(shared / "inc"),
        "-I", str(json_inc),
        "-I", str(gen_dir),
        "--no-standard-libraries",
        "-Wall",
        "-Wpointer-arith",
        "-D_POSIX_C_SOURCE=200809L",
        "-Dswprintf_s=swprintf",
        "-fms-extensions",
        "-target", initrd.TARGET,
        "-D_GNU_SOURCE=1",
        "-D_LARGEFILE64_SOURCE",
        f'-DWSL_PACKAGE_VERSION="{args.version}"',
        f"-DWSL_PACKAGE_VERSION_MAJOR={ver_major}",
        f"-DWSL_PACKAGE_VERSION_MINOR={ver_minor}",
        f"-DWSL_PACKAGE_VERSION_REVISION={ver_rev}",
        "-D_AMD64_",
        "-g",
        "-O2",
        "-DNDEBUG",
    ]

    lib_root = builder.prepare(args.clean, subdir="lib")
    obj_root = builder.work_dir / "obj"

    targets = {
        shared / "configfile": [],
        linux / "mountutil": [],
        linux / "netlinkutil": ["-I", str(linux / "init")],
        linux / "plan9": [],
        linux / "init": ["-I", str(linux / "netlinkutil")],
    }
    jobs = []
    target_objs: dict[str, list[Path]] = {}
    for target, extra_flags in targets.items():
        target_objs[target.name] = []
        for src in parse_cmake_sources(target / "CMakeLists.txt"):
            obj = obj_root / target.name / f"{src.name}.o"
            target_objs[target.name].append(obj)
            jobs.append((src, obj, extra_flags))

    def compile_one(src: Path, obj: Path, extra_flags: list[str]) -> bool:
        if not args.clean and obj.is_file() and obj.stat().st_mtime >= src.stat().st_mtime:
            return False
        obj.parent.mkdir(parents=True, exist_ok=True)
        if src.suffix == ".c":
            compiler, standard = builder.clang, "-std=c99"
        else:
            compiler, standard = builder.clangxx, "-std=c++20"
        initrd.compile_object(compiler, [*common_flags, standard, *extra_flags], src, obj)
        return True

    print(
        f"[build] Compiling {len(jobs)} Linux translation units with {builder.clangxx.name} "
        f"({args.jobs} jobs)..."
    )
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(compile_one, *job) for job in jobs]
        compiled = sum(f.result() for f in as_completed(futures))
    print(f"[build] Compiled {compiled}/{len(jobs)} object files")

    init_objects = target_objs.pop("init")
    for lib_name, objects in target_objs.items():
        ar_out = lib_root / f"lib{lib_name}.a"
        subprocess.run([str(builder.llvm_ar), "crus", str(ar_out), *map(str, objects)], check=True)

    builder.link(
        linuxsdk, init_objects, [f"-L{lib_root}", "-static"],
        libraries=("-lnetlinkutil", "-lplan9", "-lmountutil", "-lconfigfile"),
    )
    builder.pack(build_dir / "assets" / "initrd.img")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
