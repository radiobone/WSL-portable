#!/usr/bin/env python3
"""Cross-compile the portable guest and pack its static ELF as /init in initrd-portable.img."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    import initrd
else:
    from . import initrd


def main() -> int:
    parser = initrd.argument_parser(
        "Cross-compile src/portable/guest/portable_init.cpp and pack initrd-portable.img"
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Output initrd path (default: <build-dir>/assets/initrd-portable.img)",
    )
    parser.add_argument("--clean", action="store_true", help="Force full recompile")
    args = parser.parse_args()

    build_dir: Path = args.build_dir
    linuxsdk = Path(initrd.read_manifest(build_dir)["paths"]["linuxsdk_x86_64"])
    builder = initrd.Builder(build_dir, portable=True)
    portable = initrd.REPO_ROOT / "src" / "portable"
    src = portable / "guest" / "portable_init.cpp"
    if not src.is_file():
        raise FileNotFoundError(f"Guest init source not found: {src}")

    builder.prepare(args.clean)
    binary = builder.binary
    obj = binary.with_suffix(".o")
    deps = [src, portable / "common" / "WslProtocolTypes.h", portable / "vm" / "BridgeProtocol.h"]
    latest_dep_mtime = max(p.stat().st_mtime for p in deps if p.is_file())
    need_compile = args.clean or not obj.is_file() or obj.stat().st_mtime < latest_dep_mtime

    if need_compile:
        flags = [
            "-target", initrd.TARGET,
            *initrd.sdk_compile_flags(linuxsdk),
            "-I", str(portable / "common"),
            "-I", str(portable / "vm"),
            "--no-standard-libraries",
            "-std=c++20",
            "-O2",
            "-DNDEBUG",
            "-D_GNU_SOURCE=1",
            "-D_POSIX_C_SOURCE=200809L",
            "-D_LARGEFILE64_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-ffunction-sections",
            "-fdata-sections",
        ]
        print(f"[build] Compiling {src.relative_to(initrd.REPO_ROOT)} with {builder.clangxx.name}...")
        initrd.compile_object(builder.clangxx, flags, src, obj)
    else:
        print(f"[build] {obj.name} is up to date")

    if need_compile or not binary.is_file() or binary.stat().st_mtime < obj.stat().st_mtime:
        builder.link(linuxsdk, [obj], ["-static", "-Wl,--gc-sections"])
    builder.pack(args.out or build_dir / "assets" / "initrd-portable.img")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
