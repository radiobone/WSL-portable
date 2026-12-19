#!/usr/bin/env python3
"""One-command orchestrator for building, testing, and packing wsl-portable.exe."""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    from portable_common import contains_input
else:
    from .portable_common import contains_input

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parents[1]
PORTABLE = REPO / "src" / "portable"
INCLUDES = [f"-I{PORTABLE / d}" for d in (".", "common", "payload", "third_party", "third_party/nlohmann", "third_party/zstd")]
# These sources belong only to the Windows executable, not the host test library.
WINDOWS_ONLY = {"main.cpp", "Elevation.cpp", "HcsApi.cpp", "HvSocket.cpp", "NatNetworking.cpp", "PortableVm.cpp"}

WIN32_LINK_LIBS = [
    "-lws2_32",
    "-lole32",
    "-loleaut32",
    "-ladvapi32",
    "-lshell32",
    "-luser32",
    "-lbcrypt",
    "-liphlpapi",
    "-luserenv",
    "-lntdll",
    "-luuid",
]

# Inbox Windows 10/11 OS DLLs allowed in PE import table (lowercased).
ALLOWED_WINDOWS_DLLS = {
    "kernel32.dll",
    "ntdll.dll",
    "ws2_32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "advapi32.dll",
    "shell32.dll",
    "user32.dll",
    "bcrypt.dll",
    "iphlpapi.dll",
    "userenv.dll",
    "rpcrt4.dll",
    "secur32.dll",
    "crypt32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "msvcrt.dll",
    "combase.dll",
    "netapi32.dll",
    "mswsock.dll",
    "bcryptprimitives.dll",
}


def is_allowed_windows_dll(name: str) -> bool:
    low = name.lower()
    return low in ALLOWED_WINDOWS_DLLS or (
        low.startswith(("api-ms-win-crt-", "api-ms-win-core-")) and low.endswith(".dll")
    )


def find_tool(name: str, extra_dirs: list[Path] | None = None) -> str:
    for d in extra_dirs or []:
        cand = d / name
        if cand.is_file():
            return str(cand)
    found = shutil.which(name)
    if found:
        return found
    raise FileNotFoundError(f"Required tool not found: {name}")


def find_llvm_readobj() -> str:
    return find_tool(
        "llvm-readobj",
        [
            Path("/opt/homebrew/opt/llvm@21/bin"),
            Path("/opt/homebrew/opt/llvm/bin"),
            Path("/opt/homebrew/opt/llvm@22/bin"),
            Path("/usr/bin"),
        ],
    )


def run_step(cmd: list[str | Path], cwd: Path | None = None, desc: str | None = None) -> None:
    if desc:
        print(f"==> {desc}")
    proc = subprocess.run(cmd, cwd=cwd, check=False)
    if proc.returncode:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(map(str, cmd))}")


def run_tool(script: str, desc: str, *args: str | Path) -> None:
    run_step([sys.executable, TOOLS / script, *args], desc=desc)


def build_assets(args: argparse.Namespace) -> None:
    build = ["--build-dir", args.build_dir]
    if not args.skip_assets:
        run_tool("fetch_assets.py", "Fetching & verifying WSL portable assets", *build)
        run_tool(
            "gen_localization.py", "Generating Localization.h",
            "--out", args.build_dir / "generated" / "Localization.h",
        )
        clean = ["--clean"] if args.clean else []
        run_tool("build_initrd.py", "Compiling & packing initrd.img", *build, *clean, "--jobs", str(args.jobs))
        if (TOOLS / "build_portable_initrd.py").is_file():
            run_tool("build_portable_initrd.py", "Compiling & packing initrd-portable.img", *build, *clean)
        elif not args.no_qemu:
            print("[warn] tools/portable/build_portable_initrd.py not found; skipping initrd-portable.img")
        run_tool("build_alpine_vhdx.py", "Building & verifying Alpine Linux ext4.vhdx", *build)

    if not args.no_qemu and (not args.skip_assets or args.qemu_dir):
        local = ["--qemu-dir", args.qemu_dir] if args.qemu_dir else []
        run_tool(
            "fetch_qemu.py", "Staging & verifying zero-admin Windows QEMU runtime",
            *build, "--level", str(args.level), *local,
        )


def compile_objects(
    obj_dir: Path, cc: list[str], cxx: list[str], jobs: int, *, host_tests: bool = False
) -> list[Path]:
    """Compile the portable sources for either Zig/Windows or native Clang tests."""
    sources = []
    shared_mtime = Path(__file__).stat().st_mtime_ns
    for subdir in ("common", "payload", "third_party", "vm", "session", "cli"):
        for src in (PORTABLE / subdir).rglob("*"):
            if src.suffix in (".h", ".hpp"):
                shared_mtime = max(shared_mtime, src.stat().st_mtime_ns)
            elif src.suffix in (".c", ".cpp") and not (host_tests and src.name in WINDOWS_ONLY):
                sources.append(src)

    obj_dir.mkdir(parents=True, exist_ok=True)
    # A shared header or build flag change invalidates every object in a direct build.
    objects = [obj_dir / (src.relative_to(PORTABLE).as_posix().replace("/", "_") + ".o") for src in sources]
    pending = [
        (src, obj) for src, obj in zip(sources, objects)
        if not obj.exists() or obj.stat().st_mtime_ns < max(shared_mtime, src.stat().st_mtime_ns)
    ]

    def compile_one(pair: tuple[Path, Path]) -> None:
        src, obj = pair
        if src.suffix == ".c":
            compiler = [*cc, "-std=c11", "-DZSTD_DISABLE_ASM=1"]
        else:
            compiler = [*cxx, "-std=c++20", "-Wall", "-Wextra"]
        run_step([*compiler, *INCLUDES, "-c", src, "-o", obj])

    target = "host" if host_tests else "Windows"
    print(f"==> Compiling {len(pending)}/{len(objects)} {target} object files ({jobs} jobs)")
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        list(pool.map(compile_one, pending))
    return sorted(objects)


def run_host_tests(build_dir: Path, jobs: int) -> None:
    assets = (build_dir / "assets").resolve().as_posix()
    cmake = shutil.which("cmake")
    ctest = shutil.which("ctest")
    if cmake and ctest:
        build = build_dir / "host_cmake"
        generator = ["-G", "Ninja"] if shutil.which("ninja") else []
        run_step(
            [cmake, "-S", PORTABLE, "-B", build, "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
             "-DWSL_PORTABLE_BUILD_TESTS=ON", f"-DWSL_PORTABLE_ASSETS_DIR={assets}", *generator],
            desc="Configuring host unit tests via CMake",
        )
        run_step(
            [cmake, "--build", build, "--config", "RelWithDebInfo", "--parallel", str(jobs)],
            desc="Building host unit tests via CMake",
        )
        run_step(
            [ctest, "--test-dir", build, "-C", "RelWithDebInfo", "--output-on-failure"],
            desc="Running CTest host unit tests",
        )
        return

    # Support macOS and Linux hosts without CMake or CTest.
    tests = sorted((PORTABLE / "tests").glob("test_*.cpp"))
    if not tests:
        print("[test] No test_*.cpp files found under src/portable/tests/; skipping.")
        return

    dirs = [Path("/usr/bin"), Path("/opt/homebrew/opt/llvm@21/bin")]
    flags = ["-O2", "-g"]
    if sys.platform == "darwin":
        sdk = subprocess.run(["xcrun", "--show-sdk-path"], capture_output=True, text=True, check=False)
        if sdk.returncode == 0 and sdk.stdout.strip():
            flags.extend(["-isysroot", sdk.stdout.strip()])
    else:
        flags.append("-pthread")

    cc = [find_tool("clang", dirs), *flags]
    cxx = [find_tool("clang++", dirs), *flags]
    build = build_dir / "host_tests"
    objects = compile_objects(build / "obj", cc, cxx, jobs, host_tests=True)
    for test in tests:
        exe = build / test.stem
        run_step(
            [*cxx, "-std=c++20", "-Wall", "-Wextra", *INCLUDES,
             f'-DWSL_PORTABLE_REPO_ROOT="{REPO.as_posix()}"', f'-DWSL_PORTABLE_ASSETS_DIR="{assets}"',
             test, *objects, "-o", exe],
            desc=f"Compiling host unit test {test.name}",
        )
        run_step([exe], desc=f"Running {test.name}")
    print(f"[test] Completed {len(tests)} host test suite(s) without failures")


def verify_pe_binary(exe_path: Path, expect_resources: bool = False) -> None:
    readobj = find_llvm_readobj()
    out = subprocess.check_output([readobj, "--file-headers", "--coff-imports", exe_path], text=True)
    if "Format: COFF-x86-64" not in out or "IMAGE_FILE_MACHINE_AMD64" not in out:
        raise RuntimeError(f"Not an x86_64 PE32+ executable:\n{out[:600]}")
    if "IMAGE_SUBSYSTEM_WINDOWS_CUI" not in out:
        raise RuntimeError(f"Expected console subsystem (WINDOWS_CUI):\n{out[:600]}")

    imported_dlls = sorted(set(re.findall(r"^\s*Name:\s+(\S+\.dll)\s*$", out, re.MULTILINE | re.IGNORECASE)))
    disallowed = [dll for dll in imported_dlls if not is_allowed_windows_dll(dll)]
    if disallowed:
        raise RuntimeError(
            f"Disallowed non-inbox DLL imports in {exe_path}: {disallowed}\n"
            f"All imports: {imported_dlls}"
        )

    print(
        f"[pe]   {exe_path.name} ({exe_path.stat().st_size:,} B): "
        f"PE32+ x86_64 CUI OK; imports ({len(imported_dlls)}): {', '.join(imported_dlls)}"
    )

    if expect_resources:
        resources = subprocess.check_output([readobj, "--coff-resources", exe_path], text=True)
        types = set(re.findall(r"^\s*Type:\s+(\w+)", resources, re.MULTILINE))
        missing = {"ICON", "GROUP_ICON", "VERSIONINFO", "MANIFEST"} - types
        if missing:
            raise RuntimeError(f"Missing Win32 resources in {exe_path}: {', '.join(sorted(missing))}")
        print(f"[pe]   Embedded Win32 resources verified in {exe_path.name}")


def compile_windows_exe(build_dir: Path, unpacked_out: Path, jobs: int) -> None:
    zig = find_tool("zig", [Path("/opt/homebrew/bin"), Path("/usr/local/bin")])
    flags = ["-target", "x86_64-windows-gnu", "-O2"]
    cc = [zig, "cc", *flags]
    cxx = [zig, "c++", *flags]
    defines = ["-DUNICODE", "-D_UNICODE", "-DWIN32_LEAN_AND_MEAN", "-DNOMINMAX"]
    obj_dir = build_dir / "obj" / "win64"
    objects = compile_objects(obj_dir, cc, [*cxx, *defines], jobs)

    rc = PORTABLE / "resources" / "wsl-portable.rc"
    resource = (obj_dir / "resources" / rc.with_suffix(".res").name).resolve()
    resource.parent.mkdir(parents=True, exist_ok=True)
    run_step(
        [zig, "rc", "/I", REPO, "/I", rc.parent, "/fo", resource, rc.name],
        cwd=rc.parent, desc=f"Compiling Windows resource {rc.name}",
    )
    run_step(
        [*cxx, "-s", "-static", *objects, resource, *WIN32_LINK_LIBS, "-o", unpacked_out],
        desc=f"Linking {unpacked_out.name}",
    )
    verify_pe_binary(unpacked_out, expect_resources=True)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build, test, and pack wsl-portable.exe (x86_64 PE32+)"
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=REPO / "build" / "portable",
        help="Portable build root (default: build/portable)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output packed executable path (default: <build-dir>/wsl-portable.exe)",
    )
    parser.add_argument(
        "--assets-only",
        action="store_true",
        help="Only fetch & build kernel, initrds, alpine-ext4.vhdx, and QEMU runtime",
    )
    parser.add_argument(
        "--skip-assets",
        action="store_true",
        help="Skip fetching/building assets (reuse build/portable/assets/*)",
    )
    parser.add_argument(
        "--qemu-dir",
        type=Path,
        default=None,
        help="Import prebuilt slim/static Windows QEMU directory instead of downloading MSYS2",
    )
    parser.add_argument(
        "--no-qemu",
        action="store_true",
        help="Opt out of bundling zero-admin Windows QEMU runtime (HCS-only package)",
    )
    parser.add_argument(
        "--test",
        action="store_true",
        help="Build & run host-native unit tests under src/portable/tests/",
    )
    parser.add_argument(
        "--test-only",
        action="store_true",
        help="Only run host-native unit tests (skip asset builds and Windows .exe compile)",
    )
    parser.add_argument(
        "--pack",
        action="store_true",
        help="Pack PE overlay into final executable (default when compiling .exe)",
    )
    parser.add_argument(
        "--no-pack",
        action="store_true",
        help="Skip PE overlay packing (leave unpacked base .exe only)",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Clean intermediate object/test outputs (keeps download cache)",
    )
    parser.add_argument(
        "--clean-all",
        action="store_true",
        help="Clean entire build/portable directory including cached downloads",
    )
    parser.add_argument(
        "--level",
        type=int,
        default=9,
        help="zstd compression level for overlay packing (default: 9)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=max(2, os.cpu_count() or 4),
        help="Parallel compile jobs",
    )
    args = parser.parse_args()

    if args.pack and args.no_pack:
        parser.error("--pack and --no-pack are mutually exclusive")
    if args.qemu_dir and args.no_qemu:
        parser.error("--qemu-dir and --no-qemu are mutually exclusive")

    build_dir: Path = args.build_dir
    out_exe: Path = args.out or (build_dir / "wsl-portable.exe")
    unpacked_exe = build_dir / "wsl-portable-unpacked.exe"

    if args.clean or args.clean_all:
        intermediates = ("obj", "host_tests", "host_cmake", "init_build", "portable_init_build", "alpine_build")
        targets = [build_dir] if args.clean_all else [build_dir / sub for sub in intermediates]
        if args.qemu_dir and any(contains_input(path, args.qemu_dir) for path in targets):
            parser.error("Cleaning would remove the supplied --qemu-dir. Use a separate source directory.")
        for path in targets:
            if path.exists():
                print(f"==> Cleaning {path}")
                shutil.rmtree(path)

    if not args.test_only:
        build_assets(args)
    if args.test or args.test_only:
        run_host_tests(build_dir, args.jobs)

    if args.assets_only or args.test_only:
        print("[done] Complete.")
        return 0

    compile_windows_exe(build_dir, unpacked_exe, args.jobs)
    if args.no_pack:
        print(f"[done] Ready (unpacked): {unpacked_exe} ({unpacked_exe.stat().st_size:,} bytes)")
        return 0

    assets_dir = build_dir / "assets"
    pack_args: list[str | Path] = [
        "--exe", unpacked_exe,
        "--out", out_exe,
        "--kernel", assets_dir / "kernel",
        "--initrd", assets_dir / "initrd.img",
        "--vhdx", assets_dir / "alpine-ext4.vhdx",
        "--level", str(args.level),
    ]
    portable_initrd = assets_dir / "initrd-portable.img"
    if portable_initrd.is_file():
        pack_args.extend(["--portable-initrd", portable_initrd])
    elif not args.no_qemu:
        print(f"[warn] {portable_initrd} not found; packing without runtime/initrd-portable.img")

    if not args.no_qemu:
        qemu = assets_dir / "qemu"
        if not (qemu / "qemu-system-x86_64.exe").is_file():
            raise FileNotFoundError(
                f"Zero-admin QEMU runtime not staged at {qemu}. "
                "Run `python3 tools/portable/fetch_qemu.py` (or pass --no-qemu for HCS-only)."
            )
        pack_args.extend(["--qemu-dir", qemu])

    run_tool("pack_exe.py", f"Packing self-contained {out_exe.name}", *pack_args)
    verify_pe_binary(out_exe)
    print(f"[done] Ready: {out_exe} ({out_exe.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
