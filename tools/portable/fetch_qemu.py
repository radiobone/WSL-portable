#!/usr/bin/env python3
"""Fetch, verify, and stage the zero-admin Windows x86_64 QEMU runtime.

Stages into `<build-dir>/assets/qemu/` (default: `build/portable/assets/qemu/`):
  - `qemu-system-x86_64.exe` (PE32+ x86_64)
  - `bios-256k.bin`          (256 KiB SeaBIOS for -M q35 / -M pc)
  - `linuxboot_dma.bin`      (1.5 KiB direct -kernel DMA boot ROM)
  - `<required>.dll`         (exact recursive non-inbox DLL closure; 0 DLLs for
                              a `--static` slim CI build, 7-8 DLLs for dynamic
                              slim CI build, or full MSYS2 closure for local dev)

Modes:
  1. `--qemu-dir <dir>`:
     Import a prebuilt slim/static Windows QEMU directory (used by GitHub
     Actions CI `build-qemu-win` or custom local builds). Walks PE32+ imports
     to copy only required non-inbox DLLs and verifies 100% closure completeness.
  2. Default (no `--qemu-dir`):
     Zero-setup fallback for local macOS/Linux/Windows builds: downloads the
     official MSYS2 UCRT64 `mingw-w64-ucrt-x86_64-qemu` package, stream-extracts
     only `qemu-system-x86_64.exe` + `bios-256k.bin` + `linuxboot_dma.bin`, and
     fetches the exact recursive non-inbox DLL closure from `repo.msys2.org`.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import struct
import subprocess
import tarfile
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    from portable_common import compress_file, contains_input, find_zstd, sha256_file
else:
    from .portable_common import compress_file, contains_input, find_zstd, sha256_file

MSYS2_UCRT64_BASE = "https://repo.msys2.org/mingw/ucrt64/"
USER_AGENT = "wsl-portable-qemu-fetcher/1.0"
ENTRY_NAME_MAX_BYTES = 63  # PayloadEntry::name[64] NUL-terminated

QEMU_EXE = "qemu-system-x86_64.exe"
REQUIRED_FIRMWARE = ("bios-256k.bin", "linuxboot_dma.bin")

# Inbox Windows 10/11 OS DLLs that are always present in System32 / SysWOW64 / WinSxS.
WINDOWS_INBOX_DLLS = {
    "advapi32.dll",
    "authz.dll",
    "avrt.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "cabinet.dll",
    "cfgmgr32.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "credui.dll",
    "crypt32.dll",
    "cryptbase.dll",
    "cryptui.dll",
    "d2d1.dll",
    "d3d9.dll",
    "d3d11.dll",
    "dbghelp.dll",
    "dnsapi.dll",
    "dsound.dll",
    "dwmapi.dll",
    "dwrite.dll",
    "dxgi.dll",
    "gdi32.dll",
    "gdiplus.dll",
    "glu32.dll",
    "hid.dll",
    "imagehlp.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ksuser.dll",
    "mpr.dll",
    "msi.dll",
    "msimg32.dll",
    "msvcrt.dll",
    "mswsock.dll",
    "ncrypt.dll",
    "netapi32.dll",
    "normaliz.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "pdh.dll",
    "powrprof.dll",
    "propsys.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "sechost.dll",
    "secur32.dll",
    "setupapi.dll",
    "shcore.dll",
    "shell32.dll",
    "shlwapi.dll",
    "ucrtbase.dll",
    "user32.dll",
    "userenv.dll",
    "usp10.dll",
    "uxtheme.dll",
    "version.dll",
    "wevtapi.dll",
    "winhttp.dll",
    "winhvemulation.dll",
    "winhvplatform.dll",
    "wininet.dll",
    "winmm.dll",
    "winspool.drv",
    "wldap32.dll",
    "ws2_32.dll",
    "wsock32.dll",
    "wtsapi32.dll",
}


def is_windows_inbox_dll(name: str) -> bool:
    low = name.lower()
    return low in WINDOWS_INBOX_DLLS or (
        low.startswith(("api-ms-win-", "ext-ms-win-")) and low.endswith(".dll")
    )


def compress_zstd_size(path: Path, level: int = 9) -> int:
    try:
        return len(compress_file(path, level, find_zstd()))
    except ImportError:
        return 0


def decompress_zstd_bytes(data: bytes) -> bytes:
    zstd = find_zstd()
    if zstd:
        return subprocess.check_output([zstd, "-q", "-d", "-c"], input=data)
    import zstandard  # type: ignore

    # MSYS2 archives can lack a frame content size, so use the streaming API.
    dctx = zstandard.ZstdDecompressor()
    with dctx.stream_reader(io.BytesIO(data)) as reader:
        return reader.read()


def inspect_pe32plus(path: Path) -> tuple[bool, list[str]]:
    """Pure-Python PE32+ x86_64 validator and Import Directory parser.

    Returns `(is_dll, imported_dll_names)`.
    Raises ValueError if `path` is not a valid x86_64 PE32+ image.
    """
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path}: missing DOS MZ header")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError(f"{path}: missing PE signature at 0x{e_lfanew:x}")

    coff_off = e_lfanew + 4
    # Skip the timestamp and the two COFF symbol table fields.
    machine, num_sections, opt_hdr_size, characteristics = struct.unpack_from("<HH12xHH", data, coff_off)

    if machine != 0x8664:
        raise ValueError(f"{path}: expected IMAGE_FILE_MACHINE_AMD64 (0x8664), got 0x{machine:04x}")

    is_dll = bool(characteristics & 0x2000)  # IMAGE_FILE_DLL
    opt_off = coff_off + 20
    if opt_off + opt_hdr_size > len(data) or opt_hdr_size < 112:
        raise ValueError(f"{path}: truncated PE32+ optional header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic != 0x020B:  # PE32+
        raise ValueError(f"{path}: expected PE32+ magic (0x020B), got 0x{magic:04x}")

    num_rva_and_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
    data_dir_off = opt_off + 112

    # Section table immediately follows OptionalHeader.
    sec_off = opt_off + opt_hdr_size
    sections: list[tuple[int, int, int, int]] = []
    for i in range(num_sections):
        s_off = sec_off + i * 40
        if s_off + 40 > len(data):
            break
        virt_size, virt_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s_off + 8)
        sections.append((virt_addr, max(virt_size, raw_size), raw_ptr, raw_size))

    def rva_to_offset(rva: int) -> int | None:
        for virt_addr, span, raw_ptr, raw_size in sections:
            if virt_addr <= rva < virt_addr + span:
                delta = rva - virt_addr
                if delta < raw_size and raw_ptr + delta < len(data):
                    return raw_ptr + delta
        return None

    def read_cstr(off: int) -> str:
        end = data.find(b"\x00", off)
        if end == -1:
            end = len(data)
        return data[off:end].decode("ascii", errors="replace")

    # IMAGE_DIRECTORY_ENTRY_IMPORT is index 1 (8 bytes per DataDirectory entry).
    if num_rva_and_sizes <= 1 or data_dir_off + 16 > len(data):
        return is_dll, []
    imp_rva, imp_size = struct.unpack_from("<II", data, data_dir_off + 8)
    pos = rva_to_offset(imp_rva) if imp_rva and imp_size else None
    imports: set[str] = set()
    while pos is not None and pos + 20 <= len(data):
        descriptor = struct.unpack_from("<IIIII", data, pos)
        if not any(descriptor):
            break
        name_rva = descriptor[3]
        name_off = rva_to_offset(name_rva) if name_rva else None
        if name_off is not None:
            dll_name = read_cstr(name_off).strip()
            if dll_name:
                imports.add(dll_name)
        pos += 20
    return is_dll, sorted(imports)


def download_file(url: str, dest: Path, force: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and not force:
        return dest
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=300) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)
    tmp.replace(dest)
    return dest


def open_msys2_tar(path: Path) -> tarfile.TarFile:
    data = decompress_zstd_bytes(path.read_bytes())
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:")


def parse_msys2_db(db_path: Path) -> dict[str, dict[str, list[str]]]:
    pkgs: dict[str, dict[str, list[str]]] = {}
    with open_msys2_tar(db_path) as tf:
        for member in tf.getmembers():
            if not member.name.endswith("/desc"):
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            txt = f.read().decode("utf-8", errors="replace")
            sec: dict[str, list[str]] = {}
            cur: str | None = None
            for line in txt.splitlines():
                if line.startswith("%") and line.endswith("%"):
                    cur = line[1:-1]
                    sec[cur] = []
                elif cur is not None and line.strip():
                    sec[cur].append(line.strip())
            if sec.get("NAME"):
                pkgs[sec["NAME"][0]] = sec
    return pkgs


def parse_msys2_dll_index(
    files_path: Path, pkgs: dict[str, dict[str, list[str]]]
) -> dict[str, str]:
    """Map each lowercase DLL filename to the package that provides it."""
    dir_to_pkg = {f"{name}-{sec['VERSION'][0]}": name for name, sec in pkgs.items() if "VERSION" in sec}
    dll_to_pkg: dict[str, str] = {}
    with open_msys2_tar(files_path) as tf:
        for member in tf.getmembers():
            if not member.name.endswith("/files"):
                continue
            pkg_dir = member.name.split("/", 1)[0]
            pkg_name = dir_to_pkg.get(pkg_dir)
            if not pkg_name:
                continue
            f = tf.extractfile(member)
            if f is None:
                continue
            txt = f.read().decode("utf-8", errors="replace")
            for line in txt.splitlines():
                if line.startswith("ucrt64/bin/") and line.lower().endswith(".dll"):
                    dll_lower = os.path.basename(line).lower()
                    dll_to_pkg[dll_lower] = pkg_name
    return dll_to_pkg


def extract_member(tf: tarfile.TarFile, member: tarfile.TarInfo, dest: Path) -> bool:
    src = tf.extractfile(member)
    if src is None:
        return False
    tmp = dest.with_suffix(dest.suffix + ".part")
    with src, tmp.open("wb") as out:
        shutil.copyfileobj(src, out, length=1024 * 1024)
    tmp.replace(dest)
    return True


def stream_extract_from_pkg_url(url: str, wanted_members: dict[str, Path]) -> None:
    """Stream-download a .pkg.tar.zst and extract only `wanted_members` (member -> dest)."""
    missing = {m: p for m, p in wanted_members.items() if not p.is_file()}
    if not missing:
        return

    print(f"[fetch] Streaming {url} (extracting {len(missing)} file(s))...")
    zstd = find_zstd()
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    def consume_tar_stream(stream) -> None:
        found: set[str] = set()
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            for member in tf:
                name = member.name.lstrip("./")
                dest = missing.get(name)
                if dest is None:
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not extract_member(tf, member, dest):
                    continue
                found.add(name)
                print(f"[extract] {dest.name} ({dest.stat().st_size:,} B)")
                if len(found) == len(missing):
                    return
        raise RuntimeError(f"Expected member(s) not found in {url}: {sorted(missing.keys() - found)}")

    if not zstd:
        import zstandard  # type: ignore

        dctx = zstandard.ZstdDecompressor()
        with urllib.request.urlopen(req, timeout=300) as resp, dctx.stream_reader(resp) as reader:
            consume_tar_stream(reader)
        return

    with urllib.request.urlopen(req, timeout=300) as resp, subprocess.Popen(
        [zstd, "-q", "-d", "-c"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc, ThreadPoolExecutor(max_workers=1) as pool:
        stdin = proc.stdin
        assert stdin is not None and proc.stdout is not None

        # Feed zstd while tarfile reads its output, stopping once the wanted files are found.
        def pump() -> None:
            try:
                while chunk := resp.read(256 * 1024):
                    try:
                        stdin.write(chunk)
                    except BrokenPipeError:
                        break
            finally:
                with suppress(OSError):
                    stdin.close()

        feeding = pool.submit(pump)
        try:
            consume_tar_stream(proc.stdout)
        finally:
            # A delayed read can finish after tarfile has found the last requested file.
            # Stop zstd, then join the writer before either of its streams is closed.
            with suppress(OSError):
                proc.stdout.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            feeding.result()


def extract_dlls_from_msys2_pkg(pkg_path: Path, dll_cache_dir: Path) -> None:
    dll_cache_dir.mkdir(parents=True, exist_ok=True)
    with open_msys2_tar(pkg_path) as tf:
        members = tf.getmembers()
        by_name = {m.name.lstrip("./"): m for m in members}
        # Extract regular files first so links can copy their cached targets.
        for member in sorted(members, key=lambda m: not m.isfile()):
            name = member.name.lstrip("./")
            if not (name.startswith("ucrt64/bin/") and name.lower().endswith(".dll")):
                continue
            dest = dll_cache_dir / os.path.basename(name)
            if dest.is_file():
                continue
            if member.islnk() or member.issym():
                target = member.linkname.lstrip("./")
                if member.issym() and not target.startswith("ucrt64/"):
                    target = f"ucrt64/bin/{os.path.basename(target)}"
                cached = dll_cache_dir / os.path.basename(target)
                if cached.is_file():
                    shutil.copy2(cached, dest)
                    continue
                if target not in by_name:
                    continue
                member = by_name[target]
            if member.isfile():
                extract_member(tf, member, dest)


def find_file_case_insensitive(search_dirs: list[Path], filename: str) -> Path | None:
    target = filename.lower()
    for d in search_dirs:
        if not d.is_dir():
            continue
        exact = d / filename
        if exact.is_file():
            return exact
        for child in d.iterdir():
            if child.name.lower() == target and child.is_file():
                return child
    return None


def resolve_dlls(
    imports: list[str],
    search_dirs: list[Path],
    fetch_missing: Callable[[list[str]], list[str]] | None = None,
) -> tuple[list[Path], list[str]]:
    """Walk imports breadth-first so MSYS2 can fetch each batch in parallel."""
    seen: set[str] = set()
    sources: list[Path] = []
    missing: list[str] = []
    while imports:
        batch: dict[str, Path | None] = {}
        for name in imports:
            key = name.lower()
            if key not in seen and not is_windows_inbox_dll(name):
                seen.add(key)
                batch[name] = find_file_case_insensitive(search_dirs, name)

        if fetch_missing is not None:
            uncached = [name for name, path in batch.items() if path is None]
            for name in fetch_missing(uncached):
                batch[name] = find_file_case_insensitive(search_dirs, name)

        imports = []
        for name, path in batch.items():
            if path is None:
                missing.append(name)
                continue
            is_dll, dependencies = inspect_pe32plus(path)
            # Local DLLs must also pass this check before replacing the staged directory.
            if not is_dll and fetch_missing is None:
                raise ValueError(f"Expected PE32+ DLL for {path}")
            sources.append(path)
            imports.extend(dependencies)
    return sources, missing


def stage_runtime(
    out_dir: Path, exe: Path, firmware: dict[str, Path], dlls: list[Path]
) -> list[Path]:
    files = [(QEMU_EXE, exe)]
    files.extend((name, firmware[name]) for name in REQUIRED_FIRMWARE)
    files.extend((p.name, p) for p in sorted(dlls, key=lambda p: p.name.lower()))

    if out_dir.exists():
        for _, source in files:
            if contains_input(out_dir, source):
                raise ValueError(f"Cannot replace QEMU staging directory {out_dir}: it contains input {source}")
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    staged = []
    for name, source in files:
        dest = out_dir / name
        shutil.copy2(source, dest)
        staged.append(dest)
    return staged


def stage_from_qemu_dir(
    qemu_dir: Path,
    out_dir: Path,
    cache_dir: Path,
) -> tuple[str, list[Path]]:
    if not qemu_dir.is_dir():
        raise FileNotFoundError(f"--qemu-dir not found: {qemu_dir}")

    search_bin_dirs = [qemu_dir, qemu_dir / "bin", qemu_dir / "ucrt64" / "bin"]
    exe_src = find_file_case_insensitive(search_bin_dirs, QEMU_EXE)
    if exe_src is None:
        raise FileNotFoundError(
            f"{QEMU_EXE} not found under {qemu_dir} (checked root, bin/, ucrt64/bin/)"
        )

    is_dll, direct_imports = inspect_pe32plus(exe_src)
    if is_dll:
        raise ValueError(f"{exe_src} has IMAGE_FILE_DLL set; expected executable")

    dll_sources, missing_dlls = resolve_dlls(direct_imports, search_bin_dirs)
    if missing_dlls:
        raise FileNotFoundError(
            f"Missing non-inbox DLL(s) required by {exe_src} in {qemu_dir}: {missing_dlls}"
        )

    # Locate minimal firmware files (bios-256k.bin + linuxboot_dma.bin).
    fw_search_dirs = [
        qemu_dir,
        qemu_dir / "share" / "qemu",
        qemu_dir / "pc-bios",
        qemu_dir / "firmware",
        qemu_dir / "ucrt64" / "share" / "qemu",
        Path("/opt/homebrew/share/qemu"),
        Path("/usr/local/share/qemu"),
        Path("/usr/share/qemu"),
        Path("/usr/share/seabios"),
    ]
    fw_sources: dict[str, Path] = {}
    for fw_name in REQUIRED_FIRMWARE:
        fw_path = find_file_case_insensitive(fw_search_dirs, fw_name)
        if fw_path is not None:
            fw_sources[fw_name] = fw_path

    if len(fw_sources) < len(REQUIRED_FIRMWARE):
        # Fallback: extract missing firmware from MSYS2 package into cache.
        msys_dir = cache_dir / "qemu" / "msys2"
        db_path = download_file(MSYS2_UCRT64_BASE + "ucrt64.db", msys_dir / "ucrt64.db")
        pkgs = parse_msys2_db(db_path)
        qpkg = pkgs["mingw-w64-ucrt-x86_64-qemu"]
        qver = qpkg["VERSION"][0]
        qfile = qpkg["FILENAME"][0]
        ext_dir = msys_dir / "extracted" / qver
        wanted = {
            f"ucrt64/share/qemu/{fw}": ext_dir / fw
            for fw in REQUIRED_FIRMWARE
            if fw not in fw_sources
        }
        stream_extract_from_pkg_url(MSYS2_UCRT64_BASE + qfile, wanted)
        fw_sources.update((path.name, path) for path in wanted.values())

    staged = stage_runtime(out_dir, exe_src, fw_sources, dll_sources)
    return f"local:{qemu_dir.resolve()}", staged


def stage_from_msys2(
    out_dir: Path,
    cache_dir: Path,
    msys2_version: str | None = None,
    refresh_db: bool = False,
    force: bool = False,
) -> tuple[str, list[Path]]:
    msys_dir = cache_dir / "qemu" / "msys2"
    pkgs_dir = msys_dir / "pkgs"
    dll_cache_dir = msys_dir / "dlls"
    msys_dir.mkdir(parents=True, exist_ok=True)

    print("[fetch] Ensuring MSYS2 UCRT64 package & file indexes...")
    db_path = download_file(MSYS2_UCRT64_BASE + "ucrt64.db", msys_dir / "ucrt64.db", force=refresh_db)
    files_path = download_file(
        MSYS2_UCRT64_BASE + "ucrt64.files", msys_dir / "ucrt64.files", force=refresh_db
    )

    pkgs = parse_msys2_db(db_path)
    qpkg = pkgs.get("mingw-w64-ucrt-x86_64-qemu")
    if not qpkg:
        raise RuntimeError("mingw-w64-ucrt-x86_64-qemu not found in MSYS2 ucrt64.db")

    qver = msys2_version or qpkg["VERSION"][0]
    qfile = f"mingw-w64-ucrt-x86_64-qemu-{qver}-any.pkg.tar.zst"
    source_tag = f"msys2-ucrt64:{qver}"

    # Fast warm-cache check: if out_dir manifest matches source_tag & all files exist, skip work.
    manifest_path = out_dir / ".qemu-manifest.json"
    if not force and manifest_path.is_file():
        # An unreadable or malformed manifest is a cache miss.
        with suppress(OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            prev = json.loads(manifest_path.read_text(encoding="utf-8"))
            if prev.get("source") == source_tag:
                prev_files = [out_dir / f["name"] for f in prev.get("files", [])]
                if prev_files and all(p.is_file() for p in prev_files):
                    print(
                        f"[cache] Reusing staged MSYS2 QEMU {qver} ({len(prev_files)} files in {out_dir})"
                    )
                    return source_tag, prev_files

    ext_dir = msys_dir / "extracted" / qver
    exe_path = ext_dir / QEMU_EXE
    firmware = {name: ext_dir / name for name in REQUIRED_FIRMWARE}
    wanted = {f"ucrt64/bin/{QEMU_EXE}": exe_path}
    wanted.update((f"ucrt64/share/qemu/{name}", path) for name, path in firmware.items())
    stream_extract_from_pkg_url(MSYS2_UCRT64_BASE + qfile, wanted)

    is_dll, direct_imports = inspect_pe32plus(exe_path)
    if is_dll:
        raise ValueError(f"{exe_path} has IMAGE_FILE_DLL set")

    dll_index = parse_msys2_dll_index(files_path, pkgs)

    def fetch_and_extract(filename: str) -> None:
        local_pkg = download_file(MSYS2_UCRT64_BASE + filename, pkgs_dir / filename)
        extract_dlls_from_msys2_pkg(local_pkg, dll_cache_dir)

    def fetch_missing(names: list[str]) -> list[str]:
        indexed = []
        pkgs_to_fetch: dict[str, str] = {}
        for name in names:
            pkg_name = dll_index.get(name.lower())
            if pkg_name is not None:
                indexed.append(name)
                pkgs_to_fetch[pkg_name] = pkgs[pkg_name]["FILENAME"][0]

        if pkgs_to_fetch:
            print(
                f"[fetch] Downloading {len(pkgs_to_fetch)} MSYS2 runtime DLL package(s) in parallel..."
            )

            with ThreadPoolExecutor(max_workers=6) as pool:
                futures = [pool.submit(fetch_and_extract, fn) for fn in pkgs_to_fetch.values()]
                for future in as_completed(futures):
                    future.result()
        return indexed

    dll_sources, missing_dlls = resolve_dlls(direct_imports, [dll_cache_dir], fetch_missing)
    if missing_dlls:
        raise RuntimeError(
            f"Could not resolve non-inbox DLL(s) in MSYS2 UCRT64 index: {sorted(missing_dlls)}"
        )

    return source_tag, stage_runtime(out_dir, exe_path, firmware, dll_sources)


def verify_staged_qemu(out_dir: Path, staged: list[Path], zstd_level: int) -> dict:
    staged_by_lower = {p.name.lower(): p for p in staged}

    # 1. Verify required core files exist.
    for req in (QEMU_EXE, *REQUIRED_FIRMWARE):
        if req not in staged_by_lower:
            raise RuntimeError(f"Required runtime file missing from {out_dir}: {req}")

    # 2. Verify payload entry name length limits (PayloadEntry::name[64]).
    for p in staged:
        entry_name = f"runtime/qemu/{p.name}"
        if len(entry_name.encode("utf-8")) > ENTRY_NAME_MAX_BYTES:
            raise ValueError(
                f"Entry name '{entry_name}' exceeds {ENTRY_NAME_MAX_BYTES} bytes"
            )

    # 3. Verify every PE binary is valid PE32+ x86_64 and closure has 0 unresolved non-inbox DLLs.
    pe_files = [p for p in staged if p.suffix.lower() in (".exe", ".dll")]
    for pe in pe_files:
        is_dll, imports = inspect_pe32plus(pe)
        if pe.suffix.lower() == ".exe" and is_dll:
            raise ValueError(f"{pe} unexpectedly flagged as DLL")
        if pe.suffix.lower() == ".dll" and not is_dll:
            raise ValueError(f"{pe} missing IMAGE_FILE_DLL characteristic")
        unresolved = [
            imp
            for imp in imports
            if not is_windows_inbox_dll(imp) and imp.lower() not in staged_by_lower
        ]
        if unresolved:
            raise RuntimeError(f"{pe.name} has unresolved non-inbox DLL import(s): {unresolved}")

    # 4. Compute exact raw & zstd sizes.
    def measure_one(p: Path) -> dict:
        raw_sz = p.stat().st_size
        zst_sz = compress_zstd_size(p, level=zstd_level)
        return {
            "name": p.name,
            "entry": f"runtime/qemu/{p.name}",
            "size": raw_sz,
            "zstd_size": zst_sz,
            "sha256": sha256_file(p),
        }

    with ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 4)) as pool:
        file_records = list(pool.map(measure_one, sorted(staged, key=lambda p: p.name.lower())))

    raw_total = sum(r["size"] for r in file_records)
    zstd_total = sum(r["zstd_size"] for r in file_records)
    dll_count = sum(1 for p in staged if p.suffix.lower() == ".dll")
    exe_rec = next(r for r in file_records if r["name"].lower() == QEMU_EXE)
    fw_raw = sum(r["size"] for r in file_records if r["name"].lower() in REQUIRED_FIRMWARE)
    fw_zst = sum(r["zstd_size"] for r in file_records if r["name"].lower() in REQUIRED_FIRMWARE)

    print(
        f"[qemu] Verified PE32+ x86_64 runtime in {out_dir}: "
        f"1 exe + {len(REQUIRED_FIRMWARE)} firmware + {dll_count} non-inbox DLL(s) = {len(staged)} files"
    )
    print(
        f"[qemu]   {QEMU_EXE}: {exe_rec['size']:,} B raw -> "
        f"{exe_rec['zstd_size']:,} B zstd-{zstd_level}"
    )
    print(f"[qemu]   firmware (2 files):     {fw_raw:,} B raw -> {fw_zst:,} B zstd-{zstd_level}")
    print(
        f"[qemu]   TOTAL staged runtime:   {raw_total:,} B ({raw_total / 1048576:.2f} MiB) raw -> "
        f"{zstd_total:,} B ({zstd_total / 1048576:.2f} MiB) zstd-{zstd_level}"
    )

    return {
        "file_count": len(staged),
        "dll_count": dll_count,
        "raw_total": raw_total,
        "zstd_level": zstd_level,
        "zstd_total": zstd_total,
        "files": file_records,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Fetch, verify, and stage Windows x86_64 QEMU runtime for wsl-portable.exe"
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=repo_root / "build" / "portable",
        help="Portable build root (default: build/portable)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Output directory for staged QEMU runtime (default: <build-dir>/assets/qemu)",
    )
    parser.add_argument(
        "--qemu-dir",
        type=Path,
        default=None,
        help="Import prebuilt slim/static Windows QEMU directory instead of downloading MSYS2",
    )
    parser.add_argument(
        "--msys2-version",
        type=str,
        default=None,
        help="Optional pinned MSYS2 mingw-w64-ucrt-x86_64-qemu version (default: latest in ucrt64.db)",
    )
    parser.add_argument(
        "--refresh-db",
        action="store_true",
        help="Re-download MSYS2 ucrt64.db and ucrt64.files",
    )
    parser.add_argument(
        "--level",
        type=int,
        default=9,
        help="zstd compression level for size reporting (default: 9)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Force re-staging even if cached manifest matches",
    )
    args = parser.parse_args()

    build_dir: Path = args.build_dir
    out_dir: Path = args.out_dir or (build_dir / "assets" / "qemu")
    cache_dir = build_dir / "cache"

    if args.qemu_dir is not None:
        source_tag, staged = stage_from_qemu_dir(args.qemu_dir, out_dir, cache_dir)
    else:
        source_tag, staged = stage_from_msys2(
            out_dir,
            cache_dir,
            msys2_version=args.msys2_version,
            refresh_db=args.refresh_db,
            force=args.force,
        )

    summary = verify_staged_qemu(out_dir, staged, zstd_level=args.level)
    manifest = {"source": source_tag, **summary}
    (out_dir / ".qemu-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(f"[done] Staged QEMU runtime manifest: {out_dir / '.qemu-manifest.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
