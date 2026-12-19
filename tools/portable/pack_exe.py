#!/usr/bin/env python3
"""Pack a Windows PE .exe with a zstd-compressed WSL portable payload overlay.

Binary format matches src/portable/payload/PayloadFormat.h byte-for-byte:

  [ 0 .. payload_offset )
      Original Windows PE .exe bytes.
  [ payload_offset .. payload_offset + data_region_size )
      Concatenated entry blobs (raw or zstd-compressed).
  [ payload_offset + data_region_size .. file_size - 64 )
      Entry table: entry_count * 128-byte PayloadEntry structs.
  [ file_size - 64 .. file_size )
      64-byte PayloadFooter (magic "WSLPORT1", version 1, entry_count,
      payload_offset, payload_size, footer_sha256).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    from portable_common import compress_file, find_zstd
    from portable_common import sha256_and_size as sha256_file
else:
    from .portable_common import compress_file, find_zstd
    from .portable_common import sha256_and_size as sha256_file

PAYLOAD_MAGIC = b"WSLPORT1"
PAYLOAD_VERSION = 1
MAX_PAYLOAD_ENTRIES = 256
ENTRY_NAME_SIZE = 64
ENTRY_STRUCT_FMT = "<64sIIQQQ32s"
ENTRY_SIZE = struct.calcsize(ENTRY_STRUCT_FMT)  # 128 bytes
FOOTER_PREFIX_FMT = "<8sIIQQ"
FOOTER_PREFIX_SIZE = struct.calcsize(FOOTER_PREFIX_FMT)  # 32 bytes
FOOTER_SIZE = FOOTER_PREFIX_SIZE + 32  # 64 bytes

assert ENTRY_SIZE == 128
assert FOOTER_PREFIX_SIZE == 32
assert FOOTER_SIZE == 64

COMPRESSION_RAW = 0
COMPRESSION_ZSTD = 1

FLAG_NONE = 0
FLAG_EXTRACT_ONCE = 1 << 0
FLAG_IMMUTABLE_RUNTIME = 1 << 1


@dataclass
class EntrySpec:
    name: str
    path: Path
    compression: int
    flags: int


def compress_zstd(input_path: Path, level: int) -> bytes:
    try:
        return compress_file(input_path, level, find_zstd())
    except ImportError as exc:
        raise FileNotFoundError(
            "Neither `zstd` CLI nor Python `zstandard` module found "
            "(install via `brew install zstd` or `pip install zstandard`)"
        ) from exc


def decompress_zstd(data: bytes) -> bytes:
    zstd = find_zstd()
    if zstd:
        return subprocess.check_output([zstd, "-q", "-d", "-c"], input=data)
    try:
        import zstandard  # type: ignore
    except ImportError as exc:
        raise FileNotFoundError(
            "Neither `zstd` CLI nor Python `zstandard` module found"
        ) from exc
    return zstandard.ZstdDecompressor().decompress(data)


def pack_overlay(
    exe_path: Path,
    out_path: Path,
    entries: list[EntrySpec],
    zstd_level: int = 9,
) -> dict:
    if not exe_path.is_file():
        raise FileNotFoundError(f"Base executable not found: {exe_path}")
    if not entries or len(entries) > MAX_PAYLOAD_ENTRIES:
        raise ValueError(f"Entry count must be 1..{MAX_PAYLOAD_ENTRIES}, got {len(entries)}")

    base_bytes = exe_path.read_bytes()
    if len(base_bytes) >= FOOTER_SIZE and base_bytes[-FOOTER_SIZE : -FOOTER_SIZE + 8] == PAYLOAD_MAGIC:
        raise ValueError(
            f"Input executable {exe_path} already has a {PAYLOAD_MAGIC.decode()} overlay; "
            "pass the unpacked base PE executable."
        )

    payload_offset = len(base_bytes)
    seen_names: set[str] = set()
    for spec in entries:
        if not spec.path.is_file():
            raise FileNotFoundError(f"Payload input not found for '{spec.name}': {spec.path}")
        name_bytes = spec.name.encode("utf-8")
        if len(name_bytes) == 0 or len(name_bytes) >= ENTRY_NAME_SIZE:
            raise ValueError(
                f"Entry name '{spec.name}' must be 1..{ENTRY_NAME_SIZE - 1} UTF-8 bytes"
            )
        if spec.name in seen_names:
            raise ValueError(f"Duplicate entry name: '{spec.name}'")
        seen_names.add(spec.name)

    def prepare_entry(spec: EntrySpec) -> tuple[EntrySpec, bytes, int, bytes]:
        if spec.compression == COMPRESSION_RAW:
            blob = spec.path.read_bytes()
            return spec, hashlib.sha256(blob).digest(), len(blob), blob
        if spec.compression != COMPRESSION_ZSTD:
            raise ValueError(f"Unsupported compression type: {spec.compression}")
        uncomp_sha256, uncomp_size = sha256_file(spec.path)
        return spec, uncomp_sha256, uncomp_size, compress_zstd(spec.path, zstd_level)

    if len(entries) > 1:
        with ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 4)) as pool:
            prepared = list(pool.map(prepare_entry, entries))
    else:
        prepared = [prepare_entry(e) for e in entries]

    entry_records: list[bytes] = []
    summary_entries: list[dict] = []
    rel_offset = 0

    for spec, uncomp_sha256, uncomp_size, blob in prepared:
        name_bytes = spec.name.encode("utf-8")
        comp_size = len(blob)
        record = struct.pack(
            ENTRY_STRUCT_FMT,
            name_bytes,
            spec.compression,
            spec.flags,
            rel_offset,
            comp_size,
            uncomp_size,
            uncomp_sha256,
        )
        assert len(record) == ENTRY_SIZE

        entry_records.append(record)
        summary_entries.append(
            {
                "name": spec.name,
                "compression": "zstd" if spec.compression == COMPRESSION_ZSTD else "raw",
                "flags": spec.flags,
                "data_offset": rel_offset,
                "compressed_size": comp_size,
                "uncompressed_size": uncomp_size,
                "sha256": uncomp_sha256.hex(),
            }
        )
        rel_offset += comp_size

    entry_table = b"".join(entry_records)
    payload_size = rel_offset + len(entry_table)
    footer_prefix = struct.pack(
        FOOTER_PREFIX_FMT,
        PAYLOAD_MAGIC,
        PAYLOAD_VERSION,
        len(entries),
        payload_offset,
        payload_size,
    )
    footer_sha256 = hashlib.sha256(entry_table + footer_prefix).digest()
    footer = footer_prefix + footer_sha256
    assert len(footer) == FOOTER_SIZE

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
    with tmp_path.open("wb") as out:
        out.write(base_bytes)
        for _, _, _, blob in prepared:
            out.write(blob)
        out.write(entry_table)
        out.write(footer)
    tmp_path.replace(out_path)

    total_size = out_path.stat().st_size
    assert payload_offset + payload_size + FOOTER_SIZE == total_size
    return {
        "out_path": str(out_path),
        "base_size": payload_offset,
        "payload_size": payload_size,
        "total_size": total_size,
        "entries": summary_entries,
    }


def verify_overlay(packed_path: Path, verify_decompress: bool = True) -> dict:
    data = packed_path.read_bytes()
    file_size = len(data)
    if file_size < FOOTER_SIZE:
        raise ValueError(f"File too small ({file_size} bytes)")

    footer = data[file_size - FOOTER_SIZE :]
    footer_prefix = footer[:FOOTER_PREFIX_SIZE]
    footer_sha256 = footer[FOOTER_PREFIX_SIZE:]
    magic, version, entry_count, payload_offset, payload_size = struct.unpack(
        FOOTER_PREFIX_FMT, footer_prefix
    )
    if magic != PAYLOAD_MAGIC:
        raise ValueError(f"Bad magic: {magic!r} (expected {PAYLOAD_MAGIC!r})")
    if version != PAYLOAD_VERSION:
        raise ValueError(f"Unsupported version: {version}")
    if entry_count == 0 or entry_count > MAX_PAYLOAD_ENTRIES:
        raise ValueError(f"Invalid entry_count: {entry_count}")
    if payload_offset + payload_size + FOOTER_SIZE != file_size:
        raise ValueError(
            f"Size invariant failed: {payload_offset} + {payload_size} + {FOOTER_SIZE} != {file_size}"
        )

    table_size = entry_count * ENTRY_SIZE
    if table_size > payload_size:
        raise ValueError("Entry table larger than payload_size")
    table_offset = payload_offset + payload_size - table_size
    entry_table = data[table_offset : table_offset + table_size]

    expected_footer_hash = hashlib.sha256(entry_table + footer_prefix).digest()
    if footer_sha256 != expected_footer_hash:
        raise ValueError(
            f"Footer SHA-256 mismatch: {footer_sha256.hex()} != {expected_footer_hash.hex()}"
        )

    parsed_entries = []
    data_region_size = payload_size - table_size
    for i, record in enumerate(struct.iter_unpack(ENTRY_STRUCT_FMT, entry_table)):
        raw_name, comp, flags, rel_off, comp_size, uncomp_size, expected_sha = record
        nul = raw_name.find(b"\x00")
        if nul <= 0:
            raise ValueError(f"Entry {i} has invalid/unterminated name")
        name = raw_name[:nul].decode("utf-8")
        if rel_off + comp_size > data_region_size:
            raise ValueError(f"Entry '{name}' extends past data region")
        parsed_entries.append((name, comp, flags, rel_off, comp_size, uncomp_size, expected_sha))

    def verify_one(item: tuple) -> dict:
        name, comp, flags, rel_off, comp_size, uncomp_size, expected_sha = item
        if verify_decompress:
            blob = data[payload_offset + rel_off : payload_offset + rel_off + comp_size]
            if comp == COMPRESSION_RAW:
                uncomp = blob
            elif comp == COMPRESSION_ZSTD:
                uncomp = decompress_zstd(blob)
            else:
                raise ValueError(f"Entry '{name}' has unknown compression {comp}")

            if len(uncomp) != uncomp_size:
                raise ValueError(
                    f"Entry '{name}' uncompressed size mismatch: {len(uncomp)} != {uncomp_size}"
                )
            actual_sha = hashlib.sha256(uncomp).digest()
            if actual_sha != expected_sha:
                raise ValueError(
                    f"Entry '{name}' SHA-256 mismatch: {actual_sha.hex()} != {expected_sha.hex()}"
                )
        return {
            "name": name,
            "compression": comp,
            "flags": flags,
            "compressed_size": comp_size,
            "uncompressed_size": uncomp_size,
            "sha256": expected_sha.hex(),
        }

    if verify_decompress and len(parsed_entries) > 1:
        with ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 4)) as pool:
            verified = list(pool.map(verify_one, parsed_entries))
    else:
        verified = [verify_one(item) for item in parsed_entries]

    return {
        "file_size": file_size,
        "payload_offset": payload_offset,
        "payload_size": payload_size,
        "entry_count": entry_count,
        "entries": verified,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    assets_dir = repo_root / "build" / "portable" / "assets"

    parser = argparse.ArgumentParser(description="Pack or verify WSL portable PE overlay archive")
    parser.add_argument("--exe", type=Path, help="Input unpacked Windows PE .exe")
    parser.add_argument("--out", type=Path, help="Output packed Windows PE .exe")
    parser.add_argument(
        "--kernel",
        type=Path,
        default=assets_dir / "kernel",
        help="Path to WSL2 kernel (default: build/portable/assets/kernel)",
    )
    parser.add_argument(
        "--initrd",
        type=Path,
        default=None,
        help="Path to HCS initrd.img (default: build/portable/assets/initrd.img if present)",
    )
    parser.add_argument(
        "--portable-initrd",
        type=Path,
        default=None,
        help="Path to zero-admin QEMU initrd-portable.img (optional)",
    )
    parser.add_argument(
        "--qemu-dir",
        type=Path,
        default=None,
        help="Directory containing staged QEMU runtime (qemu-system-x86_64.exe, bios-256k.bin, linuxboot_dma.bin, optional *.dll)",
    )
    parser.add_argument(
        "--vhdx",
        type=Path,
        default=assets_dir / "alpine-ext4.vhdx",
        help="Path to default distro ext4.vhdx (default: build/portable/assets/alpine-ext4.vhdx)",
    )
    parser.add_argument(
        "--level",
        type=int,
        default=9,
        help="zstd compression level 1..19 (default: 9)",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        help="Store entries uncompressed (compression=0) instead of zstd",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        help="Verify an existing packed executable instead of packing",
    )
    args = parser.parse_args()

    if args.verify:
        info = verify_overlay(args.verify, verify_decompress=True)
        print(
            f"[ok] Verified {args.verify}: {info['file_size']:,} bytes "
            f"(PE={info['payload_offset']:,}, payload={info['payload_size']:,}, "
            f"entries={info['entry_count']})"
        )
        qemu_entries = [e for e in info["entries"] if e["name"].startswith("runtime/qemu/")]
        other_entries = [e for e in info["entries"] if not e["name"].startswith("runtime/qemu/")]
        for e in other_entries:
            print(
                f"  - {e['name']}: comp={e['compression']} flags=0x{e['flags']:x} "
                f"{e['compressed_size']:,} -> {e['uncompressed_size']:,} B "
                f"sha256={e['sha256'][:16]}..."
            )
        if qemu_entries:
            q_comp = sum(e["compressed_size"] for e in qemu_entries)
            q_uncomp = sum(e["uncompressed_size"] for e in qemu_entries)
            print(
                f"  - runtime/qemu/* ({len(qemu_entries)} files): "
                f"{q_comp:,} -> {q_uncomp:,} B"
            )
        return 0

    if not args.exe or not args.out:
        parser.error("--exe and --out are required unless --verify is used")

    comp = COMPRESSION_RAW if args.raw else COMPRESSION_ZSTD
    specs: list[EntrySpec] = [
        EntrySpec("runtime/kernel", args.kernel, comp, FLAG_IMMUTABLE_RUNTIME),
    ]

    # Optional HCS initrd.img (pack if explicitly requested or if default exists).
    initrd_path = args.initrd if args.initrd is not None else (assets_dir / "initrd.img")
    if args.initrd is not None or initrd_path.is_file():
        specs.append(EntrySpec("runtime/initrd.img", initrd_path, comp, FLAG_IMMUTABLE_RUNTIME))

    # Zero-admin QEMU initrd-portable.img.
    if args.portable_initrd is not None:
        specs.append(
            EntrySpec("runtime/initrd-portable.img", args.portable_initrd, comp, FLAG_IMMUTABLE_RUNTIME)
        )

    # Zero-admin QEMU runtime files under runtime/qemu/<file>.
    if args.qemu_dir is not None:
        if not args.qemu_dir.is_dir():
            raise FileNotFoundError(f"QEMU runtime directory not found: {args.qemu_dir}")
        qemu_files = sorted(
            (p for p in args.qemu_dir.iterdir() if p.is_file() and not p.name.startswith(".")),
            key=lambda p: p.name.lower(),
        )
        present_lower = {p.name.lower() for p in qemu_files}
        for req in ("qemu-system-x86_64.exe", "bios-256k.bin", "linuxboot_dma.bin"):
            if req not in present_lower:
                raise FileNotFoundError(f"Required QEMU runtime file missing in {args.qemu_dir}: {req}")
        for p in qemu_files:
            entry_name = f"runtime/qemu/{p.name}"
            if len(entry_name.encode("utf-8")) >= ENTRY_NAME_SIZE:
                raise ValueError(
                    f"QEMU entry name '{entry_name}' exceeds {ENTRY_NAME_SIZE - 1} UTF-8 bytes"
                )
            specs.append(EntrySpec(entry_name, p, comp, FLAG_IMMUTABLE_RUNTIME))

    specs.append(EntrySpec("distros/default/ext4.vhdx", args.vhdx, comp, FLAG_EXTRACT_ONCE))

    result = pack_overlay(args.exe, args.out, specs, zstd_level=args.level)
    print(
        f"[packed] {result['out_path']}: total={result['total_size']:,} B "
        f"(PE={result['base_size']:,} B, overlay={result['payload_size']:,} B, "
        f"entries={len(result['entries'])}, footer={FOOTER_SIZE} B)"
    )
    qemu_summary = [e for e in result["entries"] if e["name"].startswith("runtime/qemu/")]
    for e in result["entries"]:
        if e["name"].startswith("runtime/qemu/") and len(qemu_summary) > 12:
            continue
        ratio = (100.0 * e["compressed_size"] / e["uncompressed_size"]) if e["uncompressed_size"] else 0.0
        print(
            f"  - {e['name']}: {e['uncompressed_size']:,} -> {e['compressed_size']:,} B "
            f"({ratio:.1f}%, {e['compression']}, flags=0x{e['flags']:x}, sha256={e['sha256'][:16]}...)"
        )
    if len(qemu_summary) > 12:
        q_uncomp = sum(e["uncompressed_size"] for e in qemu_summary)
        q_comp = sum(e["compressed_size"] for e in qemu_summary)
        q_ratio = (100.0 * q_comp / q_uncomp) if q_uncomp else 0.0
        exe_e = next(e for e in qemu_summary if e["name"] == "runtime/qemu/qemu-system-x86_64.exe")
        print(
            f"  - runtime/qemu/qemu-system-x86_64.exe: {exe_e['uncompressed_size']:,} -> "
            f"{exe_e['compressed_size']:,} B (sha256={exe_e['sha256'][:16]}...)"
        )
        print(
            f"  - runtime/qemu/* TOTAL ({len(qemu_summary)} files): {q_uncomp:,} -> {q_comp:,} B "
            f"({q_ratio:.1f}%, flags=0x{FLAG_IMMUTABLE_RUNTIME:x})"
        )

    verify_overlay(args.out, verify_decompress=True)
    print("[verified] Round-trip footer + zstd + SHA-256 verification PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
