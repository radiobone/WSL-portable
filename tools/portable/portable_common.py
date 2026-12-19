"""File operations and zstd support shared by the portable build tools."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path


def contains_input(directory: Path, source: Path) -> bool:
    """Check both a supplied link and its target before deleting a build directory."""
    if not directory.is_dir():
        return False
    # Two spellings can refer to the same directory on case-insensitive volumes.
    for path in {source.absolute(), source.resolve()}:
        for ancestor in (path, *path.parents):
            if ancestor.exists() and directory.samefile(ancestor):
                return True
    return False


def sha256_and_size(path: Path) -> tuple[bytes, int]:
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as src:
        while chunk := src.read(1024 * 1024):
            digest.update(chunk)
            size += len(chunk)
    return digest.digest(), size


def sha256_file(path: Path) -> str:
    return sha256_and_size(path)[0].hex()


def find_zstd() -> str | None:
    found = shutil.which("zstd")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"):
        if Path(candidate).is_file():
            return candidate
    return None


def compress_file(path: Path, level: int, zstd: str | None) -> bytes:
    # Both backends include the uncompressed size in the frame header.
    if zstd:
        return subprocess.check_output([zstd, "-q", "-c", f"-{level}", "--no-progress", str(path)])
    import zstandard  # type: ignore

    return zstandard.ZstdCompressor(level=level, write_content_size=True).compress(path.read_bytes())
