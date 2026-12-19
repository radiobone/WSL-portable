#!/usr/bin/env python3
"""Download and cache WSL portable build & runtime assets.

Reads exact versions from packages.config, nuget.config, and CMakeLists.txt:
- Microsoft.WSL.Kernel -> extracts build/portable/assets/kernel
- Microsoft.WSL.LinuxSdk -> cached sysroot for src/linux/init cross-compile
- Microsoft.WSL.Dependencies.amd64fre -> cached headers (include/lxcore, include/schemas)
- GSL & nlohmann/json (FetchContent tarballs matching CMakeLists.txt SHA-256)
- Official Alpine Linux x86_64 minirootfs tarball (with SHA-256 verification)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
import tarfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING or not __package__:
    from portable_common import sha256_file
else:
    from .portable_common import sha256_file

ALPINE_BRANCH = "v3.25"
ALPINE_VERSION = "3.25.1"
ALPINE_FILENAME = f"alpine-minirootfs-{ALPINE_VERSION}-x86_64.tar.gz"
ALPINE_URL = f"https://dl-cdn.alpinelinux.org/alpine/{ALPINE_BRANCH}/releases/x86_64/{ALPINE_FILENAME}"
ALPINE_SHA256 = "b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53"

USER_AGENT = "wsl-portable-asset-fetcher/1.0"


def download_file(url: str, dest: Path, expected_sha256: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file():
        if expected_sha256 is None:
            print(f"[cache] {dest.name} ({dest.stat().st_size:,} bytes)")
            return dest
        actual = sha256_file(dest)
        if actual.lower() == expected_sha256.lower():
            print(f"[cache] {dest.name} (sha256 verified, {dest.stat().st_size:,} bytes)")
            return dest
        print(f"[warn] {dest.name} hash mismatch ({actual}), re-downloading...", file=sys.stderr)
        dest.unlink()

    print(f"[fetch] {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=180) as resp, tmp.open("wb") as out:
        shutil.copyfileobj(resp, out, length=1024 * 1024)

    actual = sha256_file(tmp)
    if expected_sha256 is not None and actual.lower() != expected_sha256.lower():
        tmp.unlink(missing_ok=True)
        raise RuntimeError(
            f"SHA-256 mismatch for {url}: expected {expected_sha256}, got {actual}"
        )

    tmp.replace(dest)
    print(f"[saved] {dest.name} ({dest.stat().st_size:,} bytes, sha256={actual[:16]}...)")
    return dest


def parse_nuget_feed(nuget_config: Path) -> str:
    for add in ET.parse(nuget_config).findall("./packageSources/add"):
        val = add.attrib.get("value")
        if val:
            return val
    raise RuntimeError(f"Could not find NuGet packageSources URL in {nuget_config}")


def resolve_package_base_address(index_url: str) -> str:
    req = urllib.request.Request(index_url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    for res in data.get("resources", []):
        res_type = res.get("@type", "")
        if res_type.startswith("PackageBaseAddress/"):
            addr = res["@id"]
            return addr if addr.endswith("/") else addr + "/"
    raise RuntimeError(f"No PackageBaseAddress found in NuGet index {index_url}")


def parse_packages_config(packages_config: Path) -> dict[str, str]:
    return {p.attrib["id"]: p.attrib["version"] for p in ET.parse(packages_config).findall("package")}


def parse_fetchcontent_dep(cmake_text: str, name: str) -> tuple[str, str]:
    pattern = re.compile(
        rf"FetchContent_Declare\(\s*{re.escape(name)}\s+"
        rf"URL\s+(\S+)\s+"
        rf"URL_HASH\s+SHA256=([0-9a-fA-F]{{64}})\s*\)",
        re.MULTILINE,
    )
    m = pattern.search(cmake_text)
    if not m:
        raise RuntimeError(f"Could not parse FetchContent_Declare({name}) from CMakeLists.txt")
    return m.group(1), m.group(2).lower()


def prepare_extraction(dest_dir: Path, digest: str) -> Path | None:
    """Return the stamp to write after extraction, or None for a cache hit."""
    stamp = dest_dir / ".extracted.sha256"
    if stamp.is_file() and stamp.read_text(encoding="utf-8").strip() == digest:
        print(f"[cache] extracted {dest_dir.name}")
        return None
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    return stamp


def extract_zip_cached(zip_path: Path, dest_dir: Path) -> Path:
    digest = sha256_file(zip_path)
    stamp = prepare_extraction(dest_dir, digest)
    if stamp is None:
        return dest_dir
    print(f"[unzip] {zip_path.name} -> {dest_dir}")
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(dest_dir)
    stamp.write_text(digest + "\n", encoding="utf-8")
    return dest_dir


def extract_tar_cached(tar_path: Path, dest_dir: Path, expected_sha256: str) -> Path:
    stamp = prepare_extraction(dest_dir, expected_sha256)
    if stamp is None:
        return dest_dir
    print(f"[untar] {tar_path.name} -> {dest_dir}")
    with tarfile.open(tar_path, "r:*") as tf:
        tf.extractall(dest_dir)

    # Flatten single top-level directory (standard GitHub tarball layout)
    entries = [p for p in dest_dir.iterdir() if not p.name.startswith(".")]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        for child in inner.iterdir():
            shutil.move(str(child), str(dest_dir / child.name))
        inner.rmdir()

    stamp.write_text(expected_sha256 + "\n", encoding="utf-8")
    return dest_dir


def fetch_nuget_package(
    base_url: str, pkg_id: str, version: str, downloads_dir: Path, packages_dir: Path
) -> Path:
    id_l = pkg_id.lower()
    ver_l = version.lower()
    nupkg = downloads_dir / f"{id_l}.{ver_l}.nupkg"
    download_file(f"{base_url}{id_l}/{ver_l}/{nupkg.name}", nupkg)
    return extract_zip_cached(nupkg, packages_dir / f"{pkg_id}.{version}")


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Fetch WSL portable assets and build deps")
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=repo_root / "build" / "portable",
        help="Portable build output root (default: build/portable)",
    )
    parser.add_argument(
        "--arch",
        choices=["x64"],
        default="x64",
        help="Target architecture (default: x64)",
    )
    args = parser.parse_args()

    build_dir: Path = args.build_dir
    cache_dir = build_dir / "cache"
    downloads_dir = cache_dir / "downloads"
    packages_dir = cache_dir / "packages"
    deps_dir = cache_dir / "deps"
    assets_dir = build_dir / "assets"
    assets_dir.mkdir(parents=True, exist_ok=True)

    packages = parse_packages_config(repo_root / "packages.config")
    feed_index = parse_nuget_feed(repo_root / "nuget.config")
    base_addr = resolve_package_base_address(feed_index)
    cmake_text = (repo_root / "CMakeLists.txt").read_text(encoding="utf-8")

    # 1. NuGet packages
    kernel_ver = packages["Microsoft.WSL.Kernel"]
    linuxsdk_ver = packages["Microsoft.WSL.LinuxSdk"]
    wsldeps_pkg = "Microsoft.WSL.Dependencies.amd64fre"
    wsldeps_ver = packages[wsldeps_pkg]

    kernel_dir = fetch_nuget_package(
        base_addr, "Microsoft.WSL.Kernel", kernel_ver, downloads_dir, packages_dir
    )
    linuxsdk_dir = fetch_nuget_package(
        base_addr, "Microsoft.WSL.LinuxSdk", linuxsdk_ver, downloads_dir, packages_dir
    )
    wsldeps_dir = fetch_nuget_package(
        base_addr, wsldeps_pkg, wsldeps_ver, downloads_dir, packages_dir
    )

    # Extract WSL2 kernel to build/portable/assets/kernel
    kernel_src = kernel_dir / "build" / "native" / "bin" / args.arch / "kernel"
    if not kernel_src.is_file():
        raise FileNotFoundError(f"Expected kernel binary not found: {kernel_src}")
    kernel_dst = assets_dir / "kernel"
    shutil.copy2(kernel_src, kernel_dst)
    print(f"[asset] {kernel_dst} ({kernel_dst.stat().st_size:,} bytes, sha256={sha256_file(kernel_dst)})")

    # 2. FetchContent C++ header dependencies (GSL + nlohmann/json)
    gsl_url, gsl_sha = parse_fetchcontent_dep(cmake_text, "GSL")
    json_url, json_sha = parse_fetchcontent_dep(cmake_text, "nlohmannjson")

    gsl_tar = download_file(gsl_url, downloads_dir / "gsl-4.0.0.tar.gz", gsl_sha)
    gsl_dir = extract_tar_cached(gsl_tar, deps_dir / "gsl", gsl_sha)

    json_tar = download_file(json_url, downloads_dir / "nlohmann-json-3.12.0.tar.xz", json_sha)
    json_dir = extract_tar_cached(json_tar, deps_dir / "nlohmann_json", json_sha)

    # 3. Official Alpine x86_64 minirootfs tarball
    alpine_tar = download_file(ALPINE_URL, downloads_dir / ALPINE_FILENAME, ALPINE_SHA256)

    manifest = {
        "arch": args.arch,
        "kernel_version": kernel_ver,
        "linuxsdk_version": linuxsdk_ver,
        "wsldeps_version": wsldeps_ver,
        "alpine_version": ALPINE_VERSION,
        "alpine_sha256": ALPINE_SHA256,
        "paths": {
            "kernel": str(kernel_dst),
            "linuxsdk_x86_64": str(linuxsdk_dir / "x86_64"),
            "wsldeps_native": str(wsldeps_dir / "build" / "native"),
            "gsl_include": str(gsl_dir / "include"),
            "nlohmann_json_include": str(json_dir / "include"),
            "alpine_minirootfs": str(alpine_tar),
        },
    }
    manifest_path = cache_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"[done] Wrote manifest {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
