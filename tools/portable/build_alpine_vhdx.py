#!/usr/bin/env python3
"""Build and verify a dynamic Alpine Linux ext4 VHDX for WSL Portable.

Staging runs without root privileges. Restore Linux ownership and modes from
the minirootfs tarball directly on the ext4 image before converting to VHDX.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import stat
import subprocess
import tarfile
from pathlib import Path

DEFAULT_VIRTUAL_SIZE_GB = 64

WSL_CONF_CONTENT = """# WSL Portable default distribution configuration
[user]
default=root

[interop]
enabled=true
appendWindowsPath=true

[automount]
enabled=true
root=/mnt/
options="metadata"

[network]
generateHosts=true
generateResolvConf=true
"""

PROFILE_D_CONTENT = """# WSL Portable shell defaults
if [ -z "$TERM" ] || [ "$TERM" = "dumb" ]; then
    export TERM="xterm-256color"
fi
export LANG="${LANG:-C.UTF-8}"
"""


def find_e2fs_tool(name: str) -> Path:
    for directory in (
        "/opt/homebrew/opt/e2fsprogs/sbin",
        "/opt/homebrew/opt/e2fsprogs/bin",
        "/usr/local/opt/e2fsprogs/sbin",
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
    ):
        tool = Path(directory) / name
        if tool.is_file():
            return tool
    found = shutil.which(name)
    if found:
        return Path(found)
    raise FileNotFoundError(f"Required e2fsprogs tool not found: {name}")


def find_qemu_img() -> Path:
    tool = Path(shutil.which("qemu-img") or "/opt/homebrew/bin/qemu-img")
    if not tool.is_file():
        raise FileNotFoundError("qemu-img not found (install via `brew install qemu`)")
    return tool


def run_captured(*cmd: str | Path, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(arg) for arg in cmd], check=check, capture_output=True, text=True)


def stage_alpine_rootfs(tar_path: Path, stage_dir: Path) -> list[tuple[str, int, int, int]]:
    """Extract minirootfs to stage_dir and return list of (ext4_path, uid, gid, full_mode)."""
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    metadata: dict[str, tuple[int, int, int]] = {"/": (0, 0, stat.S_IFDIR | 0o755)}

    with tarfile.open(tar_path, "r:*") as tf:
        for m in tf.getmembers():
            rel = m.name.lstrip("./").rstrip("/")
            dest = stage_dir / rel
            mode = m.mode & 0o7777
            if not rel or m.isdir():
                dest.mkdir(parents=True, exist_ok=True)
                mode |= stat.S_IFDIR
            elif m.isfile():
                dest.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(m)
                assert src_f is not None
                with src_f, dest.open("wb") as out_f:
                    shutil.copyfileobj(src_f, out_f)
                # mke2fs needs read access even for files with restrictive Linux modes.
                dest.chmod((mode & 0o777) | 0o400)
                mode |= stat.S_IFREG
            elif m.issym():
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.unlink(missing_ok=True)
                dest.symlink_to(m.linkname)
                mode = stat.S_IFLNK | 0o777
            else:
                raise RuntimeError(f"Unsupported tar member type: {m.name} (type={m.type!r})")
            metadata["/" + rel] = (m.uid, m.gid, mode)

    for rel, content in (
        ("etc/wsl.conf", WSL_CONF_CONTENT),
        ("etc/profile.d/wsl-portable.sh", PROFILE_D_CONTENT),
    ):
        dest = stage_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content.encode("utf-8"))
        metadata["/" + rel] = (0, 0, stat.S_IFREG | 0o644)
    metadata.setdefault("/etc/profile.d", (0, 0, stat.S_IFDIR | 0o755))

    for rel, mode in (
        ("root", 0o700),
        ("tmp", 0o1777),
        ("var/tmp", 0o1777),
        ("mnt", 0o755),
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
    ):
        (stage_dir / rel).mkdir(parents=True, exist_ok=True)
        metadata["/" + rel] = (0, 0, stat.S_IFDIR | mode)

    # Sanity-check required Linux files before formatting
    for required in (
        "bin/sh",
        "bin/busybox",
        "etc/passwd",
        "etc/group",
        "etc/profile",
        "etc/apk/repositories",
        "etc/wsl.conf",
    ):
        target = stage_dir / required
        if not (target.exists() or target.is_symlink()):
            raise FileNotFoundError(f"Expected Alpine file missing: /{required}")

    return [(path, *attrs) for path, attrs in sorted(metadata.items())]


def debugfs_quote(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def fixup_ext4_ownership(
    raw_img: Path, metadata: list[tuple[str, int, int, int]], debugfs: Path, cmd_file: Path
) -> None:
    lines = [
        "sif /lost+found uid 0",
        "sif /lost+found gid 0",
        f"sif /lost+found mode 0{stat.S_IFDIR | 0o700:o}",
    ]
    for ext_path, uid, gid, full_mode in metadata:
        q = debugfs_quote(ext_path)
        lines.append(f"sif {q} uid {uid}")
        lines.append(f"sif {q} gid {gid}")
        lines.append(f"sif {q} mode 0{full_mode:o}")

    cmd_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    proc = run_captured(debugfs, "-w", "-f", cmd_file, raw_img, check=False)
    if proc.returncode:
        raise RuntimeError(f"debugfs fixup failed:\n{proc.stdout}\n{proc.stderr}")
    # debugfs can report failed commands on stderr even when it exits successfully.
    bad_lines = [
        line for line in proc.stderr.splitlines() if line.strip() and not line.startswith("debugfs ")
    ]
    if bad_lines:
        raise RuntimeError("debugfs reported errors:\n" + "\n".join(bad_lines[:20]))


def verify_ext4(raw_img: Path, e2fsck: Path, dumpe2fs: Path, debugfs: Path) -> None:
    proc = run_captured(e2fsck, "-fn", raw_img, check=False)
    if proc.returncode:
        raise RuntimeError(f"e2fsck failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")

    dump = run_captured(dumpe2fs, "-h", raw_img).stdout
    if "Filesystem state:         clean" not in dump:
        raise RuntimeError(f"ext4 filesystem not clean:\n{dump[:800]}")

    for path, gid, mode in (
        ("/", 0, 0o755),
        ("/tmp", 0, 0o1777),
        ("/root", 0, 0o700),
        ("/etc/wsl.conf", 0, 0o644),
        ("/etc/passwd", 0, 0o644),
        ("/etc/shadow", 42, 0o640),
        ("/bin/sh", 0, 0o777),
        ("/bin/busybox", 0, 0o755),
    ):
        stat_out = run_captured(debugfs, "-R", f"stat {debugfs_quote(path)}", raw_img).stdout
        expected = ("User:     0", f"Group:{gid:6}", f"Mode:  0{mode:o}")
        if not all(field in stat_out for field in expected):
            raise RuntimeError(
                f"Inode verification failed for {path} (expected {', '.join(expected)}):\n{stat_out}"
            )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="Build pre-formatted Alpine ext4.vhdx")
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=repo_root / "build" / "portable",
        help="Portable build root (default: build/portable)",
    )
    parser.add_argument(
        "--size-gb",
        type=int,
        default=DEFAULT_VIRTUAL_SIZE_GB,
        help=f"Virtual VHDX size in GiB (default: {DEFAULT_VIRTUAL_SIZE_GB})",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Output VHDX path (default: <build-dir>/assets/alpine-ext4.vhdx)",
    )
    args = parser.parse_args()

    build_dir: Path = args.build_dir
    manifest_path = build_dir / "cache" / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(
            f"Missing {manifest_path}; run tools/portable/fetch_assets.py first."
        )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    alpine_tar = Path(manifest["paths"]["alpine_minirootfs"])

    mke2fs = find_e2fs_tool("mke2fs")
    debugfs = find_e2fs_tool("debugfs")
    dumpe2fs = find_e2fs_tool("dumpe2fs")
    e2fsck = find_e2fs_tool("e2fsck")
    qemu_img = find_qemu_img()

    work_dir = build_dir / "alpine_build"
    work_dir.mkdir(parents=True, exist_ok=True)
    stage_dir = work_dir / "rootfs"
    raw_img = work_dir / "alpine-ext4.raw"
    cmd_file = work_dir / "debugfs_fixup.cmds"
    out_vhdx = args.out or (build_dir / "assets" / "alpine-ext4.vhdx")
    out_vhdx.parent.mkdir(parents=True, exist_ok=True)

    print(f"[stage] Extracting {alpine_tar.name} -> {stage_dir}...")
    metadata = stage_alpine_rootfs(alpine_tar, stage_dir)
    print(f"[stage] Staged {len(metadata)} entries with Linux metadata")

    # Allocate sparse raw ext4 image
    if raw_img.exists():
        raw_img.unlink()
    with raw_img.open("wb") as f:
        f.truncate(args.size_gb * 1024**3)

    # Format ext4 matching WSL's -G 4096 flex_bg layout; assume_storage_prezeroed keeps image sparse
    mkfs_cmd = [
        str(mke2fs),
        "-t", "ext4",
        "-L", "wsl-portable",
        "-b", "4096",
        "-i", "65536",
        "-G", "4096",
        "-m", "0",
        "-J", "size=16",
        "-E",
        "assume_storage_prezeroed=1,root_owner=0:0,lazy_itable_init=0,lazy_journal_init=0",
        "-d", str(stage_dir),
        "-F", "-q",
        str(raw_img),
    ]
    print(f"[mkfs] Formatting {args.size_gb} GiB sparse ext4 image...")
    subprocess.run(mkfs_cmd, check=True)

    print("[fixup] Applying exact Linux uid/gid/mode ownership via debugfs...")
    fixup_ext4_ownership(raw_img, metadata, debugfs, cmd_file)

    print("[verify] Running e2fsck, dumpe2fs, and debugfs inode checks...")
    verify_ext4(raw_img, e2fsck, dumpe2fs, debugfs)
    print("[verify] ext4 filesystem integrity & ownership PASSED")

    tmp_vhdx = out_vhdx.with_suffix(".vhdx.tmp")
    if tmp_vhdx.exists():
        tmp_vhdx.unlink()
    print(f"[vhdx] Converting raw ext4 -> dynamic VHDX ({out_vhdx})...")
    subprocess.run(
        [
            str(qemu_img), "convert",
            "-f", "raw",
            "-O", "vhdx",
            "-o", "subformat=dynamic,block_size=1m",
            str(raw_img), str(tmp_vhdx),
        ],
        check=True,
    )
    tmp_vhdx.replace(out_vhdx)

    check_out = run_captured(qemu_img, "check", out_vhdx).stdout.strip()
    info_out = run_captured(qemu_img, "info", out_vhdx).stdout.strip()

    vhdx_size = out_vhdx.stat().st_size
    vhdx_sha = hashlib.sha256(out_vhdx.read_bytes()).hexdigest()
    print(f"[vhdx] {out_vhdx} ({vhdx_size:,} bytes, sha256={vhdx_sha[:16]}...)")
    print(f"[qemu-img check] {check_out}")
    print(f"[qemu-img info]\n{info_out}")

    # Clean up large sparse raw temp file to save disk space
    raw_img.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
