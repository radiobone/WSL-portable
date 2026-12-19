# WSL Portable (`wsl-portable.exe`)

> A single, self-contained Windows x64 executable that launches a real Linux terminal on **any Windows 10/11 PC with ZERO Administrator privileges, ZERO UAC prompts, ZERO Windows optional features required, ZERO installer, ZERO Windows Service (SCM), ZERO COM/DCOM registration, and ZERO Windows Registry mutations**.

## Overview

`wsl-portable.exe` collapses the WSL client (`wsl.exe`), VM host, DrvFs 9P file server, localhost port relay, and Windows binary interop host into one static C++20 PE32+ executable.

By default (`--backend auto`), it runs an embedded **zero-admin user-mode QEMU x86_64 backend** (`-M q35`, `-accel whpx -accel tcg,thread=multi`):
- **Zero UAC & zero Windows features required**: Double-clicking `wsl-portable.exe` as a standard non-admin user immediately boots Linux inside the same console window.
- **Automatic hardware acceleration + universal fallback**: Automatically uses Windows Hypervisor Platform (`whpx`) when available on the host for near-native speed, and seamlessly falls back to multi-threaded software JIT (`tcg,thread=multi`) on locked-down or unconfigured PCs where no hypervisor feature is enabled.
- **Optional native HCS backend (`--backend hcs`)**: Retains the full in-process Windows Host Compute Service (`computecore.dll` / `AF_HYPERV`) backend on demand, sharing the **exact same Linux kernel and `ext4.vhdx` disk image** seamlessly across backends.

Appended as a SHA-256-verified zstd PE overlay (`WSLPORT1`), the single `.exe` bundles:

- **Linux Kernel (`runtime/kernel`)**: Official upstream `Microsoft.WSL.Kernel` (`6.18.64.2-1`) — empirically verified with built-in `virtio-pci`, `virtio-blk`, `virtio-scsi`, `virtio-net`, `virtio-console`, `ext4`, `9p`/`9pnet_fd`, and `binfmt_misc` (shared across both QEMU and HCS!).
- **Zero-Admin Guest Init (`runtime/initrd-portable.img`)**: Compact static `x86_64-unknown-linux-musl` `portable_init` speaking the exact WSL2 wire protocol over a token-authenticated loopback TCP bridge.
- **Zero-Admin Windows VMM (`runtime/qemu/`)**: `qemu-system-x86_64.exe` (`whpx` + `tcg` + `slirp` + `vhdx` + `q35`) + minimal direct-boot firmware (`bios-256k.bin` + `linuxboot_dma.bin`, ~96 KiB compressed) + any required runtime DLLs.
- **Upstream HCS Init (`runtime/initrd.img`)**: Upstream `src/linux/init` statically cross-compiled for optional `--backend hcs`.
- **Default Distro (`distros/default/ext4.vhdx`)**: Pre-formatted Alpine Linux 3.25.1 rootfs (64 GiB dynamic VHDX, ~3.6 MiB compressed, zero OOBE wait).

### Binary Size Profile

| Build Flavor | Bundled VMM | Final `wsl-portable.exe` Size |
|---|---|---|
| **GitHub Actions CI (Slim Release)** | Slim headless `--static` (0 DLLs) or 7-DLL MSYS2 UCRT64 `qemu-system-x86_64.exe` (~3.5–4.3 MiB zstd-19) + 96 KiB firmware | **~25 MiB** |
| **Local macOS/Linux Dev Build (Default)** | Prebuilt official MSYS2 UCRT64 `qemu-system-x86_64.exe` + 102-DLL recursive closure (38.97 MiB zstd-9 / 32.77 MiB zstd-19) | **~54–60 MiB** |
| **HCS-Only Opt-Out (`--no-qemu`)** | None (uses Windows HCS `computecore.dll` only) | **~21 MiB** |

All state, distro metadata (`distros.json`), configuration (`wslconfig.ini`), and VHDX files stay inside a single portable folder next to `wsl-portable.exe`—copy it onto a USB drive or another folder and it keeps working.

### What Works Out of the Box (Zero Admin)

- **Zero UAC & zero Windows Firewall prompts**: Control/data bridge binds strictly to `127.0.0.1` with a cryptographic 64-bit per-VM session token.
- **Full interactive VT/ConPTY terminal**: UTF-8, dynamic `TIOCSWINSZ` resize, piped stdin/stdout/stderr, accurate exit codes.
- **Multi-terminal sharing**: Per-folder Medium-IL named pipe (`\\.\pipe\wsl-portable-<hash>`) — opening a 2nd/3rd window attaches immediately to the running VM with zero UAC.
- **Zero-admin outbound NAT networking**: Built-in QEMU SLIRP user-mode networking (`apk add`, `curl`, `git` work immediately with no HNS switch or Admin rights), plus offline `networkingMode=none`.
- **Zero-admin DrvFs (`/mnt/c`, `/mnt/d`, ...)**: In-process C++20 **9P2000.L server** (`Plan9Server`) inside `wsl-portable.exe` serving host Windows drives directly to Linux `mount -t 9p trans=fd` (read/write Windows files, `cd /mnt/c/Users/...`).
- **Automatic `localhost` TCP port forwarding**: Guest listeners forwarded on `127.0.0.1` / `::1`.
- **Linux-to-Windows binary interop**: Run `notepad.exe`, `cmd.exe`, `powershell.exe` from Linux via `binfmt_misc` + `WSLENV` forwarding.
- **Zero redistributable DLL dependencies on `wsl-portable.exe`**: Static CRT (`/MT` on MSVC, `-static` on Zig) + vendored single-file zstd decoder; imports only inbox Windows OS DLLs.

---

## Windows Requirements

| Requirement | Default Zero-Admin Mode (`--backend auto` / `user`) | Optional HCS Mode (`--backend hcs`) |
|---|---|---|
| **OS** | **Any Windows 10 or Windows 11 x64** | Windows 10 (build `19041`+) or Windows 11 x64 |
| **Privileges** | **Standard non-admin user — ZERO UAC!** | Administrator (auto-prompts UAC for VM host; secondary terminals remain Medium-IL) |
| **Windows Features** | **NONE required** (uses `whpx` automatically if Windows Hypervisor Platform is enabled; falls back to multi-threaded `tcg` otherwise) | **Virtual Machine Platform** (`dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart`) |
| **Not Required** | No Admin, no UAC, no Hyper-V, no VMP, no WSL1/WSL2 Windows features, no MSI/MSIX, no Store, no `WSLService`, no Registry writes | No MSI/MSIX, no Store, no `WSLService`, no COM registration, no WSL1 `lxcore`, no `system.vhd` |

---

## Usage & Double-Click Experience

### Double-Clicking `wsl-portable.exe`

1. **First run**: Extracts `runtime/kernel`, `runtime/initrd-portable.img`, `runtime/initrd.img`, `runtime/qemu/*`, and `distros/default/ext4.vhdx` into `wsl-portable-data\` beside the executable (or falls back automatically to `%LOCALAPPDATA%\wsl-portable\` if the executable directory is read-only, e.g. `Program Files` or read-only media).
2. **Subsequent runs**: Verifies the 64-byte footer + `.payload-manifest.json` hash and skips extraction in <1 ms. User data in `distros/default/ext4.vhdx` is marked extract-once and is **never overwritten** when upgrading `wsl-portable.exe` (only updated runtime assets refresh automatically).
3. **Interactive shell (zero UAC)**: Launches the zero-admin QEMU backend directly in the same console window (auto-selecting `whpx` or `tcg,thread=multi`), boots the Linux kernel (~1–2.5 s), and drops straight into an interactive Alpine login shell. Double-clicking again attaches a second terminal immediately to the same running VM.
4. **Error handling**: If an unexpected startup error occurs when launched via double-click, the window prints actionable diagnostics and pauses before closing.

### Portable Directory Layout & Sidecar Overrides

Data directory resolution priority:
1. `--data-dir <path>` CLI option
2. `WSL_PORTABLE_DATA` environment variable
3. `<exe_dir>\wsl-portable-data\` (when writable)
4. `%LOCALAPPDATA%\wsl-portable\` (fallback for read-only locations)

```text
<exe_dir>\
  wsl-portable.exe
  kernel                     (optional sidecar override — takes precedence over embedded kernel)
  initrd-portable.img        (optional sidecar override for zero-admin QEMU initrd)
  initrd.img                 (optional sidecar override for HCS initrd)
  wslconfig.ini              (optional sidecar config — takes precedence over dataDir\wslconfig.ini)
  wsl-portable-data\
    distros.json             (portable replacement for HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss)
    wslconfig.ini            (VM resource & backend configuration)
    runtime\
      kernel
      initrd-portable.img
      initrd.img
      qemu\
        qemu-system-x86_64.exe
        bios-256k.bin
        linuxboot_dma.bin
        (*.dll if dynamic)
      .payload-manifest.json
    distros\
      default\
        ext4.vhdx
    tmp\
```

Sidecar overrides are also checked under `<exe_dir>\runtime\` (including `<exe_dir>\runtime\qemu\...`) and `<exe_dir>\tools\`.

### Command-Line Reference

`wsl-portable.exe` mirrors standard `wsl.exe` arguments plus portable-specific flags:

```text
# Launch shells and Linux commands (zero UAC by default)
wsl-portable.exe                              Launch default distro login shell
wsl-portable.exe ~                            Launch login shell in Linux $HOME
wsl-portable.exe ls -la                       Run command via default shell
wsl-portable.exe -- ls -la                    Pass all remaining tokens directly to shell
wsl-portable.exe -e /bin/sh -c "uname -a"     Execute binary directly without login shell
wsl-portable.exe -d <Distro> -u <User>        Select distribution and Linux user
wsl-portable.exe --cd <Directory>             Set working directory (Linux path, Windows path, or ~)
wsl-portable.exe --shell-type <mode>          Shell mode: standard | login | none

# Distribution & VM management
wsl-portable.exe -l, --list [-v|--verbose] [-q|--quiet] [--running] [--all] [-o|--online]
wsl-portable.exe -s, --set-default <Distro>   Set default distribution
wsl-portable.exe --import-in-place <Distro> <File.vhdx>
wsl-portable.exe --import <Distro> <InstallDir> <File.vhdx> --vhd [--version 2]
wsl-portable.exe --export <Distro> <OutFile.vhdx> --vhd [--format vhd]
wsl-portable.exe --unregister <Distro>        Unregister distribution (preserves external import-in-place files)
wsl-portable.exe --install [Distro] [-d <Distro>] [-n|--no-launch]
wsl-portable.exe -t, --terminate <Distro>     Terminate a running distribution
wsl-portable.exe --shutdown                   Gracefully shut down the portable VM
wsl-portable.exe --status                     Display portable paths, active backend, and VM status
wsl-portable.exe -v, --version                Print version information
wsl-portable.exe -h, --help                   Show usage help

# Portable-specific global options
--backend <auto|user|hcs>                     Select VM backend (default: auto -> zero-admin QEMU; hcs opts into elevated HCS)
--data-dir <Path>                             Override portable data directory
--extract-only                                Extract bundled assets and exit (no VM boot / no UAC)
--no-elevate                                  Disable automatic UAC relaunch (relevant only for --backend hcs)
--debug-console                               Attach kernel COM1 serial debug console
--force                                       Force immediate VM/distro termination
```

### Configuration (`wslconfig.ini`)

Place a `wslconfig.ini` (or `.wslconfig`) next to `wsl-portable.exe` or inside `wsl-portable-data\wslconfig.ini`:

```ini
[wsl2]
# VM backend: auto | user | hcs (default: auto -> zero-admin QEMU WHPX/TCG with zero UAC).
backend=auto

# VM RAM (supports B/KB/MB/GB/TB). Default: 50% of host RAM, clamped to [512MB, 8GB], 2MB-aligned.
memory=4096MB

# Virtual CPU count. Default: max(1, host logical CPUs / 2).
processors=4

# Networking mode: nat | none (default: nat; zero-admin SLIRP under QEMU, HNS switch under HCS).
networkingMode=nat

# Forward guest TCP listeners on 127.0.0.1 / ::1 (default: true).
localhostForwarding=true

# Mount Windows fixed drives at /mnt/<drive> (in-process 9P2000.L under QEMU, HCS Plan9 under HCS; default: true).
drvfs=true

# Enable kernel COM1 serial debug console (default: false).
debugConsole=false

# Swap size (default: 0; no system.vhd swap setup in minimal portable mode).
swap=0

# Idle shutdown timeout in milliseconds (default: 60000).
vmIdleTimeout=60000

# Optional overrides:
# kernel=C:\\path\\to\\custom-kernel
# kernelCommandLine=loglevel=7
# autoMemoryReclaim=disabled   # disabled | gradual | dropcache
# dnsTunneling=false
```

---

## Architecture

`wsl-portable.exe` keeps upstream Microsoft WSL source files completely untouched and lives cleanly under [`src/portable/`](src/portable/) and [`tools/portable/`](tools/portable/):

```text
src/portable/
├── PROTOCOL_SPEC.md          # Byte-exact ABI, HvSocket, GNS, DrvFs, binfmt & localhost protocol spec
├── CMakeLists.txt            # Standalone CMake build (MSVC /MT + Clang/MinGW + POSIX CTest)
├── common/
│   ├── WslProtocolTypes.h    # Binary-identical wire structs/enums (54 structs, 114 message types) + MessageWriter/Reader
│   ├── Interfaces.h          # Shared contracts for Result<T>, IPortableVm, VmConfig and ClientTransportInfo
│   ├── SocketUtils.h         # Windows and POSIX socket operations for QEMU, 9P and localhost forwarding
│   ├── StringUtils.h         # ASCII comparisons and Windows command-line quoting
│   ├── Utf8.*                # UTF-8, Windows wide strings and filesystem paths
│   ├── PortablePaths.*       # Data-dir priority resolution, nested runtime/qemu lookup, SHA-256 pipe/mutex naming
│   ├── PortableConfig.*      # INI parser/serializer, VmBackendMode and RAM/CPU defaults
│   ├── DistroStore.*         # Atomic JSON persistence (distros.json) replacing HKCU\...\Lxss
│   └── Sha256.*              # Standalone FIPS 180-4 SHA-256
├── payload/
│   ├── PayloadFormat.h       # WSLPORT1 v1 PE-overlay binary format (up to 256 x 128 B entries + 64 B hashed footer)
│   └── PayloadExtractor.*    # Streaming zstd/raw extractor supporting nested runtime/qemu/* & warm-launch manifest
├── guest/
│   └── portable_init.cpp     # Static x86_64-musl guest init speaking exact WSL2 protocol over loopback TCP bridge
├── vm/
│   ├── BridgeProtocol.h      # 16-byte token-authenticated guest/client loopback TCP bridge wire header
│   ├── QemuPortableVm.*      # Default zero-admin IPortableVm (WHPX + TCG fallback, QMP virtio-scsi hotplug, Win32 Job Object)
│   ├── QemuInternal.h        # Internal QEMU bridge and command-line declarations shared with tests
│   ├── Plan9Server.*         # Cross-platform in-process 9P2000.L DrvFs server (/mnt/c, /mnt/d, ... with zero Admin)
│   ├── HcsApi.*              # Dynamic LoadLibraryExW loader for optional --backend hcs
│   ├── HcsSchema.*           # Cross-platform HCS (2.7 Win11 / 2.3 Win10), SCSI, Plan9, HNS & GNS JSON builders/parsers
│   ├── HvSocket.*            # Overlapped AcceptEx & ConnectEx over AF_HYPERV (optional HCS backend)
│   ├── NatNetworking.*       # Dedicated "WSL-Portable" HNS ICS NAT switch (optional HCS backend)
│   └── PortableVm.*          # Optional HCS IPortableVm implementation
├── session/
│   ├── Channel.*             # Exact SocketChannel framing (shared unchanged across QEMU and HCS)
│   ├── WslGuestSession.*     # ISessionHost driving mini_init -> GNS -> localhost -> distro init -> 5-socket launch
│   ├── ConsoleTerminal.*     # Interactive VT/ConPTY terminal relay, resize, pipe redirection, ExitStatus echo ACK
│   ├── NtInterop.*           # 4-socket binfmt Windows .exe launcher with ConPTY / pipe bridging
│   ├── LocalhostRelay.*      # Guest port tracker -> host 127.0.0.1 / ::1 TCP forwarder (Windows & POSIX)
│   └── SessionMux.*          # Per-folder Medium-IL named pipe + mutex server/client (tcp-bridge & hvsocket)
├── cli/
│   ├── CliParser.*           # wsl.exe-compatible CLI parser + `--backend auto|user|hcs`
│   ├── Elevation.*           # Preflight checks, opt-in HCS UAC elevation (never triggered under auto/user), pause helper
│   ├── DistroOps.*           # --list/--online/--import/--import-in-place/--export/--unregister/--status
│   └── main.cpp              # UTF-8 entry point wiring CLI -> extraction -> backend selection -> SessionMux/VM -> terminal
├── resources/
│   ├── wsl-portable.manifest # Win10/11 compat GUIDs, activeCodePage=UTF-8, longPathAware, asInvoker
│   └── wsl-portable.rc       # Embeds Images/wsl.ico, manifest, and VERSIONINFO
├── third_party/
│   ├── zstd/                 # Vendored Meta zstd 1.5.7 single-file decoder (zstddeclib.c)
│   └── nlohmann/json.hpp     # Vendored nlohmann/json 3.12.0
└── tests/                    # Host unit tests + live QEMU E2E suite (protocol, core, plan9, qemu_bridge, vm_schema, cli, e2e)
```

See [`src/portable/PROTOCOL_SPEC.md`](src/portable/PROTOCOL_SPEC.md) for the full wire-level handshake specification.

---

## Building from Source

### 1. macOS / Linux Cross-Build (One Command)

Prerequisites:
- **macOS (Homebrew)**: `brew install zig llvm@21 lld@21 e2fsprogs qemu cmake ninja zstd`
- **Ubuntu/Debian**: `sudo apt-get install clang lld llvm e2fsprogs qemu-utils zstd cmake ninja-build` + [Zig](https://ziglang.org/)

Build all assets (including `initrd-portable.img` and staged Windows QEMU runtime), run all host unit tests, compile the Windows x64 `.exe`, pack the PE overlay, and verify PE imports + SHA-256 round-trip:

```bash
python3 tools/portable/build.py --test --pack
# Output: build/portable/wsl-portable.exe (zero-admin, ready to double-click on any Windows 10/11 x64 PC)
```

Useful orchestrator flags:

```bash
python3 tools/portable/build.py --assets-only                # Fetch/build kernel, initrds, alpine-ext4.vhdx, and QEMU runtime
python3 tools/portable/build.py --qemu-dir <slim-qemu-dir>   # Pack using a prebuilt slim/static Windows QEMU (~25 MiB output)
python3 tools/portable/build.py --no-qemu --pack             # Opt out of QEMU runtime (HCS-only ~21 MiB output)
python3 tools/portable/build.py --test-only                  # Run host tests using existing assets
python3 tools/portable/build.py --skip-assets --pack         # Rebuild Windows .exe & re-pack using cached assets
python3 tools/portable/build.py --no-pack                    # Build unpacked Windows PE binary only
python3 tools/portable/build.py --clean                      # Clean compile outputs (keeps download cache)
python3 tools/portable/build.py --clean-all                  # Remove entire build/portable/ directory
```

`--build-dir <dir>` puts build outputs and cached downloads under `<dir>`. The live QEMU test looks in `<dir>/assets` and reports a skip if required assets or QEMU are missing. When configuring CMake directly, pass `-DWSL_PORTABLE_ASSETS_DIR=<dir>/assets` to use the same files.

Keep the input to `build.py --qemu-dir` separate from the staging directory at `<dir>/assets/qemu`. To reuse an already staged runtime and disk images, run `build.py --skip-assets --pack` with the same build directory.

### 2. Native Windows Build (MSVC CMake)

Requires Visual Studio 2022/2025 (C++20 desktop workload), CMake ≥ 3.20, and staged assets under `build/portable/assets/` (`kernel`, `initrd.img`, `initrd-portable.img`, `alpine-ext4.vhdx`, and `qemu/` via `tools/portable/fetch_qemu.py`):

```powershell
cmake -S src/portable -B build/portable/msvc -A x64 -DWSL_PORTABLE_BUILD_TESTS=ON
cmake --build build/portable/msvc --config Release --parallel
ctest --test-dir build/portable/msvc -C Release --output-on-failure

# Pack the self-contained zero-admin wsl-portable.exe
python tools/portable/pack_exe.py `
  --exe build/portable/msvc/Release/wsl-portable.exe `
  --kernel build/portable/assets/kernel `
  --initrd build/portable/assets/initrd.img `
  --portable-initrd build/portable/assets/initrd-portable.img `
  --qemu-dir build/portable/assets/qemu `
  --vhdx build/portable/assets/alpine-ext4.vhdx `
  --level 19 `
  --out build/portable/wsl-portable.exe
```

### 3. GitHub Actions CI

[`.github/workflows/build-portable.yml`](.github/workflows/build-portable.yml) runs automatically on pushes/PRs touching `src/portable/`, `src/linux/`, `src/shared/`, or `tools/portable/` (and via manual `workflow_dispatch`):

1. **`build-assets` (`ubuntu-24.04`)**: Downloads upstream kernel/LinuxSdk/Alpine, builds `initrd.img`, `initrd-portable.img`, and `alpine-ext4.vhdx`, and runs POSIX host unit tests.
2. **`build-qemu-win` (`windows-2025`, cached)**: Compiles an ultra-slim headless Windows `x86_64` `qemu-system-x86_64.exe` (`whpx` + `tcg` + `slirp` + `vhdx`, `--static` 0-DLL or minimal 7-DLL fallback) via MSYS2 UCRT64, verifies PE32+ imports + `--version` + `-accel help` (`whpx` & `tcg`), and stages `bios-256k.bin` + `linuxboot_dma.bin` (~3.5–4.3 MiB zstd-19 total).
3. **`build-windows` (`windows-2025`)**: Builds `wsl-portable.exe` with native MSVC `/MT`, runs Windows CTest suites, enforces inbox-only DLL imports via `dumpbin /DEPENDENTS`, packs the zero-admin ~25 MiB PE overlay, runs Windows CLI & zero-admin extraction smoke tests (`--version`, `--help`, `--extract-only`, `--list`, `--status`), and uploads the ready-to-run `wsl-portable-x64` artifact.
