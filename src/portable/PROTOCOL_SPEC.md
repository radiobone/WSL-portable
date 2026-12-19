# WSL Portable Wire Protocol Specification

> **Status**: Byte-exact specification verified directly against upstream `src/shared/inc/lxinitshared.h`, `src/shared/inc/SocketChannel.h`, `src/shared/inc/message.h`, `src/linux/init/*.cpp`, and `src/windows/{common,service/exe,wslrelay}/*.cpp`.
>
> **Companion Artifacts**:
> - Portable wire definitions & serializer: [`src/portable/common/WslProtocolTypes.h`](common/WslProtocolTypes.h) (namespace `wsl::portable::proto`)
> - Compile-time ABI & round-trip test suite: [`src/portable/tests/test_protocol_layout.cpp`](tests/test_protocol_layout.cpp) (verified byte-identical to upstream `src/shared/inc/lxinitshared.h` across `arm64-apple-darwin`, `x86_64-linux-musl`, and `x86_64-windows-gnu`).

---

## 1. Transport, Addressing & VM Boot Preconditions

### 1.1 HvSocket (`AF_HYPERV`) Addressing

All control, I/O, DrvFs 9P, GNS, localhost relay, and interop channels run over Hyper-V sockets (`AF_HYPERV` = `34`, `SOCK_STREAM` = `1`, `HV_PROTOCOL_RAW` = `1`) on Windows, and `AF_VSOCK` (`VMADDR_CID_HOST = 2`) inside the Linux guest (`src/windows/common/hvsocket.cpp`, `src/linux/init/util.cpp`).

```cpp
// Windows SOCKADDR_HV (36 bytes, from <hvsocket.h>)
struct SOCKADDR_HV {
    ADDRESS_FAMILY Family;   // AF_HYPERV (34)
    USHORT         Reserved; // 0
    GUID           VmId;     // Utility VM RuntimeId (GUID passed to HcsCreateComputeSystem)
    GUID           ServiceId;// HV_GUID_VSOCK_TEMPLATE with Data1 = port
};
```

- **VSOCK GUID template** (`HV_GUID_VSOCK_TEMPLATE`):
  `{00000000-facb-11e6-bd58-64006a7986d3}` (`Data1 = port`, `Data2 = 0xFACB`, `Data3 = 0x11E6`, `Data4 = {0xBD, 0x58, 0x64, 0x00, 0x6A, 0x79, 0x86, 0xD3}`).
  Example: Port `50000` (`0xC350`) encodes as `{0000c350-facb-11e6-bd58-64006a7986d3}`.
- **Required Win32 socket options** (`src/windows/common/hvsocket.cpp:54-160`):
  - **Host Listen**: `socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW)` -> `setsockopt(s, HV_PROTOCOL_RAW, HVSOCKET_CONNECTED_SUSPEND, &one, sizeof(one))` (where `HVSOCKET_CONNECTED_SUSPEND = 4`, `ULONG one = 1`) -> `bind()` to `{AF_HYPERV, 0, VmId, ServiceId}` -> `listen(s, SOMAXCONN)`.
  - **Host Connect** (to guest-bound ephemeral ports): `socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW)` -> `setsockopt(HVSOCKET_CONNECTED_SUSPEND = 1)` -> `bind()` to `{AF_HYPERV, 0, HV_GUID_WILDCARD, HV_GUID_ZERO}` -> async `ConnectEx()` (with timeout / cancel event) -> `setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0)`.
  - **Timeouts**: Default `SO_RCVTIMEO` = `30,000 ms` (`kHvSocketTimeoutSeconds = 30`) on control channels; `0` (infinite) on long-lived relay/notify/stdio streams.

### 1.2 Well-Known & Ephemeral HvSocket Port Table

| Port | Constant (`lxinitshared.h`) | Listener | Purpose |
|---|---|---|---|
| `50000` | `LX_INIT_UTILITY_VM_INIT_PORT` | **Host** | Primary utility VM accept port (`mini_init`, notify, GNS, localhost, distro `/init`) |
| `50001` | `LX_INIT_UTILITY_VM_PLAN9_PORT` | Host | System Plan9 shares (GPU drivers/libs; unused when `MountGpuShares=false`) |
| `50002` | `LX_INIT_UTILITY_VM_PLAN9_DRVFS_PORT` | **Host** | Non-elevated DrvFs 9P2000.L server (`/mnt/c`, etc.) |
| `50003` | `LX_INIT_UTILITY_VM_PLAN9_DRVFS_ADMIN_PORT` | **Host** | Elevated DrvFs 9P2000.L server (when running as Admin) |
| `50004` | `LX_INIT_UTILITY_VM_VIRTIOFS_PORT` | Host | Dynamic VirtioFS share requests (unused when `LxInitFeatureVirtIoFs` is clear) |
| `50005` | `LX_INIT_UTILITY_VM_CRASH_DUMP_PORT` | Host | Guest crash dump collector (only if `WSL_ENABLE_CRASH_DUMP=1` on cmdline) |
| `50006` | `LX_INIT_UTILITY_VM_PLAN9_PLUGIN_PORT` | Host | Plugin folder mounts (`LxMiniInitMountFolder`, unused in portable mode) |
| Ephemeral | `LX_GNS_SET_PORT_LISTENER.HvSocketPort` | **Guest** | `localhost` TCP relay data connections (`LX_INIT_START_SOCKET_RELAY`) |
| Ephemeral | `LX_INIT_CONFIGURATION_INFORMATION_RESPONSE.Plan9Port` | **Guest** | Guest-side Plan9 server (`\\wsl.localhost\<distro>`); `0xFFFFFFFF` if disabled |
| Ephemeral | `LX_INIT_CONFIGURATION_INFORMATION_RESPONSE.InteropPort` | **Guest** | Distro-level `binfmt` NT interop listener; `0xFFFFFFFF` if disabled |
| Ephemeral | `LX_INIT_CREATE_SESSION_RESPONSE.Port` | **Guest** | Per-session leader channel (`LX_INIT_CREATE_PROCESS_UTILITY_VM`) |
| Ephemeral | `RESULT_MESSAGE<uint32_t>.Result` (from CreateProcess) | **Guest** | 5-socket (or 6-socket if OOBE) per-process relay listener |
| Ephemeral | `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM.Port` | **Guest** | 4-socket `binfmt` Windows-process I/O & control listener |

### 1.3 Mandatory Kernel Command Line & HCS Boot Preconditions

Upstream `src/linux/init/main.cpp:4078` dispatches PID 1 into `mini_init` **ONLY** when `WSL_ROOT_INIT` is present in PID 1's environment (set by the Linux kernel from `KEY=VALUE` kernel command-line tokens):

```cpp
// src/linux/init/main.cpp:4078
if (getpid() != 1 || !getenv("WSL_ROOT_INIT")) {
    return WslEntryPoint(Argc, Argv); // WRONG if booting mini_init!
}
```

Required LinuxDirect kernel command line (`src/windows/service/exe/WslCoreVm.cpp:1482`, `src/windows/common/helpers.cpp:783`):

```text
initrd=\initrd.img WSL_ROOT_INIT=1 panic=-1 nr_cpus=<N> hv_utils.timesync_implicit=1 printk.devkmsg=on page_reporting.page_reporting_order=9 pty.legacy_count=0
```

- **DO NOT** omit `initrd=\initrd.img` or `WSL_ROOT_INIT=1`.
- **DO NOT** pass `WSL_ENABLE_CRASH_DUMP=1` unless also listening on port `50005`.
- **HCS `Devices` required**:
  - `"Scsi": { "0": {} }` (distro `ext4.vhdx` hot-attached to SCSI controller `0`, LUN `0..63`)
  - `"HvSocket": { "HvSocketConfig": { "DefaultBindSecurityDescriptor": "D:P(A;;FA;;;WD)", "DefaultConnectSecurityDescriptor": "D:P(A;;FA;;;WD)" } }` (or user SID SDDL matching `HcsVirtualMachineBackend.cpp`)
  - `"Plan9": {}` (when using HCS built-in Plan9 server for DrvFs; see Section 7.2)
  - `"NetworkAdapters": {}` (when using HNS NAT networking; see Section 6)

---

## 2. Framing, ABI Rules & `SocketChannel` State Machine

### 2.1 Binary ABI Rules

- **Byte order**: Little-endian (`x86_64` host <-> `x86_64` Linux guest).
- **Struct packing**: **NO `#pragma pack`**. All structs use natural C/C++ ABI alignment. Every field in `src/shared/inc/lxinitshared.h` avoids `long`/`size_t`, so SysV LP64 (`x86_64-linux-musl`) and Windows LLP64 (`x86_64-windows-gnu` / MSVC x64) produce **100% identical** `sizeof`, `alignof`, and field `offsetof` values (verified by `test_protocol_layout.cpp`).
- **Maximum message size**: `16 MiB` (`16 * 1024 * 1024` bytes, `src/shared/inc/socketshared.h:67`). Any message with `MessageSize < sizeof(MESSAGE_HEADER)` (16) or `MessageSize > 16 MiB` is rejected.
- **Framing on stream sockets**: Each message begins with a 16-byte `MESSAGE_HEADER`. The receiver reads 16 bytes (looping until complete or EOF), validates `MessageSize >= 16 && MessageSize <= 16 MiB`, then reads the remaining `MessageSize - 16` bytes (`src/shared/inc/socketshared.h:35-100`).

### 2.2 `MESSAGE_HEADER` (16 bytes)

| Offset | Size | Field | Type | Description |
|---:|---:|---|---|---|
| `0` | `4` | `MessageType` | `LX_MESSAGE_TYPE` (`uint32_t`) | Message discriminator (`0..113`) |
| `4` | `4` | `MessageSize` | `uint32_t` | Total bytes on wire **including** this 16-byte header |
| `8` | `4` | `TransactionId` | `uint32_t` | Sequence number (if `Step == 0`) OR Transaction ID (if `Step >= 1`) |
| `12` | `4` | `TransactionStep` | `TRANSACTION_STEP` (`uint32_t`) | `0 = NONE`, `1 = REQUEST`, `2 = FIRST_REPLY`, `3+ = subsequent` |

### 2.3 CRITICAL: Transaction vs Non-Transaction vs Raw Socket Rules

`src/shared/inc/SocketChannel.h:173-475` implements **two mutually exclusive framing modes** plus raw writes on non-`SocketChannel` sockets. Mixing them causes **silent hangs** or `EINVAL`/`E_UNEXPECTED` disconnects:

1. **Non-Transaction (`SocketChannel::SendMessage` / `ReceiveMessage`)**:
   - `TransactionStep = 0` (`TRANSACTION_STEP::NONE`).
   - `TransactionId` is a **1-based per-channel monotonic counter (`1, 2, 3, ...`)**, tracked **separately** for outbound sends (`++m_sendSequenceNumber`) and inbound receives (`++m_receiveSequenceNumber`).
   - Receiver asserts `Header.TransactionId == ++m_receiveSequenceNumber` and throws `EINVAL` on mismatch, **except** when `IgnoreSequenceNumbers()` is enabled (only on the per-process `TerminalControl` socket `[3]`).
2. **Transaction (`SocketChannel::StartTransaction` / `Transaction()` / `ReceiveTransaction()`)**:
   - Initiator assigns `TransactionId = m_nextTransactionId++` (**0-based per-channel counter: `0, 1, 2, ...`**).
   - Initial request carries `TransactionStep = 1` (`TRANSACTION_STEP::REQUEST`).
   - Responder replies with the **exact same `TransactionId`** and `TransactionStep = 2` (`TRANSACTION_STEP::FIRST_REPLY`), incrementing `TransactionStep` (`3, 4, ...`) for multi-step transactions.
   - **SILENT-HANG TRAP**: A peer blocked in `ReceiveTransaction()` **silently skips and discards** any incoming message with `TransactionStep == 0`! Conversely, sending `TransactionStep == 1` to a peer calling `ReceiveMessage()` is ignored/buffered as an unexpected transaction.
3. **Raw Socket Writes (no `SocketChannel`)**:
   - Some sockets write structs directly via `send()`/`write()` without `SocketChannel`. These carry `TransactionId = 0` and `TransactionStep = 0` (always fixed at 0, never incremented):
     - `m_notifyChannel` (`LX_MINI_INIT_CHILD_EXIT_MESSAGE`, guest -> host)
     - `binfmt` NT-interop `Sockets[3]` (`LX_INIT_CREATE_PROCESS_RESPONSE`, `LX_INIT_WINDOW_SIZE_CHANGED`, `LX_INIT_PROCESS_EXIT_STATUS`)
     - `localhost` data relay (`LX_INIT_START_SOCKET_RELAY`, host -> guest)

### 2.4 String Table, Offset & Array Encoding Rules

- **Payload start offset**: Variable-length data written by `MessageWriter<T>` starts at `offsetof(T, Buffer)` (or `offsetof(T, Content)`), **NOT** `sizeof(T)` (`src/shared/inc/message.h:43`).
  - Watch structs with tail padding after `Buffer`:
    - `LX_INIT_CREATE_PROCESS_UTILITY_VM`: `offsetof(Buffer) == 60`, `sizeof == 64` (first string starts at byte `60`).
    - `LX_MINI_INIT_IMPORT_RESULT`: `offsetof(Buffer) == 54`, `sizeof == 56` (first string starts at byte `54`).
  - `MessageWriter::Span()` zero-pads total wire length to at least `sizeof(T)` (`message.h:187-191`) because receivers validate `Span.size() >= sizeof(T)`.
- **Standard `*Offset` / `*Index` fields**: Byte offset from **byte `0` of `MESSAGE_HEADER`**. Value `0` means unset/empty string.
- **NUL-terminated UTF-8 strings**: Written as `[utf8 bytes]['\0']`. Empty explicit string writes 1 byte `0x00` and stores its nonzero offset.
- **Length-prefixed string arrays** (`WriteStringArray` / `ArrayFromSpan`, `src/shared/inc/message.h:152-180`):
  - Used for `CommandLineOffset`, `EnvironmentOffset`, and `NtEnvironmentOffset` in `LX_INIT_CREATE_PROCESS_UTILITY_VM` (and `CommandLineIndex` in `CREATE_PROCESS_MESSAGE`).
  - Wire format: zero or more entries of `[int32_t byteLen][byteLen UTF-8 bytes, NO NUL terminator]`, terminated by `[int32_t(-1)]` (`0xFF 0xFF 0xFF 0xFF`).
  - Empty array encodes as 4 bytes: `FF FF FF FF`.
- **Raw binary blobs**: `LX_MINI_INIT_CONFIG_MESSAGE` encodes `EntropySize` (`4096`) raw random bytes at `EntropyOffset` (no NUL terminator).
- **Inline tail strings (no offset field)**:
  - `LX_INIT_GUEST_CAPABILITIES::Buffer` (offset `40`): NUL-terminated kernel release string (e.g. `"6.18.64.2-microsoft-standard-WSL2\0"`).
  - `LX_GNS_INTERFACE_CONFIGURATION::Content` (offset `16`): NUL-terminated UTF-8 JSON.
  - `LX_GNS_NOTIFICATION::Content` (offset `32`): NUL-terminated UTF-8 JSON.
  - `LX_GNS_RESULT::Buffer` (offset `20`): Optional NUL-terminated error detail (often empty, `MessageSize == 20`).
- **SPECIAL EXCEPTION — `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM` (`binfmt.cpp:916-940`, `interop.cpp:46-73`)**:
  - Embedded `Common` (`LX_INIT_CREATE_NT_PROCESS_COMMON`) starts at **byte `20`** of the message.
  - `Common.FilenameOffset`, `Common.CurrentWorkingDirectoryOffset`, `Common.EnvironmentOffset`, and `Common.CommandLineOffset` are **relative to byte `20` (start of `Common`)**, NOT byte `0`! First string starts at `Common`-relative offset `25` (`offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer) == 25`, i.e., byte `45` of the full message).
  - `Common.CommandLineOffset` is **`Common.CommandLineCount` consecutive NUL-terminated UTF-8 strings** (argv[1..argc-1]), **NOT** a `WriteStringArray`!
  - `Common.EnvironmentOffset` is a **NUL-NUL-terminated** UTF-8 environment block (`"KEY=VAL\0KEY2=VAL2\0\0"`).

---

## 3. Complete Boot, Distro Launch & Process Handshake Sequence

### 3.1 Port `50000` Accept Order (Exact Sequence)

The host **MUST** listen on HvSocket port `50000` before calling `HcsStartComputeSystem`. `mini_init` and distro `/init` connect back to port `50000` in this exact deterministic order (`src/windows/service/exe/WslCoreVm.cpp:474-590`, `src/linux/init/main.cpp:3120-3460`):

```mermaid
sequenceDiagram
    participant H as Windows Host (wsl-portable.exe)
    participant M as Guest mini_init (PID 1)
    participant G as Guest GNS / Localhost
    participant D as Guest Distro /init

    H->>H: Listen HvSocket port 50000 (+ port 50002/50003 Plan9)
    H->>M: HcsStartComputeSystem (kernel + initrd.img + WSL_ROOT_INIT=1)

    M->>H: [Accept #1] m_miniInitChannel (port 50000)
    M->>H: [Accept #2] m_notifyChannel (port 50000)
    M->>H: LX_INIT_GUEST_CAPABILITIES (non-tx, Id=1, Step=0)

    H->>M: LX_MINI_INIT_EARLY_CONFIG_MESSAGE (tx, Id=0, Step=1, no reply)
    G->>H: [Accept #3] gnsChannel (port 50000 — ALWAYS happens, even in None mode!)

    opt NetworkingMode == Nat
        H->>H: Attach HNS vNIC to VM (ModifyNetworkAdapter)
        H->>G: LX_GNS_INTERFACE_CONFIGURATION (tx, Step=1)
        G->>H: LX_GNS_RESULT (tx, Step=2, Result=0)
        H->>G: LX_GNS_NOTIFICATION [Route Add 0.0.0.0/0] (tx, Step=1)
        G->>H: LX_GNS_RESULT (tx, Step=2, Result=0)
        H->>G: LX_GNS_NOTIFICATION [DNS Update] (tx, Step=1)
        G->>H: LX_GNS_RESULT (tx, Step=2, Result=0)
    end

    H->>M: LX_MINI_INIT_CONFIG_MESSAGE (tx, Id=1, Step=1, 4096B entropy, no reply)

    opt PortTrackerType == Relay (2)
        G->>H: [Accept #4] localhostChannel (port 50000)
        G->>H: LX_GNS_SET_PORT_LISTENER (non-tx, Id=1, Step=0, HvSocketPort)
    end

    H->>H: Hot-attach ext4.vhdx to SCSI 0, LUN L (HcsModifyComputeSystem)
    H->>M: LX_MINI_INIT_MESSAGE [LaunchInit] (tx, Id=2, Step=1, no reply on miniInit)

    D->>H: [Accept #5] initChannel (port 50000)
    D->>H: LX_MINI_INIT_CREATE_INSTANCE_RESULT (non-tx, Id=1, Step=0)

    H->>D: LX_INIT_CONFIGURATION_INFORMATION (tx, Id=0, Step=1)
    D->>H: LX_INIT_CONFIGURATION_INFORMATION_RESPONSE (tx, Id=0, Step=2, InteropPort)
    opt InteropPort != 0xFFFFFFFF (connect IMMEDIATELY before CreateSession — guest blocks in UtilAcceptVsock 10s!)
        H->>D: Connect HvSocket(VmId, InteropPort) -> distroInteropChannel
    end

    H->>D: LX_INIT_CREATE_SESSION (tx, Id=1, Step=1, ConsoleId=0)
    D->>H: LX_INIT_CREATE_SESSION_RESPONSE (tx, Id=1, Step=2, SessionPort)
    H->>D: Connect HvSocket(VmId, SessionPort) -> sessionChannel

    H->>D: LX_INIT_CREATE_PROCESS_UTILITY_VM on sessionChannel (tx, Step=1)
    D->>H: RESULT_MESSAGE<uint32_t> (tx, Step=2, ProcessPort)
    H->>D: Connect 5 HvSockets to ProcessPort: [0]In [1]Out [2]Err [3]TermCtrl [4]Ctrl
    D->>H: LX_INIT_PROCESS_EXIT_STATUS on [4] (non-tx, Id=1, Step=0)
    H->>D: Echo LX_INIT_PROCESS_EXIT_STATUS on [4] (non-tx, Id=1, Step=0) [REQUIRED ACK!]
```

### 3.2 Per-Message Channel, Mode & Reply Matrix

| Channel | Direction | Message Struct (`LX_MESSAGE_TYPE`) | Framing Mode | Expected Reply |
|---|---|---|---|---|
| `m_miniInitChannel` (#1) | Guest -> Host | `LX_INIT_GUEST_CAPABILITIES` (`43`) | **Non-Tx** (`Id=1, Step=0`) | None |
| `m_miniInitChannel` (#1) | Host -> Guest | `LX_MINI_INIT_EARLY_CONFIG_MESSAGE` (`36`) | **Tx** (`Step=1`) | None (triggers Accept #3 `gnsChannel`) |
| `m_miniInitChannel` (#1) | Host -> Guest | `LX_MINI_INIT_CONFIG_MESSAGE` (`37`) | **Tx** (`Step=1`) | None (triggers Accept #4 if `Relay`) |
| `m_miniInitChannel` (#1) | Host -> Guest | `LX_MINI_INIT_MESSAGE` (`29`) | **Tx** (`Step=1`) | None on `#1` (triggers Accept #5 `initChannel`) |
| `m_miniInitChannel` (#1) | Host -> Guest | `EJECT_VHD_MESSAGE` (`35`) | **Tx** (`Step=1`) | `RESULT_MESSAGE<int32_t>` (`77`, `Step=2`) |
| `m_miniInitChannel` (#1) | Host -> Guest | `LX_MINI_INIT_MOUNT_MESSAGE` (`38`) | **Tx** (`Step=1`) | `LX_MINI_INIT_MOUNT_RESULT_MESSAGE` (`41`, `Step=2`) |
| `m_notifyChannel` (#2) | Guest -> Host | `LX_MINI_INIT_CHILD_EXIT_MESSAGE` (`45`) | **Raw** (`Id=0, Step=0`) | None |
| `gnsChannel` (#3) | Host -> Guest | `LX_GNS_INTERFACE_CONFIGURATION` (`53`) | **Tx** (`Step=1`) | `LX_GNS_RESULT` (`54`, `Step=2`, `Result==0`) |
| `gnsChannel` (#3) | Host -> Guest | `LX_GNS_NOTIFICATION` (`55`) | **Tx** (`Step=1`) | `LX_GNS_RESULT` (`54`, `Step=2`, `Result==0`) |
| `localhostChannel` (#4) | Guest -> Host | `LX_GNS_SET_PORT_LISTENER` (`58`) | **Non-Tx** (`Id=1, Step=0`) | None |
| `localhostChannel` (#4) | Guest -> Host | `LX_GNS_PORT_LISTENER_RELAY` (`59` Start / `60` Stop) | **Tx** (`Step=1`) | **None** (`localhost.cpp:251` sends without waiting!) |
| `localhost` data sock | Host -> Guest | `LX_INIT_START_SOCKET_RELAY` (`15`) | **Raw** (`Id=0, Step=0`) | Raw TCP byte stream |
| `initChannel` (#5) | Guest -> Host | `LX_MINI_INIT_CREATE_INSTANCE_RESULT` (`33`) | **Non-Tx** (`Id=1, Step=0`) | None |
| `initChannel` (#5) | Host -> Guest | `LX_INIT_CONFIGURATION_INFORMATION` (`5`) | **Tx** (`Step=1`) | `LX_INIT_CONFIGURATION_INFORMATION_RESPONSE` (`6`, `Step=2`) |
| `initChannel` (#5) | Host -> Guest | `LX_INIT_CREATE_SESSION` (`2`) | **Tx** (`Step=1`) | `LX_INIT_CREATE_SESSION_RESPONSE` (`3`, `Step=2`) |
| `initChannel` (#5) | Host -> Guest | `LX_INIT_TIMEZONE_INFORMATION` (`7`) | **Tx** (`Step=1`) | None |
| `initChannel` (#5) | Host -> Guest | `LX_INIT_MOUNT_DRVFS` (`13`) | **Tx** (`Step=1`) | `RESULT_MESSAGE<int32_t>` (`77`, `Step=2`) |
| `initChannel` (#5) | Host -> Guest | `LX_INIT_TERMINATE_INSTANCE` (`14`) | **Tx** (`Step=1`) | `RESULT_MESSAGE<bool>` (`76`, `Step=2`) |
| `sessionChannel` | Host -> Guest | `LX_INIT_CREATE_PROCESS_UTILITY_VM` (`8`) | **Tx** (`Step=1`) | `RESULT_MESSAGE<uint32_t>` (`78`, `Step=2`, `Port`) |
| Process `Sockets[3]` | Host -> Guest | `LX_INIT_WINDOW_SIZE_CHANGED` (`10`) | **Non-Tx** (`Step=0`, seq ignored) | None |
| Process `Sockets[4]` | Guest <-> Host | `LX_INIT_PROCESS_EXIT_STATUS` (`9`) | **Non-Tx** (`Step=0`) | **Host MUST echo back on `[4]`!** |
| Process `Sockets[4]` / `InteropPort` | Guest -> Host | `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM` (`8`) | **Non-Tx** (`Step=0`) | Host connects 4 sockets to `Port` |
| Binfmt `Sockets[3]` | Host -> Guest | `LX_INIT_CREATE_PROCESS_RESPONSE` (`11`) | **Raw** (`Id=0, Step=0`) | None |
| Binfmt `Sockets[3]` | Guest -> Host | `LX_INIT_WINDOW_SIZE_CHANGED` (`10`) | **Raw** (`Id=0, Step=0`) | None |
| Binfmt `Sockets[3]` | Host -> Guest | `LX_INIT_PROCESS_EXIT_STATUS` (`9`) | **Raw** (`Id=0, Step=0`) | None |

### 3.3 Clean VM Shutdown Procedure

1. For each running distro: send `LX_INIT_TERMINATE_INSTANCE` (`Force = false`, or `true` on `--terminate`) on `initChannel` (`Tx` -> `RESULT_MESSAGE<bool>`), then close `initChannel`.
2. Wait for `LX_MINI_INIT_CHILD_EXIT_MESSAGE` on `m_notifyChannel` (or timeout).
3. Optionally send `EJECT_VHD_MESSAGE` (`Lun`) on `m_miniInitChannel` (`Tx` -> `RESULT_MESSAGE<int32_t>`), then detach the SCSI VHD via `HcsModifyComputeSystem` (`RequestType: "Remove"`, `ResourcePath: "VirtualMachine/Devices/Scsi/0/Attachments/<lun>"`).
4. Close `m_miniInitChannel`: `mini_init` exits its `poll()` loop (`src/linux/init/main.cpp:3580+`), SIGKILLs remaining children, calls `sync()`, detaches SCSI disks, and invokes `reboot(RB_POWER_OFF)`.
5. Wait up to ~8 seconds for the HCS compute system termination callback; if timed out, call `HcsTerminateComputeSystem`.

---

## 4. Byte-Exact Wire Struct Layouts

All offsets, sizes, and alignments below are compiler-verified against upstream `src/shared/inc/lxinitshared.h` by `test_protocol_layout.cpp`.

### 4.1 `Guid` (`16` bytes, align `4`)

| Offset | Size | Field | Type |
|---:|---:|---|---|
| `0` | `4` | `Data1` | `uint32_t` |
| `4` | `2` | `Data2` | `uint16_t` |
| `6` | `2` | `Data3` | `uint16_t` |
| `8` | `8` | `Data4` | `uint8_t[8]` |

### 4.2 `RESULT_MESSAGE<T>` (`20` bytes, align `4`)

| Type | `MessageType` | `Header` | `Result` | Tail Pad |
|---|---:|---:|---:|---:|
| `RESULT_MESSAGE<bool>` | `76` (`LxMessageResultBool`) | `0..16` | `16` (`1 B`) | `17..20` (`3 B`) |
| `RESULT_MESSAGE<int32_t>` | `77` (`LxMessageResultInt32`) | `0..16` | `16` (`4 B`) | — |
| `RESULT_MESSAGE<uint32_t>` | `78` (`LxMessageResultUint32`) | `0..16` | `16` (`4 B`) | — |
| `RESULT_MESSAGE<uint8_t>` | `79` (`LxMessageResultUint8`) | `0..16` | `16` (`1 B`) | `17..20` (`3 B`) |

### 4.3 `mini_init` Messages

#### `LX_INIT_GUEST_CAPABILITIES` (`Type = 43`, `sizeof = 40`, align `8`)
| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | |
| `16` | `1` | `SeccompAvailable` | `bool` | |
| `17` | `1` | `Ipv6Available` | `bool` | Followed by **6 bytes padding** (`18..24`) |
| `24` | `8` | `HvPciSwiotlbBase` | `uint64_t` | |
| `32` | `8` | `HvPciSwiotlbSize` | `uint64_t` | |
| `40` | flex | `Buffer[]` | `char[]` | Inline NUL-terminated kernel release string |

#### `LX_MINI_INIT_EARLY_CONFIG_MESSAGE` (`Type = 36`, `sizeof = 56`, align `4`)
| Offset | Size | Field | Type | Portable Value (No `system.vhd`) |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Id=0, Step=1` |
| `16` | `4` | `SwapLun` | `uint32_t` | `0xFFFFFFFF` (no swap) |
| `20` | `4` | `SystemDistroDeviceType` | `LX_MINI_INIT_MOUNT_DEVICE_TYPE` | `0` (`Invalid`) |
| `24` | `4` | `SystemDistroDeviceId` | `uint32_t` | **`0xFFFFFFFF`** (disables system distro) |
| `28` | `4` | `MemoryReclaimMode` | `LX_MINI_INIT_MEMORY_RECLAIM_MODE` | `0` (`Disabled`) or `1` (`Gradual`) |
| `32` | `4` | `DnsTunnelingIpAddress` | `uint32_t` | `0` (network byte order if DNS tunneling) |
| `36` | `1` | `EnableDebugShell` | `bool` | `false` |
| `37` | `1` | `EnableDnsTunneling` | `bool` | `false` |
| `38` | `1` | `EnableSafeMode` | `bool` | `false` |
| `39` | `1` | `DefaultKernel` | `bool` | `true` |
| `40` | `1` | `IsolateDistroCgroup` | `bool` | `true` (followed by **3 bytes padding** `41..44`) |
| `44` | `4` | `KernelModulesDeviceId` | `uint32_t` | `0xFFFFFFFF` |
| `48` | `4` | `HostnameOffset` | `uint32_t` | Offset -> Windows computer name (UTF-8, NUL) |
| `52` | `4` | `KernelModulesListOffset` | `uint32_t` | Offset -> `""` (empty NUL string) |
| `56` | flex | `Buffer[]` | `char[]` | |

#### `LX_MINI_INIT_NETWORKING_CONFIGURATION` (`sizeof = 20`, align `4`)
| Offset | Size | Field | Type | Portable Value |
|---:|---:|---|---|---|
| `0` | `4` | `NetworkingMode` | `LX_MINI_INIT_NETWORKING_MODE` | `1` (`Nat`) or `0` (`None`) |
| `4` | `4` | `PortTrackerType` | `LX_MINI_INIT_PORT_TRACKER_TYPE` | `2` (`Relay`) or `0` (`None`) |
| `8` | `2` | `EphemeralPortRangeStart` | `uint16_t` | `0` (skips sysctl write) |
| `10` | `2` | `EphemeralPortRangeEnd` | `uint16_t` | `0` |
| `12` | `1` | `EnableDhcpClient` | `bool` | **`false`** (MUST be `false` without `system.vhd`!) |
| `13` | `1` | `DisableIpv6` | `bool` | `false` (followed by **2 bytes padding** `14..16`) |
| `16` | `4` | `DhcpTimeout` | `int32_t` | `0` |

#### `LX_MINI_INIT_CONFIG_MESSAGE` (`Type = 37`, `sizeof = 48`, align `4`)
| Offset | Size | Field | Type | Portable Value |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Id=1, Step=1` |
| `16` | `4` | `EntropySize` | `int32_t` | `4096` (`0x1000`, matches `WslCoreVm.cpp:47`) |
| `20` | `4` | `EntropyOffset` | `uint32_t` | Offset -> 4096 random bytes from `BCryptGenRandom` |
| `24` | `1` | `EnableGuiApps` | `bool` | **`false`** |
| `25` | `1` | `MountGpuShares` | `bool` | **`false`** |
| `26` | `1` | `EnableInboxGpuLibs` | `bool` | **`false`** (followed by **1 byte padding** `27`) |
| `28` | `20` | `NetworkingConfiguration` | `LX_MINI_INIT_NETWORKING_CONFIGURATION` | See above |
| `48` | flex | `Buffer[]` | `char[]` | |

#### `LX_MINI_INIT_MESSAGE` (`Type = 29`, `sizeof = 76`, align `4`)
| Offset | Size | Field | Type | Portable Value |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Id=2, Step=1` |
| `16` | `4` | `MountDeviceType` | `LX_MINI_INIT_MOUNT_DEVICE_TYPE` | `1` (`LxMiniInitMountDeviceTypeLun`) |
| `20` | `4` | `DeviceId` | `uint32_t` | SCSI LUN (`0..63`) of `ext4.vhdx` |
| `24` | `4` | `FsTypeOffset` | `uint32_t` | Offset -> `"ext4"` |
| `28` | `4` | `MountOptionsOffset` | `uint32_t` | Offset -> `"discard,errors=remount-ro,data=ordered"` |
| `32` | `4` | `VmIdOffset` | `uint32_t` | Offset -> `"{xxxxxxxx-...}"` VM GUID string |
| `36` | `4` | `DistributionNameOffset` | `uint32_t` | Offset -> distro name (e.g. `"Alpine"`) |
| `40` | `4` | `SharedMemoryRootOffset` | `uint32_t` | Offset -> `""` (empty; WSLg unused) |
| `44` | `4` | `InstallPathOffset` | `uint32_t` | Offset -> Win32 path of portable exe dir |
| `48` | `4` | `UserProfileOffset` | `uint32_t` | Offset -> `%USERPROFILE%` (e.g. `"C:\\Users\\alice"`) |
| `52` | `4` | `Flags` | `uint32_t` | `0` (`LxMiniInitMessageFlagNone`) |
| `56` | `4` | `ConnectPort` | `uint32_t` | `0` (connects back to port `50000`) |
| `60` | `16` | `InstanceId` | `Guid` | Unique GUID for this running distro instance |
| `76` | flex | `Buffer[]` | `char[]` | |

#### `LX_MINI_INIT_CREATE_INSTANCE_RESULT` (`Type = 33`, `sizeof = 40`, align `8`)
| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | Non-Tx (`Id=1, Step=0`) on `initChannel` |
| `16` | `4` | `Result` | `int32_t` | `0` = success; negative = `-errno` |
| `20` | `4` | `FailureStep` | `LX_MINI_CREATE_INSTANCE_STEP` | `0=None, 1=FormatDisk, 2=MountDisk, 3=LaunchInit, 4=RunTar` |
| `24` | `8` | `Pid` | `uint64_t` | Root PID-namespace PID of distro `/init` |
| `32` | `4` | `ConnectPort` | `uint32_t` | Unused (`0`) when connecting on port `50000` |
| `36` | `4` | `WarningsOffset` | `uint32_t` | Optional warning string (`0` if none) |
| `40` | flex | `Buffer[]` | `char[]` | |

#### Other `mini_init` Structs

| Struct (`Type`) | `sizeof` | Align | Fields `(offset: size)` |
|---|---:|---:|---|
| `LX_MINI_INIT_CHILD_EXIT_MESSAGE` (`45`) | `36` | `4` | `Header (0:16)`, `uint32_t ChildPid (16:4)`, `Guid InstanceId (20:16)` |
| `EJECT_VHD_MESSAGE` (`35`) | `20` | `4` | `Header (0:16)`, `uint32_t Lun (16:4)` |
| `LX_MINI_INIT_MOUNT_MESSAGE` (`38`) | `36` | `4` | `Header (0:16)`, `PartitionIndex (16:4)`, `ScsiLun (20:4)`, `TypeOffset (24:4)`, `TargetNameOffset (28:4)`, `OptionsOffset (32:4)`, `Buffer[] (36)` |
| `LX_MINI_INIT_UNMOUNT_MESSAGE` (`39`) | `16` | `4` | `Header (0:16)`, `Buffer[] (16)` |
| `LX_MINI_INIT_DETACH_MESSAGE` (`40`) | `20` | `4` | `Header (0:16)`, `uint32_t ScsiLun (16:4)` |
| `LX_MINI_INIT_MOUNT_RESULT_MESSAGE` (`41`) | `24` | `4` | `Header (0:16)`, `int32_t Result (16:4)`, `LX_MINI_MOUNT_STEP FailureStep (20:4)` |
| `LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE` (`50`) | `32` | `8` | `Header (0:16)`, `ScsiLun (16:4)`, *pad 4*, `uint64_t NewSize (24:8)` |
| `LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE` (`109`) | `20` | `4` | `Header (0:16)`, `uint32_t ScsiLun (16:4)` |

### 4.4 Distro `init` & Session Leader Messages

#### `LX_INIT_CONFIGURATION_INFORMATION` (`Type = 5`, `sizeof = 56`, align `4`)
| Offset | Size | Field | Type | Portable Value |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Id=0, Step=1` on `initChannel` |
| `16` | `4` | `HostnameOffset` | `uint32_t` | Windows computer name (UTF-8) |
| `20` | `4` | `DomainnameOffset` | `uint32_t` | DNS domain suffix or `""` |
| `24` | `4` | `WindowsHostsOffset` | `uint32_t` | Contents of `%SystemRoot%\System32\drivers\etc\hosts` (or `""`) |
| `28` | `4` | `DistributionNameOffset` | `uint32_t` | Distro name (e.g. `"Alpine"`) -> sets `WSL_DISTRO_NAME` |
| `32` | `4` | `Plan9SocketOffset` | `uint32_t` | `""` (empty when `LxInitFeatureDisable9pServer` is set) |
| `36` | `4` | `TimezoneOffset` | `uint32_t` | IANA TZ string (e.g. `"America/New_York"` or `"UTC"`) |
| `40` | `4` | `DrvFsVolumesBitmap` | `uint32_t` | Bitmask of Windows fixed drives: bit `0`=`A:`, bit `2`=`C:`, ..., bit `25`=`Z:` |
| `44` | `4` | `DrvFsDefaultOwner` | `uint32_t` | Default Linux UID for `/mnt/*` (`0` for root, or distro `DefaultUid`) |
| `48` | `4` | `FeatureFlags` | `uint32_t` | Bitmask of `LX_INIT_FEATURE_FLAGS` (set `0x4` `Disable9pServer` unless exposing `\\wsl.localhost`) |
| `52` | `4` | `DrvfsMount` | `LX_INIT_DRVFS_MOUNT` | `0=None`, `1=NonElevated` (port 50002), `2=Elevated` (port 50003) |
| `56` | flex | `Buffer[]` | `char[]` | |

#### `LX_INIT_CONFIGURATION_INFORMATION_RESPONSE` (`Type = 6`, `sizeof = 48`, align `8`)
| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Id=0, Step=2` |
| `16` | `4` | `Plan9Port` | `uint32_t` | Guest Plan9 HvSocket port (`0xFFFFFFFF` if disabled) |
| `20` | `4` | `DefaultUid` | `uint32_t` | Effective default UID (may be overridden by `/etc/wsl.conf` `[user] default=`) |
| `24` | `4` | `InteropPort` | `uint32_t` | Distro-level `binfmt` interop port (`0xFFFFFFFF` if interop disabled) |
| `28` | `1` | `SystemdEnabled` | `bool` | Followed by **3 bytes padding** (`29..32`) |
| `32` | `8` | `PidNamespace` | `uint64_t` | Inode number of distro PID namespace |
| `40` | `4` | `FlavorIndex` | `uint32_t` | Offset -> `/etc/os-release` `ID` (e.g. `"alpine"`) |
| `44` | `4` | `VersionIndex` | `uint32_t` | Offset -> `/etc/os-release` `VERSION_ID` (e.g. `"3.25.1"`) |
| `48` | flex | `Buffer[]` | `char[]` | |

#### `LX_INIT_CREATE_PROCESS_UTILITY_VM` (`Type = 8`, `sizeof = 64`, align `4`)
| Offset | Size | Field | Type | Notes |
|---:|---:|---|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` | `Tx Step=1` on `sessionChannel`; replies `RESULT_MESSAGE<uint32_t>` (`Port`) |
| `16` | `4` | `FilenameOffset` | `uint32_t` | NUL string: binary path, or `""` for user's default login shell (`passwd` shell) |
| `20` | `4` | `CurrentWorkingDirectoryOffset` | `uint32_t` | NUL string: Linux CWD (e.g. `"/mnt/c/Users/..."` or `""` for `$HOME`) |
| `24` | `4` | `CommandLineOffset` | `uint32_t` | **`WriteStringArray`**: argv (`["-c", cmd]` when `Filename==""` & cmd present; empty `[-1]` for interactive login shell) |
| `28` | `4` | `EnvironmentOffset` | `uint32_t` | **`WriteStringArray`**: default Linux env (`TERM=xterm-256color`, `HOSTTYPE=x86_64`, `LANG=...`, `WSL_PORTABLE=1`) |
| `32` | `4` | `NtEnvironmentOffset` | `uint32_t` | **`WriteStringArray`**: Windows env vars forwarded via `WSLENV` (empty `[-1]` if none) |
| `36` | `4` | `NtPathOffset` | `uint32_t` | NUL string: Windows `%PATH%` (semicolon-separated; guest translates to `/mnt/...` when `InteropEnabled`) |
| `40` | `4` | `ShellOptions` | `uint32_t` | `0x1` (`ShellOptionsLogin`) for login shell, `0` otherwise |
| `44` | `4` | `UsernameOffset` | `uint32_t` | NUL string: explicit `--user` name, or `""` to use `DefaultUid` |
| `48` | `4` | `DefaultUid` | `uint32_t` | UID to run as when `UsernameOffset` is empty |
| `52` | `4` | `Flags` | `int32_t` | Bitmask of `LX_INIT_CREATE_PROCESS_FLAGS` (`0x1` StdInConsole, `0x2` StdOutConsole, `0x4` StdErrConsole, `0x8` Elevated, `0x10` InteropEnabled, **`0x20` AllowOOBE — DO NOT SET**) |
| `56` | `2` | `Rows` | `uint16_t` | Initial PTY height in rows (e.g. `30`) |
| `58` | `2` | `Columns` | `uint16_t` | Initial PTY width in columns (e.g. `120`) |
| `60` | `1` | `Buffer[1]` | `char[1]` | **First payload byte starts at offset `60`**, NOT `64`! (`61..64` is 3-byte struct tail pad) |

#### Other Distro & Process Structs

| Struct (`Type`) | `sizeof` | Align | Fields `(offset: size)` |
|---|---:|---:|---|
| `LX_INIT_CREATE_SESSION` (`2`) | `24` | `8` | `Header (0:16)`, `int64_t ConsoleId (16:8)` (`0` for Utility VM) |
| `LX_INIT_CREATE_SESSION_RESPONSE` (`3`) | `20` | `4` | `Header (0:16)`, `uint32_t Port (16:4)` |
| `LX_INIT_TIMEZONE_INFORMATION` (`7`) | `20` | `4` | `Header (0:16)`, `uint32_t TimezoneOffset (16:4)`, `Buffer[] (20)` |
| `LX_INIT_PROCESS_EXIT_STATUS` (`9`) | `20` | `4` | `Header (0:16)`, `int32_t ExitCode (16:4)` (pre-unpacked exit code: `init.cpp:2144-2155` already runs `WIFEXITED -> WEXITSTATUS`; return verbatim per `interop.cpp:601`; see §5.2!) |
| `LX_INIT_WINDOW_SIZE_CHANGED` (`10`) | `20` | `4` | `Header (0:16)`, `uint16_t Rows (16:2)`, `uint16_t Columns (18:2)` |
| `LX_INIT_CREATE_PROCESS_RESPONSE` (`11`) | `40` | `8` | `Header (0:16)`, `int32_t Result (16:4)`, *pad 4*, `int64_t SignalPipeId (24:8)`, `uint32_t Flags (32:4)`, *tail pad 4* |
| `LX_INIT_MOUNT_DRVFS` (`13`) | `32` | `4` | `Header (0:16)`, `bool Admin (16:1)`, *pad 3*, `VolumesToMount (20:4)`, `UnreadableVolumes (24:4)`, `int32_t DefaultOwnerUid (28:4)` |
| `LX_INIT_TERMINATE_INSTANCE` (`14`) | `20` | `4` | `Header (0:16)`, `bool Force (16:1)`, *tail pad 3* |
| `LX_INIT_STOP_PLAN9_SERVER` (`24`) | `20` | `4` | `Header (0:16)`, `bool Force (16:1)`, *tail pad 3* |
| `LX_INIT_START_SOCKET_RELAY` (`15`) | `32` | `8` | `Header (0:16)`, `uint16_t Family (16:2)`, `uint16_t Port (18:2)`, *pad 4*, `uint64_t BufferSize (24:8)` |
| `LX_INIT_OOBE_RESULT` (`28`) | `32` | `8` | `Header (0:16)`, `uint32_t Result (16:4)`, *pad 4*, `int64_t DefaultUid (24:8)` |

### 4.5 NT Interop (`binfmt`) & GNS / Localhost Structs

#### `LX_INIT_CREATE_NT_PROCESS_COMMON` (`sizeof = 28`, align `4`)
| Offset (rel. to `Common`) | Size | Field | Type |
|---:|---:|---|---|
| `0` | `4` | `FilenameOffset` | `uint32_t` |
| `4` | `4` | `CurrentWorkingDirectoryOffset` | `uint32_t` |
| `8` | `4` | `CommandLineOffset` | `uint32_t` |
| `12` | `2` | `CommandLineCount` | `uint16_t` (*pad 2 at `14..16`*) |
| `16` | `4` | `EnvironmentOffset` | `uint32_t` |
| `20` | `2` | `Rows` | `uint16_t` |
| `22` | `2` | `Columns` | `uint16_t` |
| `24` | `1` | `CreatePseudoconsole` | `bool` |
| `25` | flex | `Buffer[]` | `char[]` (**starts at offset `25` inside `Common` = byte `45` of outer packet!**) |

#### `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM` (`Type = 8`, `sizeof = 48`, align `4`)
| Offset | Size | Field | Type |
|---:|---:|---|---|
| `0` | `16` | `Header` | `MESSAGE_HEADER` |
| `16` | `4` | `Port` | `uint32_t` (guest ephemeral HvSocket port for the 4 NT interop sockets) |
| `20` | `28` | `Common` | `LX_INIT_CREATE_NT_PROCESS_COMMON` |

#### GNS & Localhost Structs

| Struct (`Type`) | `sizeof` | Align | Fields `(offset: size)` |
|---|---:|---:|---|
| `LX_GNS_RESULT` (`54`) | `20` | `4` | `Header (0:16)`, `int32_t Result (16:4)`, `Buffer[] (20)` |
| `LX_GNS_INTERFACE_CONFIGURATION` (`53`) | `16` | `4` | `Header (0:16)`, `Content[] (16)` (NUL-terminated JSON) |
| `LX_GNS_NOTIFICATION` (`55`) | `32` | `4` | `Header (0:16)`, `Guid AdapterId (16:16)`, `Content[] (32)` (NUL-terminated JSON) |
| `LX_GNS_SET_PORT_LISTENER` (`58`) | `20` | `4` | `Header (0:16)`, `int32_t HvSocketPort (16:4)` |
| `LX_GNS_PORT_LISTENER_RELAY` (`75` / wire `59` Start, `60` Stop) | `36` | `4` | `Header (0:16)`, `uint16_t Family (16:2)` (**Linux AF!**), `uint16_t Port (18:2)`, `uint32_t Address[4] (20:16)` |
| `LX_GNS_PORT_ALLOCATION_REQUEST` (`56`) | `48` | `4` | `Header (0:16)`, `Address32[4] (16:16)`, `uint16_t Port (32:2)`, *pad 2*, `int32_t Af (36:4)`, `int32_t Protocol (40:4)`, `bool Allocate (44:1)`, *tail pad 3* |

---

## 5. Per-Process 5-Socket Relay & Terminal / Exit Semantics

### 5.1 Exact 5-Socket Connect Order (`src/linux/init/init.cpp:2005-2085`, `WslCoreInstance.cpp:420-510`)

After receiving `RESULT_MESSAGE<uint32_t>` containing `Port` on `sessionChannel`, the host **MUST** connect **5 HvSockets** to `(VmId, Port)` in exact order before reading/writing any data:

| Index | Role | Direction / Usage |
|---:|---|---|
| `0` | **StdIn** | Host -> Guest raw byte stream (`stdin` / VT keystrokes). Close write half (`SD_SEND`) on host EOF! |
| `1` | **StdOut** | Guest -> Host raw byte stream (`stdout`, or combined PTY master stream when console flags set). |
| `2` | **StdErr** | Guest -> Host raw byte stream (`stderr`; unused / EOF when `StdOutConsole && StdErrConsole` PTY mode). |
| `3` | **TerminalControl** | Host -> Guest `SocketChannel` (`IgnoreSequenceNumbers = true`): sends `LX_INIT_WINDOW_SIZE_CHANGED` (`Rows`, `Columns`, `Step=0`) whenever Windows console window resizes. |
| `4` | **ControlChannel** | Bidirectional non-transaction `SocketChannel` (`Id = 1, 2, ...`, `Step = 0`): guest sends `LX_INIT_PROCESS_EXIT_STATUS` on exit and `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM` on `binfmt` Windows-binary launches. |

*(A 6th socket `[5]` is accepted ONLY if `LxInitCreateProcessFlagAllowOOBE` (`0x20`) was set in `Flags`. Portable mode MUST leave `0x20` clear.)*

### 5.2 CRITICAL: Exit Status Encoding & Mandatory Echo ACK (`init.cpp:2144-2158`, `interop.cpp:592-602`)

1. **Exit status encoding**: Guest `src/linux/init/init.cpp:2144-2155` **already unpacks** normal exits before sending `LX_INIT_PROCESS_EXIT_STATUS`:
   ```cpp
   if (WIFEXITED(Status)) {
       Status = WEXITSTATUS(Status);
   }
   ExitStatus.ExitCode = Status;
   ControlChannel.SendMessage(ExitStatus);
   ```
   - Normal exit: `ExitCode` is already the `0..255` exit code (do **NOT** right-shift by 8 or treat it as a raw `waitpid(2)` status!).
   - Killed by signal: `ExitCode` carries the raw signal status (`sig` or `sig | 0x80` if core-dumped).
   - Upstream `src/windows/common/interop.cpp:601` returns `ExitStatusMessage->ExitCode` **verbatim** as the `wsl.exe` exit code.
2. **MANDATORY ECHO ACK**: After the guest sends `LX_INIT_PROCESS_EXIT_STATUS` on `Sockets[4]`, the guest relay thread **blocks** waiting for Windows to send `LX_INIT_PROCESS_EXIT_STATUS` back on `Sockets[4]` (`TransactionStep = 0`, host's next non-tx `TransactionId = 1`) before closing `Sockets[1]`/`Sockets[2]` and reaping!
   - **If the host does NOT echo `LX_INIT_PROCESS_EXIT_STATUS` back on `Sockets[4]`**, stdout/stderr drainage hangs until socket timeout!
   - **Correct drain order**: Receive `LX_INIT_PROCESS_EXIT_STATUS` on `[4]` -> immediately echo `LX_INIT_PROCESS_EXIT_STATUS` on `[4]` -> keep pumping `[1]`/`[2]` until EOF (so buffered output after process exit is never truncated!) -> close all 5 sockets -> exit with `ExitStatus.ExitCode`.

---

## 6. GNS Networking JSON Schemas (`NatNetworking`)

All GNS JSON messages are sent over `gnsChannel` (Accept #3) as **Transactions** (`Step = 1`), and each **MUST** read back `LX_GNS_RESULT` (`Step = 2`) and assert `Result == 0` (`src/windows/common/GnsChannel.cpp`, `src/linux/init/GnsEngine.cpp`, `src/linux/init/NetworkManager.cpp`).

> **CRITICAL ADDRESS FAMILY GOTCHA**: GNS JSON messages (`Route.Family`, `IPAddress.Family`) use **Windows Winsock AF constants**: `AF_INET = 2`, **`AF_INET6 = 23`**! `src/linux/init/util.cpp:UtilWinAfToLinuxAf()` converts `23 -> 10` inside Linux. (By contrast, `localhost` binary structs use **Linux** `AF_INET6 = 10`!)

### 6.1 Interface Configuration (`LxGnsMessageInterfaceConfiguration = 53`)

Struct: `LX_GNS_INTERFACE_CONFIGURATION` (`Header` + NUL-terminated UTF-8 JSON `hns::HNSEndpoint` at offset `16`).
Note: `ID` **MUST** match the VMBus NIC GUID attached via HCS `VirtualMachine/Devices/NetworkAdapters/<AdapterId>` (`NetworkManager::FindInterfaceById` matches `/sys/bus/vmbus/devices/<guid>`).

```json
{
  "ID": "{11111111-2222-3333-4444-555555555555}",
  "IPAddress": "172.24.16.2",
  "PrefixLength": 20,
  "GatewayAddress": "172.24.16.1",
  "MacAddress": "00-15-5D-AA-BB-CC",
  "PortFriendlyName": "eth0"
}
```

### 6.2 Default Route Notification (`LxGnsMessageNotification = 55`)

Struct: `LX_GNS_NOTIFICATION` (`Header` + `Guid AdapterId` at offset `16` + NUL-terminated UTF-8 JSON `ModifyGuestEndpointSettingRequest<Route>` at offset `32`).

```json
{
  "RequestType": "Add",
  "ResourceType": "Route",
  "Settings": {
    "DestinationPrefix": "0.0.0.0/0",
    "Family": 2,
    "NextHop": "172.24.16.1"
  }
}
```

### 6.3 DNS Notification (`LxGnsMessageNotification = 55`)

Struct: `LX_GNS_NOTIFICATION` with `AdapterId` and `ModifyGuestEndpointSettingRequest<DNS>` JSON (`src/windows/common/WslCoreHostDnsInfo.cpp:491`). Writes `/etc/resolv.conf` inside the guest:

```json
{
  "RequestType": "Update",
  "ResourceType": "DNS",
  "Settings": {
    "Options": "# This file was automatically generated by WSL. To stop automatic generation of this file, add the following entry to /etc/wsl.conf:\n# [network]\n# generateResolvConf = false\n",
    "Search": "localdomain",
    "ServerList": "172.24.16.1,1.1.1.1"
  }
}
```
- `ServerList`: comma-separated IPv4/IPv6 nameserver list (typically the HNS NAT gateway IP or host DNS servers from `GetAdaptersAddresses`).
- `Search`: comma-separated DNS search suffixes (empty string `""` if none).

### 6.4 MTU Update Notification (`LxGnsMessageNotification = 55`, optional)

```json
{
  "RequestType": "Update",
  "ResourceType": "Interface",
  "Settings": {
    "Connected": true,
    "NlMtu": 1500
  }
}
```

---

## 7. DrvFs 9P2000.L Mount Handshake (`/mnt/c`, etc.)

### 7.1 Guest Mount Behavior (`src/linux/init/drvfs.cpp:549-680`)

When `LX_INIT_CONFIGURATION_INFORMATION.DrvfsMount` is `LxInitDrvfsMountNonElevated (1)` or `LxInitDrvfsMountElevated (2)`, distro `/init` iterates each set bit `i` (`0..25` -> `A..Z`) in `DrvFsVolumesBitmap`:
1. Connects an `AF_VSOCK` socket to host port **`50002`** (non-elevated) or **`50003`** (elevated).
2. Calls `mount` (`9p` kernel filesystem):
   ```text
   source:  "C:\"
   target:  "/mnt/c"
   fstype:  "9p"
   options: "msize=65536,trans=fd,rfdno=<fd>,wfdno=<fd>,cache=mmap,noatime,aname=drvfs;path=C:\;uid=<uid>;gid=<gid>;symlinkroot=/mnt/"
   ```
3. The Linux kernel `9p` client immediately sends `Tversion` (`msize=65536`, `version="9P2000.L"`) followed by `Tattach` (`aname="drvfs;path=C:\\;..."`) over that HvSocket connection.

### 7.2 Host Option A (Recommended): HCS Built-in Plan9 Server (Zero COM!)

HCS natively hosts an in-HCS Plan9 server for Windows host paths (`src/windows/common/hcs.cpp:97-111`, `src/windows/common/hcs_schema.h:81-102`, `src/windows/service/exe/WslCoreVm.cpp:948-953`). No COM server or custom 9P daemon is required:

1. Include `"Plan9": {}` under `VirtualMachine.Devices` in the `HcsCreateComputeSystem` JSON document.
2. Before launching the distro, call `HcsModifyComputeSystem` with:
   ```json
   {
     "RequestType": "Add",
     "ResourcePath": "VirtualMachine/Devices/Plan9/Shares",
     "Settings": {
       "Name": "drvfs",
       "AccessName": "drvfs",
       "Path": "\\\\?",
       "Port": 50002,
       "Flags": 96
     }
   }
   ```
   - `Flags` (`Plan9ShareFlags` bitmask):
     - `0x01` = `ReadOnly`
     - `0x04` = `LinuxMetadata`
     - `0x08` = `CaseSensitive`
     - `0x10` = `UseShareRootIdentity` (set when passing a `UserToken` to `HcsModifyComputeSystem` -> `0x70 = 112`)
     - `0x20` = `AllowOptions`
     - `0x40` = `AllowSubPaths`
     - Standard DrvFs flags: `0x20 | 0x40 = 0x60` (`96`), or `0x70` (`112`) with `UserToken`.
   - If running elevated (`DrvfsMount == LxInitDrvfsMountElevated (2)`), register on port **`50003`** (or register both `50002` and `50003`).
   - Note: `HcsModifyComputeSystem` works in standard (non-admin) or elevated user contexts depending on host HCS permissions; if `AddPlan9Share` returns `E_ACCESSDENIED` or is unsupported on a host build, fall back cleanly to Option B or set `DrvfsMount = LxInitDrvfsMountNone (0)` and warn.

### 7.3 Host Option B (Fallback): Custom 9P2000.L Server on Port `50002`/`50003`

If implementing a custom host-side 9P2000.L server (`src/linux/plan9/p9defs.h`):
- Every packet is little-endian: `[uint32 size][uint8 type][uint16 tag][body...]`.
- Handshake:
  - `Tversion (100)` -> `Rversion (101)`: negotiate `msize <= 65536`, `version = "9P2000.L"`.
  - `Tattach (104)` -> `Rattach (105)`: parse semicolon-delimited `aname` (`drvfs;path=C:\;uid=0;gid=0;symlinkroot=/mnt/;...`), bind `fid` to Windows root path `path` (`C:\`), return `Qid{type=0x80 (QTDIR), version=0, path=inode}`.
- Core 9P2000.L ops needed by Linux kernel `9p` client: `Twalk (110)`, `Tlopen (12)`, `Tlcreate (14)`, `Tsymlink (16)`, `Tmkdir (72)`, `Treadlink (22)`, `Tgetattr (24)`, `Tsetattr (26)`, `Treaddir (40)`, `Tstatfs (8)`, `Tread (116)`, `Twrite (118)`, `Tfsync (50)`, `Tunlinkat (76)`, `Trenameat (74)`, `Tclunk (120)`, `Tflush (108)`, `Rlerror (7)` (returns positive Linux `errno`).

---

## 8. Binfmt Windows Interop (4-Socket Protocol)

When Linux runs a Windows `.exe` (e.g. `notepad.exe`, `cmd.exe /c dir`), kernel `binfmt_misc` (`WSLInterop`, magic `MZ`) invokes `/init` (`src/linux/init/binfmt.cpp`, `src/windows/common/interop.cpp`):

1. Guest binds an ephemeral `AF_VSOCK` port `P` and sends `LX_INIT_CREATE_NT_PROCESS_UTILITY_VM` (`Type = 8`, **non-transaction**, `Step = 0`) over the parent process's `Sockets[4]` (`ControlChannel`), or over distro `InteropPort` for backgrounded processes.
2. Host parses `Port = msg->Port` and `Common` at byte `20`:
   - `Filename`: NUL string at `20 + Common.FilenameOffset` (first string at `Common.FilenameOffset == 25` -> byte `45`).
   - `Cwd`: NUL string at `20 + Common.CurrentWorkingDirectoryOffset`.
   - `Environment`: if `Common.EnvironmentOffset > 0`, NUL-NUL-terminated UTF-8 block starting at `20 + Common.EnvironmentOffset`.
   - `CommandLine`: `Common.CommandLineCount` consecutive NUL-terminated UTF-8 strings starting at `20 + Common.CommandLineOffset` (quote/join for `CreateProcessW`).
3. Host connects **4 HvSockets** to `(VmId, msg->Port)` in exact order (`LX_INIT_CREATE_NT_PROCESS_SOCKETS = 4`):
   - `[0]` `StdIn` (pipe -> child stdin)
   - `[1]` `StdOut` (child stdout -> pipe)
   - `[2]` `StdErr` (child stderr -> pipe)
   - `[3]` `Control` (raw struct messages, `TransactionId = 0, TransactionStep = 0`)
4. Host spawns the Windows process (using `CreatePseudoConsole` with `Common.Rows` x `Common.Columns` if `Common.CreatePseudoconsole == true`, else anonymous pipes bridged to `[0]..[2]`).
5. Host sends **raw** `LX_INIT_CREATE_PROCESS_RESPONSE` (`Type = 11`, `sizeof = 40`, `TransactionId = 0, TransactionStep = 0`) on `[3]`:
   - `Result = 0` on success, or negative Linux `-errno` (e.g. `-ENOENT = -2`, `-EACCES = -13`, `-ENOEXEC = -8`) on failure.
   - `SignalPipeId = 0`, `Flags = 0`.
6. While the Windows process runs, host reads **raw** `LX_INIT_WINDOW_SIZE_CHANGED` (`Type = 10`, `sizeof = 20`) messages from `[3]` and calls `ResizePseudoConsole()` when ConPTY is active.
7. When the Windows process exits, host flushes/closes `[1]`/`[2]` and sends **raw** `LX_INIT_PROCESS_EXIT_STATUS` (`Type = 9`, `sizeof = 20`, `TransactionId = 0, TransactionStep = 0`, `ExitCode = static_cast<int32_t>(win32ExitCode)`) on `[3]`, then closes `[0]..[3]`.

---

## 9. Localhost TCP Port-Relay Protocol (`127.0.0.1:<port>`)

Enabled by `LX_MINI_INIT_CONFIG_MESSAGE.NetworkingConfiguration.PortTrackerType = LxMiniInitPortTrackerTypeRelay (2)` (`src/linux/init/localhost.cpp`, `src/windows/wslrelay/localhost.cpp`):

1. After `InitialConfig`, guest connects Accept #4 (`localhostChannel`) on port `50000` and immediately sends `LX_GNS_SET_PORT_LISTENER` (`Type = 58`, `sizeof = 20`, **non-transaction**, `Id = 1, Step = 0`) giving `int32_t HvSocketPort` (guest's ephemeral relay listener port).
2. Every ~1 second, guest scans TCP `LISTEN` sockets via `NETLINK_SOCK_DIAG` and sends **Transactions** (`Step = 1`, **no reply expected!**) on `localhostChannel`:
   - `MessageType = LxGnsMessagePortListenerRelayStart (59)` with `LX_GNS_PORT_LISTENER_RELAY` (`sizeof = 36`): bind a Windows TCP listener on `127.0.0.1:<Port>` (if `Family == 2`) or `[::1]:<Port>` (if `Family == 10`).
   - `MessageType = LxGnsMessagePortListenerRelayStop (60)` with `LX_GNS_PORT_LISTENER_RELAY` (`sizeof = 36`): close the matching Windows TCP listener.
   - **CRITICAL ADDRESS FAMILY GOTCHA**: `LX_GNS_PORT_LISTENER_RELAY.Family` and `LX_INIT_START_SOCKET_RELAY.Family` use **Linux AF values**: `AF_INET = 2`, **`AF_INET6 = 10`** (NOT Windows `23`)! `Port` is in **host byte order** (little-endian `uint16_t`).
3. When a Windows client connects to `127.0.0.1:<Port>` (or `[::1]:<Port>`):
   - Host connects a new HvSocket to `(VmId, HvSocketPort)`.
   - Host sends **raw** `LX_INIT_START_SOCKET_RELAY` (`Type = 15`, `sizeof = 32`, `TransactionId = 0, TransactionStep = 0`, `Family = 2` or `10`, `Port = port`, `BufferSize = 0x20000` or `0x10000`).
   - Guest connects to Linux `127.0.0.1:<Port>` (or `[::1]:<Port>`) and immediately enters bidirectional raw byte relay (`splice`/`poll`). Host bridges the Windows TCP socket <-> HvSocket until both directions hit EOF.

---

## 10. No-`system.vhd` (`SystemDistroDeviceId = 0xFFFFFFFF`) Invariants & Gotchas Checklist

Because `wsl-portable.exe` boots upstream `src/linux/init` (`initrd.img`) **without** `system.vhd` (`SystemDistroDeviceId = 0xFFFFFFFF`), Wave 2 implementers MUST enforce these invariants:

| # | Invariant / Trap | Why It Breaks If Violated |
|---:|---|---|
| 1 | Kernel cmdline **MUST** contain `initrd=\initrd.img WSL_ROOT_INIT=1 panic=-1` | `main.cpp:4078` checks `getenv("WSL_ROOT_INIT")`; without it PID 1 enters distro `WslEntryPoint` instead of `mini_init`. |
| 2 | **ALWAYS** accept connection #3 (`gnsChannel`) on port `50000` after `EarlyConfig` | `main.cpp:3184` unconditionally spawns GNS and connects to port `50000` even when `NetworkingMode == None`. Skipping Accept #3 shifts Accept #4/#5 out of order! |
| 3 | `EnableDhcpClient = false` | Guest invokes `/usr/sbin/dhcpcd` from `system.vhd` when `true`, which does not exist without `system.vhd`. |
| 4 | `EnableGuiApps = false`, `MountGpuShares = false`, `EnableInboxGpuLibs = false`, `EnableDebugShell = false`, `EnableDnsTunneling = false` | WSLg/weston requires `system.vhd`; `EnableDnsTunneling = true` adds an extra Accept #3b on port `50000`. |
| 5 | `SystemDistroDeviceType = 0`, `SystemDistroDeviceId = 0xFFFFFFFF`, `SwapLun = 0xFFFFFFFF`, `KernelModulesDeviceId = 0xFFFFFFFF` | Prevents `mini_init` from stalling waiting for non-existent SCSI/PMEM devices. |
| 6 | Clear `LxInitFeatureSystemDistro` (`0x10`), `LxInitFeatureVirtIoFs` (`0x2`), `LxInitFeatureVirtIo9p` (`0x1`), `LxInitFeatureDnsTunneling` (`0x20`); set `LxInitFeatureDisable9pServer` (`0x4`) unless exposing `\\wsl.localhost` | Keeps distro `/init` on HvSocket 9P (`50002`/`50003`) without launching unused guest Plan9/VirtioFS workers. |
| 7 | Clear `LxInitCreateProcessFlagAllowOOBE` (`0x20`) | Setting `0x20` makes guest expect a 6th HvSocket connection (`Sockets[5]`) on every process launch, hanging on accept! |
| 8 | Respect **Transaction (`Step=1`, 0-based `Id`)** vs **Non-Transaction (`Step=0`, 1-based `Id`)** | `ReceiveTransaction()` silently discards `Step==0`; `ReceiveMessage()` rejects wrong 1-based `Id` with `EINVAL`. |
| 9 | **Echo `LX_INIT_PROCESS_EXIT_STATUS` back on `Sockets[4]`** | Guest relay blocks waiting for the echo ACK before closing stdout/stderr (`init.cpp:2155-2158`). |
| 10 | **GNS JSON** uses Windows `AF_INET6 = 23`; **`localhost` binary structs** use Linux `AF_INET6 = 10` | Swapping them causes `EAFNOSUPPORT` in GNS or failed IPv6 relays in `localhost`. |
| 11 | `LX_INIT_CREATE_NT_PROCESS_COMMON` offsets are **relative to byte `20`** (`&Common`), starting at `25` (byte `45`) | Treating them as byte-0-relative reads garbage from `Header`/`Port`. |
| 12 | `LX_INIT_CREATE_PROCESS_UTILITY_VM`: `Buffer` starts at offset `60`, `sizeof == 64`, `Span()` pads to `>= 64` | Writing first string at `64` works only if `Offset` says `64`, but sending `< 64` bytes fails receiver `sizeof(T)` check. Always use `proto::MessageWriter<T>`. |
| 13 | Inject `4096` random bytes (`EntropySize = 0x1000`) in `LX_MINI_INIT_CONFIG_MESSAGE` | Prevents early guest `getrandom()` / TLS / `apk` stalls on fresh Alpine boot. |
| 14 | Grant VM SID access (`GrantVmAccess` / `S-1-5-83-1-<VmId>`) to `ext4.vhdx` before `HcsModifyComputeSystem` SCSI attach | Without the VM SID ACL, HCS returns `ERROR_ACCESS_DENIED` (`0x80070005`) on read-write VHDX attach. |
