// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <algorithm>
#include <array>
#include <cassert>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4200) // Nonstandard extension: zero-sized array in struct/union
#elif defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wpedantic"
#pragma clang diagnostic ignored "-Wc99-extensions"
#pragma clang diagnostic ignored "-Wflexible-array-extensions"
#pragma clang diagnostic ignored "-Wgnu-variable-sized-type-not-at-end"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpedantic"
#endif

namespace wsl::portable::proto {

// ============================================================================
// Portable GUID (binary-identical to Windows GUID and src/linux/inc/lxdef.h)
// ============================================================================

struct Guid
{
    uint32_t Data1 = 0;
    uint16_t Data2 = 0;
    uint16_t Data3 = 0;
    uint8_t Data4[8]{};

    bool operator==(const Guid& other) const noexcept
    {
        return std::memcmp(this, &other, sizeof(Guid)) == 0;
    }

    bool operator!=(const Guid& other) const noexcept
    {
        return !(*this == other);
    }

    bool IsZero() const noexcept
    {
        static constexpr Guid kZero{};
        return *this == kZero;
    }

    // Formats as "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" (lowercase) or without braces.
    std::string ToString(bool withBraces = true) const
    {
        char buf[40];
        std::snprintf(
            buf,
            sizeof(buf),
            withBraces ? "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}"
                       : "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
            Data1,
            Data2,
            Data3,
            Data4[0],
            Data4[1],
            Data4[2],
            Data4[3],
            Data4[4],
            Data4[5],
            Data4[6],
            Data4[7]);
        return std::string(buf);
    }

    static std::optional<Guid> FromString(std::string_view text) noexcept
    {
        if (text.size() == 38 && text.front() == '{' && text.back() == '}')
        {
            text.remove_prefix(1);
            text.remove_suffix(1);
        }
        if (text.size() != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-')
        {
            return std::nullopt;
        }

        const auto parseHex = [](std::string_view digits, auto& value) {
            const auto* end = digits.data() + digits.size();
            const auto [ptr, ec] = std::from_chars(digits.data(), end, value, 16);
            return ec == std::errc{} && ptr == end;
        };

        Guid g{};
        if (!parseHex(text.substr(0, 8), g.Data1) || !parseHex(text.substr(9, 4), g.Data2) ||
            !parseHex(text.substr(14, 4), g.Data3))
        {
            return std::nullopt;
        }

        // The final two groups encode Data4 in display order, with a hyphen after the first two bytes.
        for (size_t i = 0, pos = 19; i < 8; ++i, pos += 2)
        {
            if (pos == 23)
            {
                ++pos;
            }
            if (!parseHex(text.substr(pos, 2), g.Data4[i]))
            {
                return std::nullopt;
            }
        }
        return g;
    }

    template <typename WinGuidT>
    WinGuidT ToNativeGuid() const noexcept
    {
        static_assert(sizeof(WinGuidT) == sizeof(Guid));
        WinGuidT out{};
        std::memcpy(&out, this, sizeof(Guid));
        return out;
    }

    template <typename WinGuidT>
    static Guid FromNativeGuid(const WinGuidT& in) noexcept
    {
        static_assert(sizeof(WinGuidT) == sizeof(Guid));
        Guid out{};
        std::memcpy(&out, &in, sizeof(Guid));
        return out;
    }
};

static_assert(sizeof(Guid) == 16);
static_assert(alignof(Guid) == 4);
static_assert(std::is_trivially_copyable_v<Guid>);

// ============================================================================
// Constants matching src/shared/inc/lxinitshared.h & wslservice.idl
// ============================================================================

inline constexpr uint32_t kUtilityVmInitPort = 50000;
inline constexpr uint32_t kUtilityVmPlan9Port = 50001;
inline constexpr uint32_t kUtilityVmPlan9DrvFsPort = 50002;
inline constexpr uint32_t kUtilityVmPlan9DrvFsAdminPort = 50003;
inline constexpr uint32_t kUtilityVmVirtioFsPort = 50004;
inline constexpr uint32_t kUtilityVmCrashDumpPort = 50005;
inline constexpr uint32_t kUtilityVmPlan9PluginPort = 50006;

inline constexpr uint32_t kUtilityVmInvalidPort = 0xFFFFFFFFu;
inline constexpr uint32_t kInvalidDeviceId = 0xFFFFFFFFu;
inline constexpr uint32_t kUtilityVmCreateProcessSocketCount = 5;
inline constexpr uint32_t kCreateNtProcessSocketCount = 4;
inline constexpr uint32_t kPlan9BufferSize = 65536;
inline constexpr uint32_t kRelayBufferSize = 65536;
inline constexpr uint32_t kHvSocketTimeoutSeconds = 30;
inline constexpr uint32_t kBootEntropySize = 0x1000u;
inline constexpr uint32_t kMaxMessageSize = 16u * 1024u * 1024u;
inline constexpr int64_t kNoConsole = 0;

// HV_GUID_VSOCK_TEMPLATE: {00000000-facb-11e6-bd58-64006a7986d3}
// Linux AF_VSOCK port P maps to HvSocket ServiceId with Data1 = P.
inline constexpr Guid kHvSocketVsockTemplate{
    0x00000000u,
    0xfacbu,
    0x11e6u,
    {0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3},
};

inline constexpr Guid MakeHvSocketServiceId(uint32_t vsockPort) noexcept
{
    Guid id = kHvSocketVsockTemplate;
    id.Data1 = vsockPort;
    return id;
}

inline constexpr uint32_t kDistroFlagEnableInterop = 0x1;
inline constexpr uint32_t kDistroFlagAppendNtPath = 0x2;
inline constexpr uint32_t kDistroFlagEnableDriveMounting = 0x4;
inline constexpr uint32_t kDistroFlagVmMode = 0x8;
inline constexpr uint32_t kDistroFlagsDefaultWsl2 =
    kDistroFlagEnableInterop | kDistroFlagAppendNtPath | kDistroFlagEnableDriveMounting | kDistroFlagVmMode;

inline constexpr std::string_view kDnsTunnelingIpAddress = "10.255.255.254";
// Matches upstream WslCoreVm.cpp / helpers.cpp LinuxDirect cmdline (caller appends nr_cpus=<N> and optional user args).
inline constexpr std::string_view kDefaultKernelCommandLine =
    "initrd=\\initrd.img WSL_ROOT_INIT=1 panic=-1 hv_utils.timesync_implicit=1 "
    "printk.devkmsg=on page_reporting.page_reporting_order=9 pty.legacy_count=0";
inline constexpr std::string_view kDrvFsShareName = "drvfs";
inline constexpr std::string_view kResolvConfFullHeader =
    "# This file was automatically generated by WSL. To stop automatic "
    "generation of this file, add the following entry to /etc/wsl.conf:\n"
    "# [network]\n# generateResolvConf = false\n";

// ============================================================================
// Enums matching src/shared/inc/lxinitshared.h byte-for-byte
// ============================================================================

enum LX_MESSAGE_TYPE : uint32_t
{
    LxMiniInitMessageAny = 0,
    LxInitMessageCreateProcess = 1,
    LxInitMessageCreateSession = 2,
    LxInitMessageCreateSessionResponse = 3,
    LxInitMessageNetworkInformation = 4,
    LxInitMessageInitialize = 5,
    LxInitMessageInitializeResponse = 6,
    LxInitMessageTimezoneInformation = 7,
    LxInitMessageCreateProcessUtilityVm = 8,
    LxInitMessageExitStatus = 9,
    LxInitMessageWindowSizeChanged = 10,
    LxInitMessageCreateProcessResponse = 11,
    LxInitMessageQueryDrvfsElevated = 12,
    LxInitMessageRemountDrvfs = 13,
    LxInitMessageTerminateInstance = 14,
    LxInitMessageStartSocketRelay = 15,
    LxInitMessageQueryEnvironmentVariable = 16,
    LxInitMessageQueryFeatureFlags = 17,
    LxInitMessageKernelVersion = 18,
    LxInitMessageAddVirtioFsDevice = 19,
    LxInitMessageAddVirtioFsDeviceResponse = 20,
    LxInitMessageRemountVirtioFsDevice = 21,
    LxInitMessageStartDistroInit = 22,
    LxInitMessageCreateLoginSession = 23,
    LxInitMessageStopPlan9Server = 24,
    LxInitMessageQueryNetworkingMode = 25,
    LxInitMessageQueryVmId = 26,
    LxInitCreateProcess = 27,
    LxInitOobeResult = 28,
    LxMiniInitMessageLaunchInit = 29,
    LxMiniInitMessageImport = 30,
    LxMiniInitMessageImportInplace = 31,
    LxMiniInitMessageExport = 32,
    LxMiniInitMessageCreateInstanceResult = 33,
    LxMiniInitMessageImportResult = 34,
    LxMiniInitMessageEjectVhd = 35,
    LxMiniInitMessageEarlyConfig = 36,
    LxMiniInitMessageInitialConfig = 37,
    LxMiniInitMessageMount = 38,
    LxMiniInitMessageUnmount = 39,
    LxMiniInitMessageDetach = 40,
    LxMiniInitMessageMountStatus = 41,
    LxMiniInitMessageNetworkInfo = 42,
    LxMiniInitMessageGuestCapabilities = 43,
    LxMiniInitMessageWaitForPmemDevice = 44,
    LxMiniInitMessageChildExit = 45,
    LxMiniInitMountFolder = 46,
    LxMiniInitCreateInstancePid = 47,
    LxMiniInitTelemetryMessage = 48,
    LxMinitWaitForPmemDeviceResult = 49,
    LxMiniInitMessageResizeDistribution = 50,
    LxMiniInitMessageResizeDistributionResponse = 51,
    LxProcessCrash = 52,
    LxGnsMessageInterfaceConfiguration = 53,
    LxGnsMessageResult = 54,
    LxGnsMessageNotification = 55,
    LxGnsMessagePortMappingRequest = 56,
    LxGnsMessagePortMappingResponse = 57,
    LxGnsMessageSetPortListener = 58,
    LxGnsMessagePortListenerRelayStart = 59,
    LxGnsMessagePortListenerRelayStop = 60,
    LxGnsMessageVmNicCreatedNotification = 61,
    LxGnsMessageCreateDeviceRequest = 62,
    LxGnsMessageModifyGuestDeviceSettingRequest = 63,
    LxGnsMessageLoopbackRoutesRequest = 64,
    LxGnsMessageDeviceSettingRequest = 65,
    LxGnsMessageIfStateChangeRequest = 66,
    LxGnsMessageIfStateChangeResponse = 67,
    LxGnsMessageInitialIpConfigurationNotification = 68,
    LxGnsMessageSetupIpv6 = 69,
    LxGnsMessageDnsTunneling = 70,
    LxGnsMessageNoOp = 71,
    LxGnsMessageGlobalNetFilter = 72,
    LxGnsMessageInterfaceNetFilter = 73,
    LxGnsMessageConnectTestRequest = 74,
    LxGnsMessageListenerRelay = 75,
    LxMessageResultBool = 76,
    LxMessageResultInt32 = 77,
    LxMessageResultUint32 = 78,
    LxMessageResultUint8 = 79,
    LxMessageWSLCMount = 80,
    LxMessageWSLCMountResult = 81,
    LxMessageWSLCError = 82,
    LxMessageWSLCGetDisk = 83,
    LxMessageWSLCGetDiskResult = 84,
    LxMessageWSLCExec = 85,
    LxMessageWSLCFork = 86,
    LxMessageWSLCForkResult = 87,
    LxMessageWSLCConnect = 88,
    LxMessageWSLCAccept = 89,
    LxMessageWSLCWaitPid = 90,
    LxMessageWSLCWaitPidResponse = 91,
    LxMessageWSLCSignal = 92,
    LxMessageWSLCRelayTty = 93,
    LxMessageWSLCMapPort = 94,
    LxMessageWSLCConnectRelay = 95,
    LxMessageWSLCPortRelay = 96,
    LxMessageWSLCUnmount = 97,
    LxMessageWSLCDetach = 98,
    LxMessageWSLCTerminalChanged = 99,
    LxMessageWSLCWatchProcesses = 100,
    LxMessageWSLCProcessExited = 101,
    LxMessageWSLCUnixConnect = 102,
    LxMessageWSLCGetGuestCapabilities = 103,
    LxMessageWSLCGetGuestCapabilitiesResult = 104,
    LxMessageWSLCListDir = 105,
    LxMessageWSLCListDirResult = 106,
    LxMessageWSLCMountVirtioFs = 107,
    LxMessageWSLCWriteFile = 108,
    LxMiniInitMessageTrimDistribution = 109,
    LxMiniInitMessageTrimDistributionResponse = 110,
    LxMessageWSLCMountModules = 111,
    LxMessageWSLCReadFile = 112,
    LxMessageWSLCReadFileResult = 113,
};

enum class TRANSACTION_STEP : uint32_t
{
    NONE = 0,
    REQUEST = 1,
    FIRST_REPLY = 2,
};

enum LX_INIT_DRVFS_MOUNT : uint32_t
{
    LxInitDrvfsMountNone = 0,
    LxInitDrvfsMountNonElevated = 1,
    LxInitDrvfsMountElevated = 2,
};

enum CREATE_PROCESS_SHELL_OPTIONS : uint32_t
{
    ShellOptionsNone = 0,
    ShellOptionsLogin = 0x1,
};

enum LX_INIT_FEATURE_FLAGS : uint32_t
{
    LxInitFeatureNone = 0,
    LxInitFeatureVirtIo9p = 0x1,
    LxInitFeatureVirtIoFs = 0x2,
    LxInitFeatureDisable9pServer = 0x4,
    LxInitFeatureRootfsCompressed = 0x8,
    LxInitFeatureSystemDistro = 0x10,
    LxInitFeatureDnsTunneling = 0x20,
};

enum LX_INIT_CREATE_PROCESS_FLAGS : uint32_t
{
    LxInitCreateProcessFlagsNone = 0,
    LxInitCreateProcessFlagsStdInConsole = 0x1,
    LxInitCreateProcessFlagsStdOutConsole = 0x2,
    LxInitCreateProcessFlagsStdErrConsole = 0x4,
    LxInitCreateProcessFlagsElevated = 0x8,
    LxInitCreateProcessFlagsInteropEnabled = 0x10,
    LxInitCreateProcessFlagAllowOOBE = 0x20,
};

enum LX_MINI_INIT_MESSAGE_FLAGS : uint32_t
{
    LxMiniInitMessageFlagNone = 0,
    LxMiniInitMessageFlagMountReadOnly = 0x1,
    LxMiniInitMessageFlagCreateOverlayFs = 0x2,
    LxMiniInitMessageFlagLaunchSystemDistro = 0x4,
    LxMiniInitMessageFlagExportCompressGzip = 0x8,
    LxMiniInitMessageFlagExportCompressXzip = 0x10,
    LxMiniInitMessageFlagVerbose = 0x20,
};

enum LX_MINI_INIT_MOUNT_DEVICE_TYPE : uint32_t
{
    LxMiniInitMountDeviceTypeInvalid = 0,
    LxMiniInitMountDeviceTypeLun = 0x1,
    LxMiniInitMountDeviceTypePmem = 0x2,
};

enum LX_MINI_INIT_MEMORY_RECLAIM_MODE : uint32_t
{
    LxMiniInitMemoryReclaimModeDisabled = 0,
    LxMiniInitMemoryReclaimModeGradual = 1,
    LxMiniInitMemoryReclaimModeDropCache = 2,
};

enum LX_MINI_INIT_PORT_TRACKER_TYPE : uint32_t
{
    LxMiniInitPortTrackerTypeNone = 0,
    LxMiniInitPortTrackerTypeMirrored = 1,
    LxMiniInitPortTrackerTypeRelay = 2,
};

enum LX_MINI_INIT_NETWORKING_MODE : uint32_t
{
    LxMiniInitNetworkingModeNone = 0,
    LxMiniInitNetworkingModeNat = 1,
    LxMiniInitNetworkingModeBridged = 2,
    LxMiniInitNetworkingModeMirrored = 3,
    LxMiniInitNetworkingModeConsomme = 4,
};

enum LX_MINI_MOUNT_STEP : uint32_t
{
    LxMiniInitMountStepNone = 0,
    LxMiniInitMountStepFindDevice = 0x1,
    LxMiniInitMountStepFindPartition = 0x2,
    LxMiniInitMountStepMount = 0x3,
    LxMiniInitMountStepUnmount = 0x4,
    LxMiniInitMountStepRmDir = 0x5,
    LxMiniInitMountStepDetectFilesystem = 0x6,
};

enum LX_MINI_CREATE_INSTANCE_STEP : uint32_t
{
    LxInitCreateInstanceStepNone = 0,
    LxInitCreateInstanceStepFormatDisk = 0x1,
    LxInitCreateInstanceStepMountDisk = 0x2,
    LxInitCreateInstanceStepLaunchSystemDistro = 0x3,
    LxInitCreateInstanceStepLaunchInit = 0x3,
    LxInitCreateInstanceStepRunTar = 0x4,
};

// ============================================================================
// Wire Structs (binary-compatible with src/shared/inc/lxinitshared.h)
// ============================================================================

struct MESSAGE_HEADER
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageAny;

    LX_MESSAGE_TYPE MessageType;
    uint32_t MessageSize;
    uint32_t TransactionId;
    uint32_t TransactionStep;
};
static_assert(sizeof(MESSAGE_HEADER) == 16);

template <typename T>
constexpr LX_MESSAGE_TYPE GetResultMessageType() noexcept
{
    if constexpr (std::is_same_v<T, bool>)
    {
        return LxMessageResultBool;
    }
    else if constexpr (std::is_same_v<T, int32_t>)
    {
        return LxMessageResultInt32;
    }
    else if constexpr (std::is_same_v<T, uint32_t>)
    {
        return LxMessageResultUint32;
    }
    else if constexpr (std::is_same_v<T, uint8_t>)
    {
        return LxMessageResultUint8;
    }
    else
    {
        static_assert(!std::is_same_v<T, T>, "Unsupported RESULT_MESSAGE type");
    }
}

template <typename T>
struct RESULT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = GetResultMessageType<T>();

    MESSAGE_HEADER Header;
    T Result;
};
static_assert(sizeof(RESULT_MESSAGE<bool>) == 20);
static_assert(sizeof(RESULT_MESSAGE<uint8_t>) == 20);
static_assert(sizeof(RESULT_MESSAGE<int32_t>) == 20);
static_assert(sizeof(RESULT_MESSAGE<uint32_t>) == 20);

// --- mini_init messages ---

struct LX_INIT_GUEST_CAPABILITIES
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageGuestCapabilities;

    MESSAGE_HEADER Header;
    bool SeccompAvailable;
    bool Ipv6Available;
    uint64_t HvPciSwiotlbBase;
    uint64_t HvPciSwiotlbSize;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_GUEST_CAPABILITIES) == 40);
static_assert(offsetof(LX_INIT_GUEST_CAPABILITIES, HvPciSwiotlbBase) == 24);
static_assert(offsetof(LX_INIT_GUEST_CAPABILITIES, Buffer) == 40);

struct LX_MINI_INIT_EARLY_CONFIG_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageEarlyConfig;

    MESSAGE_HEADER Header;
    uint32_t SwapLun;
    LX_MINI_INIT_MOUNT_DEVICE_TYPE SystemDistroDeviceType;
    uint32_t SystemDistroDeviceId;
    LX_MINI_INIT_MEMORY_RECLAIM_MODE MemoryReclaimMode;
    uint32_t DnsTunnelingIpAddress;
    bool EnableDebugShell;
    bool EnableDnsTunneling;
    bool EnableSafeMode;
    bool DefaultKernel;
    bool IsolateDistroCgroup;
    uint32_t KernelModulesDeviceId;
    uint32_t HostnameOffset;
    uint32_t KernelModulesListOffset;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_EARLY_CONFIG_MESSAGE) == 56);
static_assert(offsetof(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, KernelModulesDeviceId) == 44);
static_assert(offsetof(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, Buffer) == 56);

struct LX_MINI_INIT_NETWORKING_CONFIGURATION
{
    LX_MINI_INIT_NETWORKING_MODE NetworkingMode;
    LX_MINI_INIT_PORT_TRACKER_TYPE PortTrackerType;
    uint16_t EphemeralPortRangeStart;
    uint16_t EphemeralPortRangeEnd;
    bool EnableDhcpClient;
    bool DisableIpv6;
    int32_t DhcpTimeout;
};
static_assert(sizeof(LX_MINI_INIT_NETWORKING_CONFIGURATION) == 20);
static_assert(offsetof(LX_MINI_INIT_NETWORKING_CONFIGURATION, DhcpTimeout) == 16);

struct LX_MINI_INIT_CONFIG_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageInitialConfig;

    MESSAGE_HEADER Header;
    int32_t EntropySize;
    uint32_t EntropyOffset;
    bool EnableGuiApps;
    bool MountGpuShares;
    bool EnableInboxGpuLibs;
    LX_MINI_INIT_NETWORKING_CONFIGURATION NetworkingConfiguration;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_CONFIG_MESSAGE) == 48);
static_assert(offsetof(LX_MINI_INIT_CONFIG_MESSAGE, NetworkingConfiguration) == 28);
static_assert(offsetof(LX_MINI_INIT_CONFIG_MESSAGE, Buffer) == 48);

struct LX_MINI_INIT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageLaunchInit;

    MESSAGE_HEADER Header;
    LX_MINI_INIT_MOUNT_DEVICE_TYPE MountDeviceType;
    uint32_t DeviceId;
    uint32_t FsTypeOffset;
    uint32_t MountOptionsOffset;
    uint32_t VmIdOffset;
    uint32_t DistributionNameOffset;
    uint32_t SharedMemoryRootOffset;
    uint32_t InstallPathOffset;
    uint32_t UserProfileOffset;
    uint32_t Flags;
    uint32_t ConnectPort;
    Guid InstanceId;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_MESSAGE) == 76);
static_assert(offsetof(LX_MINI_INIT_MESSAGE, InstanceId) == 60);
static_assert(offsetof(LX_MINI_INIT_MESSAGE, Buffer) == 76);

struct LX_MINI_INIT_CREATE_INSTANCE_RESULT
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageCreateInstanceResult;

    MESSAGE_HEADER Header;
    int32_t Result;
    LX_MINI_CREATE_INSTANCE_STEP FailureStep;
    uint64_t Pid;
    uint32_t ConnectPort;
    uint32_t WarningsOffset;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_CREATE_INSTANCE_RESULT) == 40);
static_assert(offsetof(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Pid) == 24);
static_assert(offsetof(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Buffer) == 40);

struct LX_MINI_INIT_CHILD_EXIT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageChildExit;

    MESSAGE_HEADER Header;
    uint32_t ChildPid;
    Guid InstanceId;
};
static_assert(sizeof(LX_MINI_INIT_CHILD_EXIT_MESSAGE) == 36);
static_assert(offsetof(LX_MINI_INIT_CHILD_EXIT_MESSAGE, InstanceId) == 20);

struct LX_MINI_INIT_MOUNT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageMount;

    MESSAGE_HEADER Header;
    uint32_t PartitionIndex;
    uint32_t ScsiLun;
    uint32_t TypeOffset;
    uint32_t TargetNameOffset;
    uint32_t OptionsOffset;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_MOUNT_MESSAGE) == 36);
static_assert(offsetof(LX_MINI_INIT_MOUNT_MESSAGE, Buffer) == 36);

struct LX_MINI_INIT_UNMOUNT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageUnmount;

    MESSAGE_HEADER Header;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_UNMOUNT_MESSAGE) == 16);

struct LX_MINI_INIT_DETACH_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageDetach;

    MESSAGE_HEADER Header;
    uint32_t ScsiLun;
};
static_assert(sizeof(LX_MINI_INIT_DETACH_MESSAGE) == 20);

struct LX_MINI_INIT_MOUNT_RESULT_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageMountStatus;

    MESSAGE_HEADER Header;
    int32_t Result;
    LX_MINI_MOUNT_STEP FailureStep;
};
static_assert(sizeof(LX_MINI_INIT_MOUNT_RESULT_MESSAGE) == 24);

struct EJECT_VHD_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageEjectVhd;

    MESSAGE_HEADER Header;
    uint32_t Lun;
};
static_assert(sizeof(EJECT_VHD_MESSAGE) == 20);

struct LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageWaitForPmemDevice;

    MESSAGE_HEADER Header;
    uint32_t PmemId;
};
static_assert(sizeof(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE) == 20);

struct LX_MINI_INIT_MOUNT_FOLDER_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMountFolder;

    MESSAGE_HEADER Header;
    bool ReadOnly;
    uint32_t PathIndex;
    uint32_t NameIndex;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE) == 28);
static_assert(offsetof(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, PathIndex) == 20);

struct LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageResizeDistribution;

    MESSAGE_HEADER Header;
    uint32_t ScsiLun;
    uint64_t NewSize;
};
static_assert(sizeof(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE) == 32);
static_assert(offsetof(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE, NewSize) == 24);

struct LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageResizeDistributionResponse;

    MESSAGE_HEADER Header;
    uint32_t ResponseCode;
};
static_assert(sizeof(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE) == 20);

struct LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageTrimDistribution;

    MESSAGE_HEADER Header;
    uint32_t ScsiLun;
};
static_assert(sizeof(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE) == 20);

struct LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageTrimDistributionResponse;

    MESSAGE_HEADER Header;
    uint32_t ResponseCode;
};
static_assert(sizeof(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE) == 20);

struct LX_MINI_INIT_IMPORT_RESULT
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageImportResult;

    MESSAGE_HEADER Header;
    int32_t Result;
    bool ValidDistribution;
    uint32_t FlavorIndex;
    uint32_t VersionIndex;
    uint32_t ShortcutIconIndex;
    uint32_t ShortcutIconSize;
    uint32_t DefaultNameIndex;
    uint32_t TerminalProfileIndex;
    uint32_t TerminalProfileSize;
    bool GenerateTerminalProfile;
    bool GenerateShortcut;
    char Buffer[];
};
static_assert(sizeof(LX_MINI_INIT_IMPORT_RESULT) == 56);
static_assert(offsetof(LX_MINI_INIT_IMPORT_RESULT, FlavorIndex) == 24);
static_assert(offsetof(LX_MINI_INIT_IMPORT_RESULT, Buffer) == 54);

// --- distro init & session leader messages ---

struct LX_INIT_CONFIGURATION_INFORMATION
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageInitialize;

    MESSAGE_HEADER Header;
    uint32_t HostnameOffset;
    uint32_t DomainnameOffset;
    uint32_t WindowsHostsOffset;
    uint32_t DistributionNameOffset;
    uint32_t Plan9SocketOffset;
    uint32_t TimezoneOffset;
    uint32_t DrvFsVolumesBitmap;
    uint32_t DrvFsDefaultOwner;
    uint32_t FeatureFlags;
    LX_INIT_DRVFS_MOUNT DrvfsMount;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_CONFIGURATION_INFORMATION) == 56);
static_assert(offsetof(LX_INIT_CONFIGURATION_INFORMATION, DrvfsMount) == 52);
static_assert(offsetof(LX_INIT_CONFIGURATION_INFORMATION, Buffer) == 56);

struct LX_INIT_CONFIGURATION_INFORMATION_RESPONSE
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageInitializeResponse;

    MESSAGE_HEADER Header;
    uint32_t Plan9Port;
    uint32_t DefaultUid;
    uint32_t InteropPort;
    bool SystemdEnabled;
    uint64_t PidNamespace;
    uint32_t FlavorIndex;
    uint32_t VersionIndex;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE) == 48);
static_assert(offsetof(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, PidNamespace) == 32);
static_assert(offsetof(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, Buffer) == 48);

struct LX_INIT_TIMEZONE_INFORMATION
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageTimezoneInformation;

    MESSAGE_HEADER Header;
    uint32_t TimezoneOffset;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_TIMEZONE_INFORMATION) == 20);

struct LX_INIT_NETWORK_INFORMATION
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageNetworkInformation;

    MESSAGE_HEADER Header;
    uint32_t FileHeaderIndex;
    uint32_t FileContentsIndex;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_NETWORK_INFORMATION) == 24);

struct LX_INIT_CREATE_SESSION
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateSession;

    MESSAGE_HEADER Header;
    int64_t ConsoleId;
};
static_assert(sizeof(LX_INIT_CREATE_SESSION) == 24);
static_assert(offsetof(LX_INIT_CREATE_SESSION, ConsoleId) == 16);

struct LX_INIT_CREATE_SESSION_RESPONSE
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateSessionResponse;

    MESSAGE_HEADER Header;
    uint32_t Port;
};
static_assert(sizeof(LX_INIT_CREATE_SESSION_RESPONSE) == 20);

struct LX_INIT_CREATE_LOGIN_SESSION
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateLoginSession;

    MESSAGE_HEADER Header;
    uint32_t Uid;
    uint32_t Gid;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_CREATE_LOGIN_SESSION) == 24);

struct LX_INIT_CREATE_PROCESS_UTILITY_VM
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateProcessUtilityVm;

    MESSAGE_HEADER Header;
    uint32_t FilenameOffset;
    uint32_t CurrentWorkingDirectoryOffset;
    uint32_t CommandLineOffset;
    uint32_t EnvironmentOffset;
    uint32_t NtEnvironmentOffset;
    uint32_t NtPathOffset;
    uint32_t ShellOptions;
    uint32_t UsernameOffset;
    uint32_t DefaultUid;
    int32_t Flags;
    uint16_t Rows;
    uint16_t Columns;
    char Buffer[1];
};
static_assert(sizeof(LX_INIT_CREATE_PROCESS_UTILITY_VM) == 64);
static_assert(offsetof(LX_INIT_CREATE_PROCESS_UTILITY_VM, Rows) == 56);
static_assert(offsetof(LX_INIT_CREATE_PROCESS_UTILITY_VM, Columns) == 58);
static_assert(offsetof(LX_INIT_CREATE_PROCESS_UTILITY_VM, Buffer) == 60);

struct LX_INIT_CREATE_PROCESS_RESPONSE
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateProcessResponse;

    MESSAGE_HEADER Header;
    int32_t Result;
    int64_t SignalPipeId;
    uint32_t Flags;
};
static_assert(sizeof(LX_INIT_CREATE_PROCESS_RESPONSE) == 40);
static_assert(offsetof(LX_INIT_CREATE_PROCESS_RESPONSE, SignalPipeId) == 24);
static_assert(offsetof(LX_INIT_CREATE_PROCESS_RESPONSE, Flags) == 32);

struct LX_INIT_PROCESS_EXIT_STATUS
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageExitStatus;

    MESSAGE_HEADER Header;
    int32_t ExitCode;
};
static_assert(sizeof(LX_INIT_PROCESS_EXIT_STATUS) == 20);

struct LX_INIT_WINDOW_SIZE_CHANGED
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageWindowSizeChanged;

    MESSAGE_HEADER Header;
    uint16_t Rows;
    uint16_t Columns;
};
static_assert(sizeof(LX_INIT_WINDOW_SIZE_CHANGED) == 20);

struct LX_INIT_TERMINATE_INSTANCE
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageTerminateInstance;

    MESSAGE_HEADER Header;
    bool Force;
};
static_assert(sizeof(LX_INIT_TERMINATE_INSTANCE) == 20);

struct LX_INIT_STOP_PLAN9_SERVER
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageStopPlan9Server;

    MESSAGE_HEADER Header;
    bool Force;
};
static_assert(sizeof(LX_INIT_STOP_PLAN9_SERVER) == 20);

struct LX_INIT_START_SOCKET_RELAY
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageStartSocketRelay;

    MESSAGE_HEADER Header;
    uint16_t Family;
    uint16_t Port;
    uint64_t BufferSize;
};
static_assert(sizeof(LX_INIT_START_SOCKET_RELAY) == 32);
static_assert(offsetof(LX_INIT_START_SOCKET_RELAY, BufferSize) == 24);

struct LX_INIT_MOUNT_DRVFS
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageRemountDrvfs;

    MESSAGE_HEADER Header;
    bool Admin;
    uint32_t VolumesToMount;
    uint32_t UnreadableVolumes;
    int32_t DefaultOwnerUid;
};
static_assert(sizeof(LX_INIT_MOUNT_DRVFS) == 32);
static_assert(offsetof(LX_INIT_MOUNT_DRVFS, VolumesToMount) == 20);

struct LX_INIT_OOBE_RESULT
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitOobeResult;

    MESSAGE_HEADER Header;
    uint32_t Result;
    int64_t DefaultUid;
};
static_assert(sizeof(LX_INIT_OOBE_RESULT) == 32);
static_assert(offsetof(LX_INIT_OOBE_RESULT, DefaultUid) == 24);

struct LX_INIT_QUERY_ENVIRONMENT_VARIABLE
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageQueryEnvironmentVariable;

    MESSAGE_HEADER Header;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_QUERY_ENVIRONMENT_VARIABLE) == 16);

struct LX_INIT_QUERY_VM_ID
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageQueryVmId;

    MESSAGE_HEADER Header;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_QUERY_VM_ID) == 16);

// --- NT interop (binfmt) messages ---
// N.B.: Offsets inside LX_INIT_CREATE_NT_PROCESS_COMMON are relative to the start of `Common`
// (starting at offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer) == 25), NOT the outer struct.

struct LX_INIT_CREATE_NT_PROCESS_COMMON
{
    uint32_t FilenameOffset;
    uint32_t CurrentWorkingDirectoryOffset;
    uint32_t CommandLineOffset;
    uint16_t CommandLineCount;
    uint32_t EnvironmentOffset;
    uint16_t Rows;
    uint16_t Columns;
    bool CreatePseudoconsole;
    char Buffer[];
};
static_assert(sizeof(LX_INIT_CREATE_NT_PROCESS_COMMON) == 28);
static_assert(offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, EnvironmentOffset) == 16);
static_assert(offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer) == 25);

struct LX_INIT_CREATE_NT_PROCESS_UTILITY_VM
{
    static constexpr LX_MESSAGE_TYPE Type = LxInitMessageCreateProcessUtilityVm;

    MESSAGE_HEADER Header;
    uint32_t Port;
    LX_INIT_CREATE_NT_PROCESS_COMMON Common;
};
static_assert(sizeof(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM) == 48);
static_assert(offsetof(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common) == 20);
static_assert(offsetof(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common) + offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer) == 45);

// --- GNS & localhost port-relay messages ---

struct LX_GNS_RESULT
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageResult;

    MESSAGE_HEADER Header;
    int32_t Result;
    char Buffer[];
};
static_assert(sizeof(LX_GNS_RESULT) == 20);

struct LX_GNS_INTERFACE_CONFIGURATION
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageInterfaceConfiguration;

    MESSAGE_HEADER Header;
    char Content[];
};
static_assert(sizeof(LX_GNS_INTERFACE_CONFIGURATION) == 16);

struct LX_GNS_NOTIFICATION
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageNotification;

    MESSAGE_HEADER Header;
    Guid AdapterId;
    char Content[];
};
static_assert(sizeof(LX_GNS_NOTIFICATION) == 32);
static_assert(offsetof(LX_GNS_NOTIFICATION, AdapterId) == 16);
static_assert(offsetof(LX_GNS_NOTIFICATION, Content) == 32);

struct LX_GNS_JSON_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxMiniInitMessageAny;

    MESSAGE_HEADER Header;
    char Content[];
};
static_assert(sizeof(LX_GNS_JSON_MESSAGE) == 16);

struct LX_GNS_PORT_ALLOCATION_REQUEST
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessagePortMappingRequest;

    MESSAGE_HEADER Header;
    uint32_t Address32[4];
    uint16_t Port;
    int32_t Af;
    int32_t Protocol;
    bool Allocate;
};
static_assert(sizeof(LX_GNS_PORT_ALLOCATION_REQUEST) == 48);
static_assert(offsetof(LX_GNS_PORT_ALLOCATION_REQUEST, Af) == 36);

struct LX_GNS_SET_PORT_LISTENER
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageSetPortListener;

    MESSAGE_HEADER Header;
    int32_t HvSocketPort;
};
static_assert(sizeof(LX_GNS_SET_PORT_LISTENER) == 20);

struct LX_GNS_PORT_LISTENER_RELAY
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageListenerRelay;

    MESSAGE_HEADER Header;
    uint16_t Family;
    uint16_t Port;
    uint32_t Address[4];
};
static_assert(sizeof(LX_GNS_PORT_LISTENER_RELAY) == 36);

struct LX_GNS_DNS_CLIENT_IDENTIFIER
{
    uint8_t Protocol;
    uint32_t DnsClientId;
};
static_assert(sizeof(LX_GNS_DNS_CLIENT_IDENTIFIER) == 8);

struct LX_GNS_DNS_TUNNELING_MESSAGE
{
    static constexpr LX_MESSAGE_TYPE Type = LxGnsMessageDnsTunneling;

    MESSAGE_HEADER Header;
    LX_GNS_DNS_CLIENT_IDENTIFIER DnsClientIdentifier;
    char Buffer[];
};
static_assert(sizeof(LX_GNS_DNS_TUNNELING_MESSAGE) == 24);
static_assert(offsetof(LX_GNS_DNS_TUNNELING_MESSAGE, Buffer) == 24);

// ============================================================================
// Safe Zero-Dependency MessageWriter & MessageReader
// ============================================================================

namespace detail {

template <typename T>
constexpr size_t PayloadStartOffset() noexcept
{
    if constexpr (requires { T::Buffer; })
    {
        return offsetof(T, Buffer);
    }
    else if constexpr (requires { T::Content; })
    {
        return offsetof(T, Content);
    }
    else
    {
        return sizeof(T);
    }
}

} // namespace detail

template <typename TMessage>
class MessageWriter
{
public:
    explicit MessageWriter(LX_MESSAGE_TYPE type = TMessage::Type)
    {
        constexpr size_t kStart = detail::PayloadStartOffset<TMessage>();
        m_buffer.assign(kStart, 0);
        auto* hdr = HeaderPtr();
        hdr->MessageType = type;
        hdr->MessageSize = static_cast<uint32_t>(kStart);
        hdr->TransactionId = 0;
        hdr->TransactionStep = static_cast<uint32_t>(TRANSACTION_STEP::NONE);
    }

    TMessage* operator->() noexcept
    {
        return reinterpret_cast<TMessage*>(m_buffer.data());
    }

    const TMessage* operator->() const noexcept
    {
        return reinterpret_cast<const TMessage*>(m_buffer.data());
    }

    void SetTransaction(uint32_t transactionId, TRANSACTION_STEP step) noexcept
    {
        auto* hdr = HeaderPtr();
        hdr->TransactionId = transactionId;
        hdr->TransactionStep = static_cast<uint32_t>(step);
    }

    // Appends a NUL-terminated UTF-8 string to the variable-length tail without setting an offset field.
    void WriteString(std::string_view text)
    {
        const size_t oldSize = m_buffer.size();
        m_buffer.resize(oldSize + text.size() + 1);
        if (!text.empty())
        {
            std::memcpy(m_buffer.data() + oldSize, text.data(), text.size());
        }
        m_buffer[oldSize + text.size()] = 0;
        HeaderPtr()->MessageSize = static_cast<uint32_t>(m_buffer.size());
    }

    // Appends a NUL-terminated UTF-8 string and stores its struct-relative offset in `offsetField`.
    void WriteString(uint32_t& offsetField, std::string_view text)
    {
        const size_t fieldPos = FieldOffset(offsetField);
        const uint32_t valueOffset = static_cast<uint32_t>(m_buffer.size());
        WriteString(text);
        WriteField(fieldPos, valueOffset);
    }

    // Appends raw bytes and stores their struct-relative offset.
    void WriteBytes(uint32_t& offsetField, std::span<const uint8_t> data)
    {
        const size_t fieldPos = FieldOffset(offsetField);
        const uint32_t valueOffset = static_cast<uint32_t>(m_buffer.size());
        WriteRawBytes(data);
        WriteField(fieldPos, valueOffset);
    }

    void WriteRawBytes(std::span<const uint8_t> data)
    {
        if (!data.empty())
        {
            const size_t oldSize = m_buffer.size();
            m_buffer.resize(oldSize + data.size());
            std::memcpy(m_buffer.data() + oldSize, data.data(), data.size());
            HeaderPtr()->MessageSize = static_cast<uint32_t>(m_buffer.size());
        }
    }

    // Writes a WSL length-prefixed string array: [int32_t len, bytes...]* followed by int32_t(-1).
    // Matches wsl::shared::MessageWriter::WriteStringArray in src/shared/inc/message.h.
    void WriteStringArray(uint32_t& offsetField, const std::vector<std::string>& items)
    {
        const size_t fieldPos = FieldOffset(offsetField);
        const uint32_t valueOffset = static_cast<uint32_t>(m_buffer.size());

        size_t totalBytes = sizeof(int32_t);
        for (const auto& s : items)
        {
            totalBytes += sizeof(int32_t) + s.size();
        }

        const size_t writePos = m_buffer.size();
        m_buffer.resize(writePos + totalBytes);
        uint8_t* dst = m_buffer.data() + writePos;

        for (const auto& s : items)
        {
            assert(s.size() <= static_cast<size_t>(std::numeric_limits<int32_t>::max()));
            const int32_t len = static_cast<int32_t>(s.size());
            std::memcpy(dst, &len, sizeof(len));
            dst += sizeof(len);
            if (!s.empty())
            {
                std::memcpy(dst, s.data(), s.size());
                dst += s.size();
            }
        }

        const int32_t sentinel = -1;
        std::memcpy(dst, &sentinel, sizeof(sentinel));

        WriteField(fieldPos, valueOffset);
        HeaderPtr()->MessageSize = static_cast<uint32_t>(m_buffer.size());
    }

    // Ensures message buffer is at least sizeof(TMessage) bytes (matching upstream MessageWriter::Span)
    // and returns a view of the serialized wire bytes.
    std::span<const uint8_t> Span()
    {
        EnsureMinSize();
        return m_buffer;
    }

    std::vector<uint8_t> MoveBuffer()
    {
        EnsureMinSize();
        return std::move(m_buffer);
    }

private:
    MESSAGE_HEADER* HeaderPtr() noexcept
    {
        return reinterpret_cast<MESSAGE_HEADER*>(m_buffer.data());
    }

    size_t FieldOffset(const uint32_t& field) const noexcept
    {
        const auto* base = m_buffer.data();
        const auto* ptr = reinterpret_cast<const uint8_t*>(&field);
        assert(ptr >= base && ptr + sizeof(uint32_t) <= base + m_buffer.size());
        return static_cast<size_t>(ptr - base);
    }

    void WriteField(size_t pos, uint32_t value) noexcept
    {
        std::memcpy(m_buffer.data() + pos, &value, sizeof(value));
    }

    void EnsureMinSize()
    {
        if (m_buffer.size() < sizeof(TMessage))
        {
            m_buffer.resize(sizeof(TMessage), 0);
            HeaderPtr()->MessageSize = static_cast<uint32_t>(m_buffer.size());
        }
    }

    std::vector<uint8_t> m_buffer;
};

class MessageReader
{
public:
    explicit MessageReader(std::span<const uint8_t> bytes) noexcept : m_bytes(bytes)
    {
    }

    bool HasValidHeader() const noexcept
    {
        const auto* hdr = Header();
        return hdr && hdr->MessageSize >= sizeof(MESSAGE_HEADER) && hdr->MessageSize <= m_bytes.size();
    }

    const MESSAGE_HEADER* Header() const noexcept
    {
        if (m_bytes.size() < sizeof(MESSAGE_HEADER))
        {
            return nullptr;
        }
        return reinterpret_cast<const MESSAGE_HEADER*>(m_bytes.data());
    }

    template <typename TMessage>
    const TMessage* As() const noexcept
    {
        if (!HasValidHeader() || Header()->MessageSize < detail::PayloadStartOffset<TMessage>())
        {
            return nullptr;
        }
        return reinterpret_cast<const TMessage*>(m_bytes.data());
    }

    // Reads a NUL-terminated string at a struct-relative byte offset.
    // Offset 0 returns an empty string_view (upstream convention for unset optional strings).
    std::optional<std::string_view> ReadString(uint32_t offset) const noexcept
    {
        return ReadRelativeString(0, offset);
    }

    // Reads a NUL-terminated string starting at `bufferOffset` (e.g. offsetof(T, Buffer) or offsetof(T, Content)).
    std::optional<std::string_view> ReadTailString(size_t bufferOffset) const noexcept
    {
        if (!HasValidHeader())
        {
            return std::nullopt;
        }
        return ReadNulTerminatedFrom(0, bufferOffset);
    }

    // Reads a NUL-terminated string at an offset relative to a nested base (e.g. LX_INIT_CREATE_NT_PROCESS_COMMON).
    std::optional<std::string_view> ReadRelativeString(size_t baseOffset, uint32_t relativeOffset) const noexcept
    {
        if (!HasValidHeader())
        {
            return std::nullopt;
        }
        if (relativeOffset == 0)
        {
            return std::string_view{};
        }
        return ReadNulTerminatedFrom(baseOffset, relativeOffset);
    }

    // Reads a WSL length-prefixed string array: [int32_t len, bytes...]* terminated by int32_t(-1).
    std::optional<std::vector<std::string>> ReadStringArray(uint32_t offset) const
    {
        if (!HasValidHeader())
        {
            return std::nullopt;
        }
        if (offset == 0)
        {
            return std::vector<std::string>{};
        }

        const size_t msgSize = Header()->MessageSize;
        size_t pos = offset;
        std::vector<std::string> result;
        while (true)
        {
            if (pos > msgSize || msgSize - pos < sizeof(int32_t))
            {
                return std::nullopt;
            }
            int32_t len = 0;
            std::memcpy(&len, m_bytes.data() + pos, sizeof(len));
            pos += sizeof(int32_t);
            if (len == -1)
            {
                return result;
            }
            if (len < 0 || static_cast<size_t>(len) > msgSize - pos)
            {
                return std::nullopt;
            }
            result.emplace_back(reinterpret_cast<const char*>(m_bytes.data() + pos), static_cast<size_t>(len));
            pos += static_cast<size_t>(len);
        }
    }

    // Parses consecutive NUL-terminated command-line arguments from LX_INIT_CREATE_NT_PROCESS_COMMON.
    std::optional<std::vector<std::string>> ReadNtProcessArgs(size_t commonOffset, uint32_t cmdOffset, uint16_t count) const
    {
        if (!HasValidHeader())
        {
            return std::nullopt;
        }
        const size_t msgSize = Header()->MessageSize;
        if (commonOffset > msgSize || cmdOffset > msgSize - commonOffset)
        {
            return std::nullopt;
        }

        size_t pos = commonOffset + cmdOffset;
        std::vector<std::string> args;
        args.reserve(count);
        for (uint16_t i = 0; i < count; ++i)
        {
            const auto arg = ReadNulTerminatedFrom(0, pos);
            if (!arg)
            {
                return std::nullopt;
            }
            args.emplace_back(*arg);
            pos += arg->size() + 1;
        }
        return args;
    }

private:
    std::optional<std::string_view> ReadNulTerminatedFrom(size_t baseOffset, size_t relOffset) const noexcept
    {
        const size_t msgSize = Header()->MessageSize;
        if (baseOffset > msgSize || relOffset > msgSize - baseOffset)
        {
            return std::nullopt;
        }
        const size_t pos = baseOffset + relOffset;
        const size_t remaining = msgSize - pos;
        const auto* start = reinterpret_cast<const char*>(m_bytes.data() + pos);
        const void* nul = std::memchr(start, '\0', remaining);
        if (nul == nullptr)
        {
            return std::nullopt;
        }
        const size_t len = static_cast<size_t>(static_cast<const char*>(nul) - start);
        return std::string_view(start, len);
    }

    std::span<const uint8_t> m_bytes;
};

} // namespace wsl::portable::proto

#if defined(_MSC_VER)
#pragma warning(pop)
#elif defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
