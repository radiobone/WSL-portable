// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
//
// Compile-time ABI layout verification and runtime serialization tests for
// wsl::portable::proto wire types against upstream src/shared/inc/lxinitshared.h.
//
// Default standalone build (macOS / Linux / Windows, zero external deps):
//   clang++ -std=c++20 -Wall -Wextra -Werror -Isrc/portable/common \
//       src/portable/tests/test_protocol_layout.cpp -o test_protocol_layout && ./test_protocol_layout
//
// Optional direct cross-header verification against src/shared/inc/lxinitshared.h:
//   Compile with -DWSL_VERIFY_UPSTREAM_HEADER -D_AMD64_ \
//       -DWSL_PACKAGE_VERSION_MAJOR=2 -DWSL_PACKAGE_VERSION_MINOR=6 -DWSL_PACKAGE_VERSION_REVISION=0 \
//       -I<stub_inc> -Isrc/shared/inc -Isrc/linux/inc -Isrc/portable/common

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "WslProtocolTypes.h"

#ifdef WSL_VERIFY_UPSTREAM_HEADER
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wpedantic"
#pragma clang diagnostic ignored "-Wc99-extensions"
#pragma clang diagnostic ignored "-Wflexible-array-extensions"
#pragma clang diagnostic ignored "-Wgnu-variable-sized-type-not-at-end"
#pragma clang diagnostic ignored "-Wsign-compare"
#pragma clang diagnostic ignored "-Wunused-parameter"
#endif
#include "lxinitshared.h"
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
#endif

namespace P = wsl::portable::proto;

// ============================================================================
// Helper macros for exact field/struct assertions (+ optional upstream diff)
// ============================================================================

#ifdef WSL_VERIFY_UPSTREAM_HEADER
#define CHECK_STRUCT(Name, ExpectedSize, ExpectedAlign) \
    static_assert(sizeof(P::Name) == (ExpectedSize), "sizeof(proto::" #Name ") mismatch"); \
    static_assert(alignof(P::Name) == (ExpectedAlign), "alignof(proto::" #Name ") mismatch"); \
    static_assert(sizeof(P::Name) == sizeof(::Name), "proto::" #Name " sizeof differs from upstream ::" #Name); \
    static_assert(alignof(P::Name) == alignof(::Name), "proto::" #Name " alignof differs from upstream ::" #Name)

#define CHECK_FIELD(Name, Field, ExpectedOffset, ExpectedSize) \
    static_assert(offsetof(P::Name, Field) == (ExpectedOffset), "offsetof(proto::" #Name ", " #Field ") mismatch"); \
    static_assert(sizeof(static_cast<P::Name*>(nullptr)->Field) == (ExpectedSize), "sizeof(proto::" #Name "::" #Field ") mismatch"); \
    static_assert(offsetof(P::Name, Field) == offsetof(::Name, Field), "proto::" #Name "::" #Field " offset differs from upstream"); \
    static_assert(sizeof(static_cast<P::Name*>(nullptr)->Field) == sizeof(static_cast<::Name*>(nullptr)->Field), "proto::" #Name "::" #Field " size differs from upstream")

#define CHECK_FLEX(Name, Field, ExpectedOffset) \
    static_assert(offsetof(P::Name, Field) == (ExpectedOffset), "offsetof(proto::" #Name ", " #Field ") mismatch"); \
    static_assert(offsetof(P::Name, Field) == offsetof(::Name, Field), "proto::" #Name "::" #Field " flex offset differs from upstream")

#define CHECK_TYPE_TAG(Name) \
    static_assert(static_cast<uint32_t>(P::Name::Type) <= 113u, "proto::" #Name "::Type out of range")

#define CHECK_ENUM(EnumVal, ExpectedValue) \
    static_assert(static_cast<uint32_t>(P::EnumVal) == (ExpectedValue), "proto::" #EnumVal " numeric mismatch"); \
    static_assert(static_cast<uint32_t>(P::EnumVal) == static_cast<uint32_t>(::EnumVal), "proto::" #EnumVal " differs from upstream")
#else
#define CHECK_STRUCT(Name, ExpectedSize, ExpectedAlign) \
    static_assert(sizeof(P::Name) == (ExpectedSize), "sizeof(proto::" #Name ") mismatch"); \
    static_assert(alignof(P::Name) == (ExpectedAlign), "alignof(proto::" #Name ") mismatch")

#define CHECK_FIELD(Name, Field, ExpectedOffset, ExpectedSize) \
    static_assert(offsetof(P::Name, Field) == (ExpectedOffset), "offsetof(proto::" #Name ", " #Field ") mismatch"); \
    static_assert(sizeof(static_cast<P::Name*>(nullptr)->Field) == (ExpectedSize), "sizeof(proto::" #Name "::" #Field ") mismatch")

#define CHECK_FLEX(Name, Field, ExpectedOffset) \
    static_assert(offsetof(P::Name, Field) == (ExpectedOffset), "offsetof(proto::" #Name ", " #Field ") mismatch")

#define CHECK_TYPE_TAG(Name) \
    static_assert(static_cast<uint32_t>(P::Name::Type) <= 113u, "proto::" #Name "::Type out of range")

#define CHECK_ENUM(EnumVal, ExpectedValue) \
    static_assert(static_cast<uint32_t>(P::EnumVal) == (ExpectedValue), "proto::" #EnumVal " numeric mismatch")
#endif

// ============================================================================
// 1. All LX_MESSAGE_TYPE enum values (0..113)
// ============================================================================

CHECK_ENUM(LxMiniInitMessageAny, 0);
CHECK_ENUM(LxInitMessageCreateProcess, 1);
CHECK_ENUM(LxInitMessageCreateSession, 2);
CHECK_ENUM(LxInitMessageCreateSessionResponse, 3);
CHECK_ENUM(LxInitMessageNetworkInformation, 4);
CHECK_ENUM(LxInitMessageInitialize, 5);
CHECK_ENUM(LxInitMessageInitializeResponse, 6);
CHECK_ENUM(LxInitMessageTimezoneInformation, 7);
CHECK_ENUM(LxInitMessageCreateProcessUtilityVm, 8);
CHECK_ENUM(LxInitMessageExitStatus, 9);
CHECK_ENUM(LxInitMessageWindowSizeChanged, 10);
CHECK_ENUM(LxInitMessageCreateProcessResponse, 11);
CHECK_ENUM(LxInitMessageQueryDrvfsElevated, 12);
CHECK_ENUM(LxInitMessageRemountDrvfs, 13);
CHECK_ENUM(LxInitMessageTerminateInstance, 14);
CHECK_ENUM(LxInitMessageStartSocketRelay, 15);
CHECK_ENUM(LxInitMessageQueryEnvironmentVariable, 16);
CHECK_ENUM(LxInitMessageQueryFeatureFlags, 17);
CHECK_ENUM(LxInitMessageKernelVersion, 18);
CHECK_ENUM(LxInitMessageAddVirtioFsDevice, 19);
CHECK_ENUM(LxInitMessageAddVirtioFsDeviceResponse, 20);
CHECK_ENUM(LxInitMessageRemountVirtioFsDevice, 21);
CHECK_ENUM(LxInitMessageStartDistroInit, 22);
CHECK_ENUM(LxInitMessageCreateLoginSession, 23);
CHECK_ENUM(LxInitMessageStopPlan9Server, 24);
CHECK_ENUM(LxInitMessageQueryNetworkingMode, 25);
CHECK_ENUM(LxInitMessageQueryVmId, 26);
CHECK_ENUM(LxInitCreateProcess, 27);
CHECK_ENUM(LxInitOobeResult, 28);
CHECK_ENUM(LxMiniInitMessageLaunchInit, 29);
CHECK_ENUM(LxMiniInitMessageImport, 30);
CHECK_ENUM(LxMiniInitMessageImportInplace, 31);
CHECK_ENUM(LxMiniInitMessageExport, 32);
CHECK_ENUM(LxMiniInitMessageCreateInstanceResult, 33);
CHECK_ENUM(LxMiniInitMessageImportResult, 34);
CHECK_ENUM(LxMiniInitMessageEjectVhd, 35);
CHECK_ENUM(LxMiniInitMessageEarlyConfig, 36);
CHECK_ENUM(LxMiniInitMessageInitialConfig, 37);
CHECK_ENUM(LxMiniInitMessageMount, 38);
CHECK_ENUM(LxMiniInitMessageUnmount, 39);
CHECK_ENUM(LxMiniInitMessageDetach, 40);
CHECK_ENUM(LxMiniInitMessageMountStatus, 41);
CHECK_ENUM(LxMiniInitMessageNetworkInfo, 42);
CHECK_ENUM(LxMiniInitMessageGuestCapabilities, 43);
CHECK_ENUM(LxMiniInitMessageWaitForPmemDevice, 44);
CHECK_ENUM(LxMiniInitMessageChildExit, 45);
CHECK_ENUM(LxMiniInitMountFolder, 46);
CHECK_ENUM(LxMiniInitCreateInstancePid, 47);
CHECK_ENUM(LxMiniInitTelemetryMessage, 48);
CHECK_ENUM(LxMinitWaitForPmemDeviceResult, 49);
CHECK_ENUM(LxMiniInitMessageResizeDistribution, 50);
CHECK_ENUM(LxMiniInitMessageResizeDistributionResponse, 51);
CHECK_ENUM(LxProcessCrash, 52);
CHECK_ENUM(LxGnsMessageInterfaceConfiguration, 53);
CHECK_ENUM(LxGnsMessageResult, 54);
CHECK_ENUM(LxGnsMessageNotification, 55);
CHECK_ENUM(LxGnsMessagePortMappingRequest, 56);
CHECK_ENUM(LxGnsMessagePortMappingResponse, 57);
CHECK_ENUM(LxGnsMessageSetPortListener, 58);
CHECK_ENUM(LxGnsMessagePortListenerRelayStart, 59);
CHECK_ENUM(LxGnsMessagePortListenerRelayStop, 60);
CHECK_ENUM(LxGnsMessageVmNicCreatedNotification, 61);
CHECK_ENUM(LxGnsMessageCreateDeviceRequest, 62);
CHECK_ENUM(LxGnsMessageModifyGuestDeviceSettingRequest, 63);
CHECK_ENUM(LxGnsMessageLoopbackRoutesRequest, 64);
CHECK_ENUM(LxGnsMessageDeviceSettingRequest, 65);
CHECK_ENUM(LxGnsMessageIfStateChangeRequest, 66);
CHECK_ENUM(LxGnsMessageIfStateChangeResponse, 67);
CHECK_ENUM(LxGnsMessageInitialIpConfigurationNotification, 68);
CHECK_ENUM(LxGnsMessageSetupIpv6, 69);
CHECK_ENUM(LxGnsMessageDnsTunneling, 70);
CHECK_ENUM(LxGnsMessageNoOp, 71);
CHECK_ENUM(LxGnsMessageGlobalNetFilter, 72);
CHECK_ENUM(LxGnsMessageInterfaceNetFilter, 73);
CHECK_ENUM(LxGnsMessageConnectTestRequest, 74);
CHECK_ENUM(LxGnsMessageListenerRelay, 75);
CHECK_ENUM(LxMessageResultBool, 76);
CHECK_ENUM(LxMessageResultInt32, 77);
CHECK_ENUM(LxMessageResultUint32, 78);
CHECK_ENUM(LxMessageResultUint8, 79);
CHECK_ENUM(LxMessageWSLCMount, 80);
CHECK_ENUM(LxMessageWSLCMountResult, 81);
CHECK_ENUM(LxMessageWSLCError, 82);
CHECK_ENUM(LxMessageWSLCGetDisk, 83);
CHECK_ENUM(LxMessageWSLCGetDiskResult, 84);
CHECK_ENUM(LxMessageWSLCExec, 85);
CHECK_ENUM(LxMessageWSLCFork, 86);
CHECK_ENUM(LxMessageWSLCForkResult, 87);
CHECK_ENUM(LxMessageWSLCConnect, 88);
CHECK_ENUM(LxMessageWSLCAccept, 89);
CHECK_ENUM(LxMessageWSLCWaitPid, 90);
CHECK_ENUM(LxMessageWSLCWaitPidResponse, 91);
CHECK_ENUM(LxMessageWSLCSignal, 92);
CHECK_ENUM(LxMessageWSLCRelayTty, 93);
CHECK_ENUM(LxMessageWSLCMapPort, 94);
CHECK_ENUM(LxMessageWSLCConnectRelay, 95);
CHECK_ENUM(LxMessageWSLCPortRelay, 96);
CHECK_ENUM(LxMessageWSLCUnmount, 97);
CHECK_ENUM(LxMessageWSLCDetach, 98);
CHECK_ENUM(LxMessageWSLCTerminalChanged, 99);
CHECK_ENUM(LxMessageWSLCWatchProcesses, 100);
CHECK_ENUM(LxMessageWSLCProcessExited, 101);
CHECK_ENUM(LxMessageWSLCUnixConnect, 102);
CHECK_ENUM(LxMessageWSLCGetGuestCapabilities, 103);
CHECK_ENUM(LxMessageWSLCGetGuestCapabilitiesResult, 104);
CHECK_ENUM(LxMessageWSLCListDir, 105);
CHECK_ENUM(LxMessageWSLCListDirResult, 106);
CHECK_ENUM(LxMessageWSLCMountVirtioFs, 107);
CHECK_ENUM(LxMessageWSLCWriteFile, 108);
CHECK_ENUM(LxMiniInitMessageTrimDistribution, 109);
CHECK_ENUM(LxMiniInitMessageTrimDistributionResponse, 110);
CHECK_ENUM(LxMessageWSLCMountModules, 111);
CHECK_ENUM(LxMessageWSLCReadFile, 112);
CHECK_ENUM(LxMessageWSLCReadFileResult, 113);

// ============================================================================
// 2. Companion enums (steps, flags, modes)
// ============================================================================

CHECK_ENUM(TRANSACTION_STEP::NONE, 0);
CHECK_ENUM(TRANSACTION_STEP::REQUEST, 1);
CHECK_ENUM(TRANSACTION_STEP::FIRST_REPLY, 2);

CHECK_ENUM(LxInitDrvfsMountNone, 0);
CHECK_ENUM(LxInitDrvfsMountNonElevated, 1);
CHECK_ENUM(LxInitDrvfsMountElevated, 2);

CHECK_ENUM(ShellOptionsLogin, 0x1);

CHECK_ENUM(LxInitFeatureNone, 0);
CHECK_ENUM(LxInitFeatureVirtIo9p, 0x1);
CHECK_ENUM(LxInitFeatureVirtIoFs, 0x2);
CHECK_ENUM(LxInitFeatureDisable9pServer, 0x4);
CHECK_ENUM(LxInitFeatureRootfsCompressed, 0x8);
CHECK_ENUM(LxInitFeatureSystemDistro, 0x10);
CHECK_ENUM(LxInitFeatureDnsTunneling, 0x20);

CHECK_ENUM(LxInitCreateProcessFlagsNone, 0);
CHECK_ENUM(LxInitCreateProcessFlagsStdInConsole, 0x1);
CHECK_ENUM(LxInitCreateProcessFlagsStdOutConsole, 0x2);
CHECK_ENUM(LxInitCreateProcessFlagsStdErrConsole, 0x4);
CHECK_ENUM(LxInitCreateProcessFlagsElevated, 0x8);
CHECK_ENUM(LxInitCreateProcessFlagsInteropEnabled, 0x10);
CHECK_ENUM(LxInitCreateProcessFlagAllowOOBE, 0x20);

CHECK_ENUM(LxMiniInitMessageFlagNone, 0);
CHECK_ENUM(LxMiniInitMessageFlagMountReadOnly, 0x1);
CHECK_ENUM(LxMiniInitMessageFlagCreateOverlayFs, 0x2);
CHECK_ENUM(LxMiniInitMessageFlagLaunchSystemDistro, 0x4);
CHECK_ENUM(LxMiniInitMessageFlagExportCompressGzip, 0x8);
CHECK_ENUM(LxMiniInitMessageFlagExportCompressXzip, 0x10);
CHECK_ENUM(LxMiniInitMessageFlagVerbose, 0x20);

CHECK_ENUM(LxMiniInitMountDeviceTypeInvalid, 0);
CHECK_ENUM(LxMiniInitMountDeviceTypeLun, 0x1);
CHECK_ENUM(LxMiniInitMountDeviceTypePmem, 0x2);

CHECK_ENUM(LxMiniInitMemoryReclaimModeDisabled, 0);
CHECK_ENUM(LxMiniInitMemoryReclaimModeGradual, 1);
CHECK_ENUM(LxMiniInitMemoryReclaimModeDropCache, 2);

CHECK_ENUM(LxMiniInitPortTrackerTypeNone, 0);
CHECK_ENUM(LxMiniInitPortTrackerTypeMirrored, 1);
CHECK_ENUM(LxMiniInitPortTrackerTypeRelay, 2);

CHECK_ENUM(LxMiniInitNetworkingModeNone, 0);
CHECK_ENUM(LxMiniInitNetworkingModeNat, 1);
CHECK_ENUM(LxMiniInitNetworkingModeBridged, 2);
CHECK_ENUM(LxMiniInitNetworkingModeMirrored, 3);
CHECK_ENUM(LxMiniInitNetworkingModeConsomme, 4);

CHECK_ENUM(LxMiniInitMountStepNone, 0);
CHECK_ENUM(LxMiniInitMountStepFindDevice, 0x1);
CHECK_ENUM(LxMiniInitMountStepFindPartition, 0x2);
CHECK_ENUM(LxMiniInitMountStepMount, 0x3);
CHECK_ENUM(LxMiniInitMountStepUnmount, 0x4);
CHECK_ENUM(LxMiniInitMountStepRmDir, 0x5);
CHECK_ENUM(LxMiniInitMountStepDetectFilesystem, 0x6);

CHECK_ENUM(LxInitCreateInstanceStepNone, 0);
CHECK_ENUM(LxInitCreateInstanceStepFormatDisk, 0x1);
CHECK_ENUM(LxInitCreateInstanceStepMountDisk, 0x2);
CHECK_ENUM(LxInitCreateInstanceStepLaunchSystemDistro, 0x3);
CHECK_ENUM(LxInitCreateInstanceStepLaunchInit, 0x3);
CHECK_ENUM(LxInitCreateInstanceStepRunTar, 0x4);

// ============================================================================
// 3. GUID layout
// ============================================================================

static_assert(sizeof(P::Guid) == 16);
static_assert(alignof(P::Guid) == 4);
static_assert(offsetof(P::Guid, Data1) == 0);
static_assert(offsetof(P::Guid, Data2) == 4);
static_assert(offsetof(P::Guid, Data3) == 6);
static_assert(offsetof(P::Guid, Data4) == 8);
#ifdef WSL_VERIFY_UPSTREAM_HEADER
static_assert(sizeof(P::Guid) == sizeof(::GUID));
static_assert(alignof(P::Guid) == alignof(::GUID));
static_assert(offsetof(P::Guid, Data1) == offsetof(::GUID, Data1));
static_assert(offsetof(P::Guid, Data2) == offsetof(::GUID, Data2));
static_assert(offsetof(P::Guid, Data3) == offsetof(::GUID, Data3));
static_assert(offsetof(P::Guid, Data4) == offsetof(::GUID, Data4));
#endif

// ============================================================================
// 4. Header & RESULT_MESSAGE<T>
// ============================================================================

CHECK_STRUCT(MESSAGE_HEADER, 16, 4);
CHECK_TYPE_TAG(MESSAGE_HEADER);
CHECK_FIELD(MESSAGE_HEADER, MessageType, 0, 4);
CHECK_FIELD(MESSAGE_HEADER, MessageSize, 4, 4);
CHECK_FIELD(MESSAGE_HEADER, TransactionId, 8, 4);
CHECK_FIELD(MESSAGE_HEADER, TransactionStep, 12, 4);

CHECK_STRUCT(RESULT_MESSAGE<bool>, 20, 4);
CHECK_TYPE_TAG(RESULT_MESSAGE<bool>);
CHECK_FIELD(RESULT_MESSAGE<bool>, Header, 0, 16);
CHECK_FIELD(RESULT_MESSAGE<bool>, Result, 16, 1);

CHECK_STRUCT(RESULT_MESSAGE<uint8_t>, 20, 4);
CHECK_TYPE_TAG(RESULT_MESSAGE<uint8_t>);
CHECK_FIELD(RESULT_MESSAGE<uint8_t>, Header, 0, 16);
CHECK_FIELD(RESULT_MESSAGE<uint8_t>, Result, 16, 1);

CHECK_STRUCT(RESULT_MESSAGE<int32_t>, 20, 4);
CHECK_TYPE_TAG(RESULT_MESSAGE<int32_t>);
CHECK_FIELD(RESULT_MESSAGE<int32_t>, Header, 0, 16);
CHECK_FIELD(RESULT_MESSAGE<int32_t>, Result, 16, 4);

CHECK_STRUCT(RESULT_MESSAGE<uint32_t>, 20, 4);
CHECK_TYPE_TAG(RESULT_MESSAGE<uint32_t>);
CHECK_FIELD(RESULT_MESSAGE<uint32_t>, Header, 0, 16);
CHECK_FIELD(RESULT_MESSAGE<uint32_t>, Result, 16, 4);

// ============================================================================
// 5. mini_init wire structs
// ============================================================================

CHECK_STRUCT(LX_INIT_GUEST_CAPABILITIES, 40, 8);
CHECK_TYPE_TAG(LX_INIT_GUEST_CAPABILITIES);
CHECK_FIELD(LX_INIT_GUEST_CAPABILITIES, Header, 0, 16);
CHECK_FIELD(LX_INIT_GUEST_CAPABILITIES, SeccompAvailable, 16, 1);
CHECK_FIELD(LX_INIT_GUEST_CAPABILITIES, Ipv6Available, 17, 1);
CHECK_FIELD(LX_INIT_GUEST_CAPABILITIES, HvPciSwiotlbBase, 24, 8);
CHECK_FIELD(LX_INIT_GUEST_CAPABILITIES, HvPciSwiotlbSize, 32, 8);
CHECK_FLEX(LX_INIT_GUEST_CAPABILITIES, Buffer, 40);

CHECK_STRUCT(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, 56, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_EARLY_CONFIG_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, SwapLun, 16, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, SystemDistroDeviceType, 20, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, SystemDistroDeviceId, 24, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, MemoryReclaimMode, 28, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, DnsTunnelingIpAddress, 32, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, EnableDebugShell, 36, 1);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, EnableDnsTunneling, 37, 1);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, EnableSafeMode, 38, 1);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, DefaultKernel, 39, 1);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, IsolateDistroCgroup, 40, 1);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, KernelModulesDeviceId, 44, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, HostnameOffset, 48, 4);
CHECK_FIELD(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, KernelModulesListOffset, 52, 4);
CHECK_FLEX(LX_MINI_INIT_EARLY_CONFIG_MESSAGE, Buffer, 56);

CHECK_STRUCT(LX_MINI_INIT_NETWORKING_CONFIGURATION, 20, 4);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, NetworkingMode, 0, 4);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, PortTrackerType, 4, 4);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, EphemeralPortRangeStart, 8, 2);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, EphemeralPortRangeEnd, 10, 2);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, EnableDhcpClient, 12, 1);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, DisableIpv6, 13, 1);
CHECK_FIELD(LX_MINI_INIT_NETWORKING_CONFIGURATION, DhcpTimeout, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_CONFIG_MESSAGE, 48, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_CONFIG_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, EntropySize, 16, 4);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, EntropyOffset, 20, 4);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, EnableGuiApps, 24, 1);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, MountGpuShares, 25, 1);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, EnableInboxGpuLibs, 26, 1);
CHECK_FIELD(LX_MINI_INIT_CONFIG_MESSAGE, NetworkingConfiguration, 28, 20);
CHECK_FLEX(LX_MINI_INIT_CONFIG_MESSAGE, Buffer, 48);

CHECK_STRUCT(LX_MINI_INIT_MESSAGE, 76, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, MountDeviceType, 16, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, DeviceId, 20, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, FsTypeOffset, 24, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, MountOptionsOffset, 28, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, VmIdOffset, 32, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, DistributionNameOffset, 36, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, SharedMemoryRootOffset, 40, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, InstallPathOffset, 44, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, UserProfileOffset, 48, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, Flags, 52, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, ConnectPort, 56, 4);
CHECK_FIELD(LX_MINI_INIT_MESSAGE, InstanceId, 60, 16);
CHECK_FLEX(LX_MINI_INIT_MESSAGE, Buffer, 76);

CHECK_STRUCT(LX_MINI_INIT_CREATE_INSTANCE_RESULT, 40, 8);
CHECK_TYPE_TAG(LX_MINI_INIT_CREATE_INSTANCE_RESULT);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Result, 16, 4);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, FailureStep, 20, 4);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Pid, 24, 8);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, ConnectPort, 32, 4);
CHECK_FIELD(LX_MINI_INIT_CREATE_INSTANCE_RESULT, WarningsOffset, 36, 4);
CHECK_FLEX(LX_MINI_INIT_CREATE_INSTANCE_RESULT, Buffer, 40);

CHECK_STRUCT(LX_MINI_INIT_CHILD_EXIT_MESSAGE, 36, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_CHILD_EXIT_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_CHILD_EXIT_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_CHILD_EXIT_MESSAGE, ChildPid, 16, 4);
CHECK_FIELD(LX_MINI_INIT_CHILD_EXIT_MESSAGE, InstanceId, 20, 16);

CHECK_STRUCT(LX_MINI_INIT_MOUNT_MESSAGE, 36, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_MOUNT_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, PartitionIndex, 16, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, ScsiLun, 20, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, TypeOffset, 24, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, TargetNameOffset, 28, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_MESSAGE, OptionsOffset, 32, 4);
CHECK_FLEX(LX_MINI_INIT_MOUNT_MESSAGE, Buffer, 36);

CHECK_STRUCT(LX_MINI_INIT_UNMOUNT_MESSAGE, 16, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_UNMOUNT_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_UNMOUNT_MESSAGE, Header, 0, 16);
CHECK_FLEX(LX_MINI_INIT_UNMOUNT_MESSAGE, Buffer, 16);

CHECK_STRUCT(LX_MINI_INIT_DETACH_MESSAGE, 20, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_DETACH_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_DETACH_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_DETACH_MESSAGE, ScsiLun, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_MOUNT_RESULT_MESSAGE, 24, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_MOUNT_RESULT_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_MOUNT_RESULT_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_MOUNT_RESULT_MESSAGE, Result, 16, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_RESULT_MESSAGE, FailureStep, 20, 4);

CHECK_STRUCT(EJECT_VHD_MESSAGE, 20, 4);
CHECK_TYPE_TAG(EJECT_VHD_MESSAGE);
CHECK_FIELD(EJECT_VHD_MESSAGE, Header, 0, 16);
CHECK_FIELD(EJECT_VHD_MESSAGE, Lun, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE, 20, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE, PmemId, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, 28, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, ReadOnly, 16, 1);
CHECK_FIELD(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, PathIndex, 20, 4);
CHECK_FIELD(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, NameIndex, 24, 4);
CHECK_FLEX(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE, Buffer, 28);

CHECK_STRUCT(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE, 32, 8);
CHECK_TYPE_TAG(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE, ScsiLun, 16, 4);
CHECK_FIELD(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE, NewSize, 24, 8);

CHECK_STRUCT(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE, 20, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE);
CHECK_FIELD(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE, ResponseCode, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE, 20, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE);
CHECK_FIELD(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE, ScsiLun, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE, 20, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE);
CHECK_FIELD(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE, ResponseCode, 16, 4);

CHECK_STRUCT(LX_MINI_INIT_IMPORT_RESULT, 56, 4);
CHECK_TYPE_TAG(LX_MINI_INIT_IMPORT_RESULT);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, Header, 0, 16);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, Result, 16, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, ValidDistribution, 20, 1);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, FlavorIndex, 24, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, VersionIndex, 28, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, ShortcutIconIndex, 32, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, ShortcutIconSize, 36, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, DefaultNameIndex, 40, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, TerminalProfileIndex, 44, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, TerminalProfileSize, 48, 4);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, GenerateTerminalProfile, 52, 1);
CHECK_FIELD(LX_MINI_INIT_IMPORT_RESULT, GenerateShortcut, 53, 1);
CHECK_FLEX(LX_MINI_INIT_IMPORT_RESULT, Buffer, 54);

// ============================================================================
// 6. Distro init & session leader wire structs
// ============================================================================

CHECK_STRUCT(LX_INIT_CONFIGURATION_INFORMATION, 56, 4);
CHECK_TYPE_TAG(LX_INIT_CONFIGURATION_INFORMATION);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, Header, 0, 16);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, HostnameOffset, 16, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, DomainnameOffset, 20, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, WindowsHostsOffset, 24, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, DistributionNameOffset, 28, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, Plan9SocketOffset, 32, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, TimezoneOffset, 36, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, DrvFsVolumesBitmap, 40, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, DrvFsDefaultOwner, 44, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, FeatureFlags, 48, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION, DrvfsMount, 52, 4);
CHECK_FLEX(LX_INIT_CONFIGURATION_INFORMATION, Buffer, 56);

CHECK_STRUCT(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, 48, 8);
CHECK_TYPE_TAG(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, Header, 0, 16);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, Plan9Port, 16, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, DefaultUid, 20, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, InteropPort, 24, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, SystemdEnabled, 28, 1);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, PidNamespace, 32, 8);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, FlavorIndex, 40, 4);
CHECK_FIELD(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, VersionIndex, 44, 4);
CHECK_FLEX(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, Buffer, 48);

CHECK_STRUCT(LX_INIT_TIMEZONE_INFORMATION, 20, 4);
CHECK_TYPE_TAG(LX_INIT_TIMEZONE_INFORMATION);
CHECK_FIELD(LX_INIT_TIMEZONE_INFORMATION, Header, 0, 16);
CHECK_FIELD(LX_INIT_TIMEZONE_INFORMATION, TimezoneOffset, 16, 4);
CHECK_FLEX(LX_INIT_TIMEZONE_INFORMATION, Buffer, 20);

CHECK_STRUCT(LX_INIT_NETWORK_INFORMATION, 24, 4);
CHECK_TYPE_TAG(LX_INIT_NETWORK_INFORMATION);
CHECK_FIELD(LX_INIT_NETWORK_INFORMATION, Header, 0, 16);
CHECK_FIELD(LX_INIT_NETWORK_INFORMATION, FileHeaderIndex, 16, 4);
CHECK_FIELD(LX_INIT_NETWORK_INFORMATION, FileContentsIndex, 20, 4);
CHECK_FLEX(LX_INIT_NETWORK_INFORMATION, Buffer, 24);

CHECK_STRUCT(LX_INIT_CREATE_SESSION, 24, 8);
CHECK_TYPE_TAG(LX_INIT_CREATE_SESSION);
CHECK_FIELD(LX_INIT_CREATE_SESSION, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_SESSION, ConsoleId, 16, 8);

CHECK_STRUCT(LX_INIT_CREATE_SESSION_RESPONSE, 20, 4);
CHECK_TYPE_TAG(LX_INIT_CREATE_SESSION_RESPONSE);
CHECK_FIELD(LX_INIT_CREATE_SESSION_RESPONSE, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_SESSION_RESPONSE, Port, 16, 4);

CHECK_STRUCT(LX_INIT_CREATE_LOGIN_SESSION, 24, 4);
CHECK_TYPE_TAG(LX_INIT_CREATE_LOGIN_SESSION);
CHECK_FIELD(LX_INIT_CREATE_LOGIN_SESSION, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_LOGIN_SESSION, Uid, 16, 4);
CHECK_FIELD(LX_INIT_CREATE_LOGIN_SESSION, Gid, 20, 4);
CHECK_FLEX(LX_INIT_CREATE_LOGIN_SESSION, Buffer, 24);

CHECK_STRUCT(LX_INIT_CREATE_PROCESS_UTILITY_VM, 64, 4);
CHECK_TYPE_TAG(LX_INIT_CREATE_PROCESS_UTILITY_VM);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, FilenameOffset, 16, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, CurrentWorkingDirectoryOffset, 20, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, CommandLineOffset, 24, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, EnvironmentOffset, 28, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, NtEnvironmentOffset, 32, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, NtPathOffset, 36, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, ShellOptions, 40, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, UsernameOffset, 44, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, DefaultUid, 48, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, Flags, 52, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, Rows, 56, 2);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, Columns, 58, 2);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_UTILITY_VM, Buffer, 60, 1);

CHECK_STRUCT(LX_INIT_CREATE_PROCESS_RESPONSE, 40, 8);
CHECK_TYPE_TAG(LX_INIT_CREATE_PROCESS_RESPONSE);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_RESPONSE, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_RESPONSE, Result, 16, 4);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_RESPONSE, SignalPipeId, 24, 8);
CHECK_FIELD(LX_INIT_CREATE_PROCESS_RESPONSE, Flags, 32, 4);

CHECK_STRUCT(LX_INIT_PROCESS_EXIT_STATUS, 20, 4);
CHECK_TYPE_TAG(LX_INIT_PROCESS_EXIT_STATUS);
CHECK_FIELD(LX_INIT_PROCESS_EXIT_STATUS, Header, 0, 16);
CHECK_FIELD(LX_INIT_PROCESS_EXIT_STATUS, ExitCode, 16, 4);

CHECK_STRUCT(LX_INIT_WINDOW_SIZE_CHANGED, 20, 4);
CHECK_TYPE_TAG(LX_INIT_WINDOW_SIZE_CHANGED);
CHECK_FIELD(LX_INIT_WINDOW_SIZE_CHANGED, Header, 0, 16);
CHECK_FIELD(LX_INIT_WINDOW_SIZE_CHANGED, Rows, 16, 2);
CHECK_FIELD(LX_INIT_WINDOW_SIZE_CHANGED, Columns, 18, 2);

CHECK_STRUCT(LX_INIT_TERMINATE_INSTANCE, 20, 4);
CHECK_TYPE_TAG(LX_INIT_TERMINATE_INSTANCE);
CHECK_FIELD(LX_INIT_TERMINATE_INSTANCE, Header, 0, 16);
CHECK_FIELD(LX_INIT_TERMINATE_INSTANCE, Force, 16, 1);

CHECK_STRUCT(LX_INIT_STOP_PLAN9_SERVER, 20, 4);
CHECK_TYPE_TAG(LX_INIT_STOP_PLAN9_SERVER);
CHECK_FIELD(LX_INIT_STOP_PLAN9_SERVER, Header, 0, 16);
CHECK_FIELD(LX_INIT_STOP_PLAN9_SERVER, Force, 16, 1);

CHECK_STRUCT(LX_INIT_START_SOCKET_RELAY, 32, 8);
CHECK_TYPE_TAG(LX_INIT_START_SOCKET_RELAY);
CHECK_FIELD(LX_INIT_START_SOCKET_RELAY, Header, 0, 16);
CHECK_FIELD(LX_INIT_START_SOCKET_RELAY, Family, 16, 2);
CHECK_FIELD(LX_INIT_START_SOCKET_RELAY, Port, 18, 2);
CHECK_FIELD(LX_INIT_START_SOCKET_RELAY, BufferSize, 24, 8);

CHECK_STRUCT(LX_INIT_MOUNT_DRVFS, 32, 4);
CHECK_TYPE_TAG(LX_INIT_MOUNT_DRVFS);
CHECK_FIELD(LX_INIT_MOUNT_DRVFS, Header, 0, 16);
CHECK_FIELD(LX_INIT_MOUNT_DRVFS, Admin, 16, 1);
CHECK_FIELD(LX_INIT_MOUNT_DRVFS, VolumesToMount, 20, 4);
CHECK_FIELD(LX_INIT_MOUNT_DRVFS, UnreadableVolumes, 24, 4);
CHECK_FIELD(LX_INIT_MOUNT_DRVFS, DefaultOwnerUid, 28, 4);

CHECK_STRUCT(LX_INIT_OOBE_RESULT, 32, 8);
CHECK_TYPE_TAG(LX_INIT_OOBE_RESULT);
CHECK_FIELD(LX_INIT_OOBE_RESULT, Header, 0, 16);
CHECK_FIELD(LX_INIT_OOBE_RESULT, Result, 16, 4);
CHECK_FIELD(LX_INIT_OOBE_RESULT, DefaultUid, 24, 8);

CHECK_STRUCT(LX_INIT_QUERY_ENVIRONMENT_VARIABLE, 16, 4);
CHECK_TYPE_TAG(LX_INIT_QUERY_ENVIRONMENT_VARIABLE);
CHECK_FIELD(LX_INIT_QUERY_ENVIRONMENT_VARIABLE, Header, 0, 16);
CHECK_FLEX(LX_INIT_QUERY_ENVIRONMENT_VARIABLE, Buffer, 16);

CHECK_STRUCT(LX_INIT_QUERY_VM_ID, 16, 4);
CHECK_TYPE_TAG(LX_INIT_QUERY_VM_ID);
CHECK_FIELD(LX_INIT_QUERY_VM_ID, Header, 0, 16);
CHECK_FLEX(LX_INIT_QUERY_VM_ID, Buffer, 16);

// ============================================================================
// 7. NT interop (binfmt) wire structs
// ============================================================================

CHECK_STRUCT(LX_INIT_CREATE_NT_PROCESS_COMMON, 28, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, FilenameOffset, 0, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, CurrentWorkingDirectoryOffset, 4, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, CommandLineOffset, 8, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, CommandLineCount, 12, 2);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, EnvironmentOffset, 16, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, Rows, 20, 2);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, Columns, 22, 2);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_COMMON, CreatePseudoconsole, 24, 1);
CHECK_FLEX(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer, 25);

CHECK_STRUCT(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, 48, 4);
CHECK_TYPE_TAG(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Header, 0, 16);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Port, 16, 4);
CHECK_FIELD(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common, 20, 28);

// ============================================================================
// 8. GNS & localhost port-relay wire structs
// ============================================================================

CHECK_STRUCT(LX_GNS_RESULT, 20, 4);
CHECK_TYPE_TAG(LX_GNS_RESULT);
CHECK_FIELD(LX_GNS_RESULT, Header, 0, 16);
CHECK_FIELD(LX_GNS_RESULT, Result, 16, 4);
CHECK_FLEX(LX_GNS_RESULT, Buffer, 20);

CHECK_STRUCT(LX_GNS_INTERFACE_CONFIGURATION, 16, 4);
CHECK_TYPE_TAG(LX_GNS_INTERFACE_CONFIGURATION);
CHECK_FIELD(LX_GNS_INTERFACE_CONFIGURATION, Header, 0, 16);
CHECK_FLEX(LX_GNS_INTERFACE_CONFIGURATION, Content, 16);

CHECK_STRUCT(LX_GNS_NOTIFICATION, 32, 4);
CHECK_TYPE_TAG(LX_GNS_NOTIFICATION);
CHECK_FIELD(LX_GNS_NOTIFICATION, Header, 0, 16);
CHECK_FIELD(LX_GNS_NOTIFICATION, AdapterId, 16, 16);
CHECK_FLEX(LX_GNS_NOTIFICATION, Content, 32);

CHECK_STRUCT(LX_GNS_JSON_MESSAGE, 16, 4);
CHECK_TYPE_TAG(LX_GNS_JSON_MESSAGE);
CHECK_FIELD(LX_GNS_JSON_MESSAGE, Header, 0, 16);
CHECK_FLEX(LX_GNS_JSON_MESSAGE, Content, 16);

CHECK_STRUCT(LX_GNS_PORT_ALLOCATION_REQUEST, 48, 4);
CHECK_TYPE_TAG(LX_GNS_PORT_ALLOCATION_REQUEST);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Header, 0, 16);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Address32, 16, 16);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Port, 32, 2);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Af, 36, 4);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Protocol, 40, 4);
CHECK_FIELD(LX_GNS_PORT_ALLOCATION_REQUEST, Allocate, 44, 1);

CHECK_STRUCT(LX_GNS_SET_PORT_LISTENER, 20, 4);
CHECK_TYPE_TAG(LX_GNS_SET_PORT_LISTENER);
CHECK_FIELD(LX_GNS_SET_PORT_LISTENER, Header, 0, 16);
CHECK_FIELD(LX_GNS_SET_PORT_LISTENER, HvSocketPort, 16, 4);

CHECK_STRUCT(LX_GNS_PORT_LISTENER_RELAY, 36, 4);
CHECK_TYPE_TAG(LX_GNS_PORT_LISTENER_RELAY);
CHECK_FIELD(LX_GNS_PORT_LISTENER_RELAY, Header, 0, 16);
CHECK_FIELD(LX_GNS_PORT_LISTENER_RELAY, Family, 16, 2);
CHECK_FIELD(LX_GNS_PORT_LISTENER_RELAY, Port, 18, 2);
CHECK_FIELD(LX_GNS_PORT_LISTENER_RELAY, Address, 20, 16);

CHECK_STRUCT(LX_GNS_DNS_CLIENT_IDENTIFIER, 8, 4);
CHECK_FIELD(LX_GNS_DNS_CLIENT_IDENTIFIER, Protocol, 0, 1);
CHECK_FIELD(LX_GNS_DNS_CLIENT_IDENTIFIER, DnsClientId, 4, 4);

CHECK_STRUCT(LX_GNS_DNS_TUNNELING_MESSAGE, 24, 4);
CHECK_TYPE_TAG(LX_GNS_DNS_TUNNELING_MESSAGE);
CHECK_FIELD(LX_GNS_DNS_TUNNELING_MESSAGE, Header, 0, 16);
CHECK_FIELD(LX_GNS_DNS_TUNNELING_MESSAGE, DnsClientIdentifier, 16, 8);
CHECK_FLEX(LX_GNS_DNS_TUNNELING_MESSAGE, Buffer, 24);

// ============================================================================
// 9. Runtime wire serialization & parser round-trip tests
// ============================================================================

#define EXPECT(cond) \
    do { \
        if (!(cond)) { \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            return 1; \
        } \
    } while (0)

static int TestGuidRoundTrip()
{
    static_assert(P::kBootEntropySize == 0x1000u);
    static_assert(P::kMaxMessageSize == 16u * 1024u * 1024u);
    static_assert(P::kDefaultKernelCommandLine.find("initrd=\\initrd.img") != std::string_view::npos);
    static_assert(P::kDefaultKernelCommandLine.find("WSL_ROOT_INIT=1") != std::string_view::npos);
    static_assert(P::kDefaultKernelCommandLine.find("panic=-1") != std::string_view::npos);
    static_assert(P::kResolvConfFullHeader.find("generateResolvConf = false") != std::string_view::npos);

    constexpr std::string_view kVsock = "{00000000-facb-11e6-bd58-64006a7986d3}";
    auto parsed = P::Guid::FromString(kVsock);
    EXPECT(parsed.has_value());
    EXPECT(*parsed == P::kHvSocketVsockTemplate);
    EXPECT(parsed->Data1 == 0x00000000u);
    EXPECT(parsed->Data2 == 0xFACBu);
    EXPECT(parsed->Data3 == 0x11E6u);
    EXPECT(parsed->Data4[0] == 0xBDu && parsed->Data4[1] == 0x58u);
    EXPECT(parsed->Data4[2] == 0x64u && parsed->Data4[7] == 0xD3u);
    EXPECT(parsed->ToString(true) == kVsock);
    EXPECT(parsed->ToString(false) == "00000000-facb-11e6-bd58-64006a7986d3");

    // Verify HvSocket port encoding (ServiceId.Data1 = port)
    auto initService = P::MakeHvSocketServiceId(P::kUtilityVmInitPort);
    EXPECT(initService.ToString(false) == "0000c350-facb-11e6-bd58-64006a7986d3");
    return 0;
}

static int TestEarlyConfigAndConfigMessages()
{
    // EarlyConfig with no system.vhd
    P::MessageWriter<P::LX_MINI_INIT_EARLY_CONFIG_MESSAGE> early;
    early.SetTransaction(0, P::TRANSACTION_STEP::REQUEST);
    early->SwapLun = P::kInvalidDeviceId;
    early->SystemDistroDeviceType = P::LxMiniInitMountDeviceTypeInvalid;
    early->SystemDistroDeviceId = P::kInvalidDeviceId;
    early->KernelModulesDeviceId = P::kInvalidDeviceId;
    early->MemoryReclaimMode = P::LxMiniInitMemoryReclaimModeDisabled;
    early->DefaultKernel = true;
    early->IsolateDistroCgroup = true;
    early.WriteString(early->HostnameOffset, "wsl-portable");
    early.WriteString(early->KernelModulesListOffset, "");

    auto bytes = early.Span();
    EXPECT(bytes.size() == 56 + 13 + 1); // header(56) + "wsl-portable\0"(13) + "\0"(1)

    P::MessageReader reader(bytes);
    EXPECT(reader.HasValidHeader());
    const auto* msg = reader.As<P::LX_MINI_INIT_EARLY_CONFIG_MESSAGE>();
    EXPECT(msg != nullptr);
    EXPECT(msg->Header.MessageType == P::LxMiniInitMessageEarlyConfig);
    EXPECT(msg->Header.MessageSize == bytes.size());
    EXPECT(msg->Header.TransactionId == 0u);
    EXPECT(msg->Header.TransactionStep == static_cast<uint32_t>(P::TRANSACTION_STEP::REQUEST));
    EXPECT(msg->SystemDistroDeviceId == P::kInvalidDeviceId);
    EXPECT(msg->HostnameOffset == 56u);
    EXPECT(msg->KernelModulesListOffset == 69u);
    EXPECT(reader.ReadString(msg->HostnameOffset) == std::string_view("wsl-portable"));
    EXPECT(reader.ReadString(msg->KernelModulesListOffset) == std::string_view(""));

    // InitialConfig with 4096-byte entropy payload
    P::MessageWriter<P::LX_MINI_INIT_CONFIG_MESSAGE> cfg;
    cfg.SetTransaction(1, P::TRANSACTION_STEP::REQUEST);
    cfg->EnableGuiApps = false;
    cfg->MountGpuShares = false;
    cfg->EnableInboxGpuLibs = false;
    cfg->NetworkingConfiguration.NetworkingMode = P::LxMiniInitNetworkingModeNat;
    cfg->NetworkingConfiguration.PortTrackerType = P::LxMiniInitPortTrackerTypeRelay;
    cfg->NetworkingConfiguration.EnableDhcpClient = false;
    cfg->NetworkingConfiguration.DisableIpv6 = false;
    std::vector<uint8_t> entropy(4096, 0x5Au);
    cfg->EntropySize = static_cast<int32_t>(entropy.size());
    cfg.WriteBytes(cfg->EntropyOffset, entropy);

    auto cfgBytes = cfg.Span();
    EXPECT(cfgBytes.size() == 48 + 4096);
    P::MessageReader cfgReader(cfgBytes);
    const auto* cfgMsg = cfgReader.As<P::LX_MINI_INIT_CONFIG_MESSAGE>();
    EXPECT(cfgMsg != nullptr);
    EXPECT(cfgMsg->EntropyOffset == 48u);
    EXPECT(cfgMsg->EntropySize == 4096);
    EXPECT(cfgBytes[48] == 0x5Au && cfgBytes[48 + 4095] == 0x5Au);
    return 0;
}

static int TestCreateProcessUtilityVmLayoutAndArrays()
{
    // Verify tail-padding behavior: Buffer starts at offset 60, sizeof == 64.
    {
        P::MessageWriter<P::LX_INIT_CREATE_PROCESS_UTILITY_VM> empty;
        auto bytes = empty.Span();
        EXPECT(bytes.size() == 64u); // padded to sizeof(T) matching upstream MessageWriter::Span()
        EXPECT(empty->Header.MessageSize == 64u);
    }

    P::MessageWriter<P::LX_INIT_CREATE_PROCESS_UTILITY_VM> proc;
    proc.SetTransaction(0, P::TRANSACTION_STEP::REQUEST);
    proc->DefaultUid = 0;
    proc->Flags = P::LxInitCreateProcessFlagsStdInConsole | P::LxInitCreateProcessFlagsStdOutConsole |
                  P::LxInitCreateProcessFlagsStdErrConsole | P::LxInitCreateProcessFlagsInteropEnabled;
    proc->ShellOptions = P::ShellOptionsLogin;
    proc->Rows = 30;
    proc->Columns = 120;

    proc.WriteString(proc->FilenameOffset, "");
    proc.WriteString(proc->CurrentWorkingDirectoryOffset, "/root");
    proc.WriteStringArray(proc->CommandLineOffset, {"-c", "echo hi"});
    proc.WriteStringArray(proc->EnvironmentOffset, {"TERM=xterm-256color", "WSL_PORTABLE=1"});
    proc.WriteStringArray(proc->NtEnvironmentOffset, {});
    proc.WriteString(proc->NtPathOffset, "C:\\Windows\\System32");
    proc.WriteString(proc->UsernameOffset, "root");

    auto bytes = proc.Span();
    P::MessageReader reader(bytes);
    const auto* msg = reader.As<P::LX_INIT_CREATE_PROCESS_UTILITY_VM>();
    EXPECT(msg != nullptr);
    EXPECT(msg->FilenameOffset == 60u); // First payload byte starts at offsetof(Buffer) == 60
    EXPECT(msg->CurrentWorkingDirectoryOffset == 61u);
    EXPECT(reader.ReadString(msg->FilenameOffset) == std::string_view(""));
    EXPECT(reader.ReadString(msg->CurrentWorkingDirectoryOffset) == std::string_view("/root"));
    EXPECT(reader.ReadString(msg->NtPathOffset) == std::string_view("C:\\Windows\\System32"));
    EXPECT(reader.ReadString(msg->UsernameOffset) == std::string_view("root"));

    auto cmd = reader.ReadStringArray(msg->CommandLineOffset);
    EXPECT(cmd.has_value() && cmd->size() == 2 && (*cmd)[0] == "-c" && (*cmd)[1] == "echo hi");

    // Verify exact binary format of WriteStringArray: [int32(2), '-', 'c', int32(7), 'e','c','h','o',' ','h','i', int32(-1)]
    const uint8_t* arr = bytes.data() + msg->CommandLineOffset;
    int32_t len0 = 0, len1 = 0, sentinel = 0;
    std::memcpy(&len0, arr, 4);
    std::memcpy(&len1, arr + 4 + 2, 4);
    std::memcpy(&sentinel, arr + 4 + 2 + 4 + 7, 4);
    EXPECT(len0 == 2);
    EXPECT(std::memcmp(arr + 4, "-c", 2) == 0);
    EXPECT(len1 == 7);
    EXPECT(std::memcmp(arr + 10, "echo hi", 7) == 0);
    EXPECT(sentinel == -1);

    auto env = reader.ReadStringArray(msg->EnvironmentOffset);
    EXPECT(env.has_value() && env->size() == 2 && (*env)[0] == "TERM=xterm-256color" && (*env)[1] == "WSL_PORTABLE=1");

    auto ntEnv = reader.ReadStringArray(msg->NtEnvironmentOffset);
    EXPECT(ntEnv.has_value() && ntEnv->empty());
    return 0;
}

static int TestGnsJsonMessages()
{
    P::MessageWriter<P::LX_GNS_INTERFACE_CONFIGURATION> iface;
    iface.SetTransaction(0, P::TRANSACTION_STEP::REQUEST);
    const std::string json = R"({"ID":"{11111111-2222-3333-4444-555555555555}","IPAddress":"172.20.0.2","PrefixLength":20})";
    iface.WriteString(json);
    auto bytes = iface.Span();
    EXPECT(bytes.size() == 16 + json.size() + 1);
    EXPECT(bytes.back() == 0); // NUL-terminated JSON payload

    P::MessageReader reader(bytes);
    auto tail = reader.ReadTailString(offsetof(P::LX_GNS_INTERFACE_CONFIGURATION, Content));
    EXPECT(tail.has_value() && *tail == json);

    P::MessageWriter<P::LX_GNS_NOTIFICATION> notif;
    notif.SetTransaction(1, P::TRANSACTION_STEP::REQUEST);
    auto adapterId = P::Guid::FromString("{11111111-2222-3333-4444-555555555555}").value();
    notif->AdapterId = adapterId;
    const std::string routeJson = R"({"RequestType":"Add","ResourceType":"Route","Settings":{"DestinationPrefix":"0.0.0.0/0","Family":2,"NextHop":"172.20.0.1"}})";
    notif.WriteString(routeJson);
    auto nBytes = notif.Span();
    EXPECT(nBytes.size() == 32 + routeJson.size() + 1);

    P::MessageReader nReader(nBytes);
    const auto* nMsg = nReader.As<P::LX_GNS_NOTIFICATION>();
    EXPECT(nMsg != nullptr && nMsg->AdapterId == adapterId);
    auto nTail = nReader.ReadTailString(offsetof(P::LX_GNS_NOTIFICATION, Content));
    EXPECT(nTail.has_value() && *nTail == routeJson);
    return 0;
}

static int TestNtProcessCommonRelativeOffsets()
{
    // Simulate guest binfmt.cpp building LX_INIT_CREATE_NT_PROCESS_UTILITY_VM:
    // Common begins at byte 20; offsets inside Common are relative to byte 20, starting at byte 25
    // (total byte offset 45).
    constexpr size_t kCommonOff = offsetof(P::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common);
    constexpr size_t kBufOff = offsetof(P::LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer);
    static_assert(kCommonOff == 20 && kBufOff == 25);

    std::vector<uint8_t> pkt(kCommonOff + kBufOff, 0);
    auto appendNulStr = [&](std::string_view sv) -> uint32_t {
        const uint32_t rel = static_cast<uint32_t>(pkt.size() - kCommonOff);
        pkt.insert(pkt.end(), sv.begin(), sv.end());
        pkt.push_back(0);
        return rel;
    };

    const uint32_t fileOff = appendNulStr("C:\\Windows\\System32\\cmd.exe");
    const uint32_t cwdOff = appendNulStr("C:\\Users\\test");
    const uint32_t envOff = static_cast<uint32_t>(pkt.size() - kCommonOff);
    // NUL-NUL terminated env block
    const std::string envBlock("FOO=bar\0BAZ=qux\0", 16);
    pkt.insert(pkt.end(), envBlock.begin(), envBlock.end());
    pkt.push_back(0);

    const uint32_t cmdOff = appendNulStr("/c");
    (void)appendNulStr("echo hello");

    auto* msg = reinterpret_cast<P::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(pkt.data());
    msg->Header.MessageType = P::LxInitMessageCreateProcessUtilityVm;
    msg->Header.MessageSize = static_cast<uint32_t>(pkt.size());
    msg->Port = 54321;
    msg->Common.FilenameOffset = fileOff;
    msg->Common.CurrentWorkingDirectoryOffset = cwdOff;
    msg->Common.EnvironmentOffset = envOff;
    msg->Common.CommandLineOffset = cmdOff;
    msg->Common.CommandLineCount = 2;
    msg->Common.Rows = 25;
    msg->Common.Columns = 80;
    msg->Common.CreatePseudoconsole = true;

    P::MessageReader reader(pkt);
    const auto* parsed = reader.As<P::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM>();
    EXPECT(parsed != nullptr);
    EXPECT(parsed->Port == 54321u);
    EXPECT(parsed->Common.FilenameOffset == 25u);
    EXPECT(reader.ReadRelativeString(kCommonOff, parsed->Common.FilenameOffset) == std::string_view("C:\\Windows\\System32\\cmd.exe"));
    EXPECT(reader.ReadRelativeString(kCommonOff, parsed->Common.CurrentWorkingDirectoryOffset) == std::string_view("C:\\Users\\test"));

    auto args = reader.ReadNtProcessArgs(kCommonOff, parsed->Common.CommandLineOffset, parsed->Common.CommandLineCount);
    EXPECT(args.has_value() && args->size() == 2 && (*args)[0] == "/c" && (*args)[1] == "echo hello");
    return 0;
}

#ifdef WSL_VERIFY_UPSTREAM_HEADER
static int TestUpstreamTypeTags()
{
#define EXPECT_TYPE(Name) EXPECT(static_cast<uint32_t>(P::Name::Type) == static_cast<uint32_t>(::Name::Type))
    EXPECT_TYPE(MESSAGE_HEADER);
    EXPECT_TYPE(RESULT_MESSAGE<bool>);
    EXPECT_TYPE(RESULT_MESSAGE<uint8_t>);
    EXPECT_TYPE(RESULT_MESSAGE<int32_t>);
    EXPECT_TYPE(RESULT_MESSAGE<uint32_t>);
    EXPECT_TYPE(LX_INIT_GUEST_CAPABILITIES);
    EXPECT_TYPE(LX_MINI_INIT_EARLY_CONFIG_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_CONFIG_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_CREATE_INSTANCE_RESULT);
    EXPECT_TYPE(LX_MINI_INIT_CHILD_EXIT_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_MOUNT_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_UNMOUNT_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_DETACH_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_MOUNT_RESULT_MESSAGE);
    EXPECT_TYPE(EJECT_VHD_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_WAIT_FOR_PMEM_DEVICE_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_MOUNT_FOLDER_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_RESIZE_DISTRIBUTION_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_RESIZE_DISTRIBUTION_RESPONSE);
    EXPECT_TYPE(LX_MINI_INIT_TRIM_DISTRIBUTION_MESSAGE);
    EXPECT_TYPE(LX_MINI_INIT_TRIM_DISTRIBUTION_RESPONSE);
    EXPECT_TYPE(LX_MINI_INIT_IMPORT_RESULT);
    EXPECT_TYPE(LX_INIT_CONFIGURATION_INFORMATION);
    EXPECT_TYPE(LX_INIT_CONFIGURATION_INFORMATION_RESPONSE);
    EXPECT_TYPE(LX_INIT_TIMEZONE_INFORMATION);
    EXPECT_TYPE(LX_INIT_NETWORK_INFORMATION);
    EXPECT_TYPE(LX_INIT_CREATE_SESSION);
    EXPECT_TYPE(LX_INIT_CREATE_SESSION_RESPONSE);
    EXPECT_TYPE(LX_INIT_CREATE_LOGIN_SESSION);
    EXPECT_TYPE(LX_INIT_CREATE_PROCESS_UTILITY_VM);
    EXPECT_TYPE(LX_INIT_CREATE_PROCESS_RESPONSE);
    EXPECT_TYPE(LX_INIT_PROCESS_EXIT_STATUS);
    EXPECT_TYPE(LX_INIT_WINDOW_SIZE_CHANGED);
    EXPECT_TYPE(LX_INIT_TERMINATE_INSTANCE);
    EXPECT_TYPE(LX_INIT_STOP_PLAN9_SERVER);
    EXPECT_TYPE(LX_INIT_START_SOCKET_RELAY);
    EXPECT_TYPE(LX_INIT_MOUNT_DRVFS);
    EXPECT_TYPE(LX_INIT_OOBE_RESULT);
    EXPECT_TYPE(LX_INIT_QUERY_ENVIRONMENT_VARIABLE);
    EXPECT_TYPE(LX_INIT_QUERY_VM_ID);
    EXPECT_TYPE(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM);
    EXPECT_TYPE(LX_GNS_RESULT);
    EXPECT_TYPE(LX_GNS_INTERFACE_CONFIGURATION);
    EXPECT_TYPE(LX_GNS_NOTIFICATION);
    EXPECT_TYPE(LX_GNS_JSON_MESSAGE);
    EXPECT_TYPE(LX_GNS_PORT_ALLOCATION_REQUEST);
    EXPECT_TYPE(LX_GNS_SET_PORT_LISTENER);
    EXPECT_TYPE(LX_GNS_PORT_LISTENER_RELAY);
    EXPECT_TYPE(LX_GNS_DNS_TUNNELING_MESSAGE);
#undef EXPECT_TYPE
    return 0;
}
#endif

int main()
{
#ifdef WSL_VERIFY_UPSTREAM_HEADER
    if (TestUpstreamTypeTags() != 0) return 1;
#endif
    if (TestGuidRoundTrip() != 0) return 1;
    if (TestEarlyConfigAndConfigMessages() != 0) return 1;
    if (TestCreateProcessUtilityVmLayoutAndArrays() != 0) return 1;
    if (TestGnsJsonMessages() != 0) return 1;
    if (TestNtProcessCommonRelativeOffsets() != 0) return 1;

    std::printf(
        "PASS: all 54 wire struct layouts, 114 LX_MESSAGE_TYPE + 11 enum checks, and round-trip tests passed"
#ifdef WSL_VERIFY_UPSTREAM_HEADER
        " (direct upstream lxinitshared.h cross-check ENABLED)"
#endif
        ".\n");
    return 0;
}
