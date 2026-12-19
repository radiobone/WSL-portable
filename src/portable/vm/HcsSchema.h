// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wsl::portable::vm {

// Windows Winsock address family constants required by GNS JSON messages (PROTOCOL_SPEC.md §6).
inline constexpr uint16_t kWinAfInet = 2;
inline constexpr uint16_t kWinAfInet6 = 23;

// Plan9ShareFlags bitmask matching src/windows/common/hcs_schema.h:81-90.
enum Plan9ShareFlags : uint32_t
{
    kPlan9FlagNone = 0x00,
    kPlan9FlagReadOnly = 0x01,
    kPlan9FlagLinuxMetadata = 0x04,
    kPlan9FlagCaseSensitive = 0x08,
    kPlan9FlagUseShareRootIdentity = 0x10,
    kPlan9FlagAllowOptions = 0x20,
    kPlan9FlagAllowSubPaths = 0x40,
};

// HNS NetworkFlags matching src/shared/inc/hns_schema.h:21-38.
enum HnsNetworkFlags : uint32_t
{
    kHnsNetworkFlagEnableDns = 1,
    kHnsNetworkFlagEnableNonPersistent = 8,
};

struct HcsCreateVmOptions
{
    VmConfig config;
    uint32_t windowsBuild = 22621; // >= 22000 => schema 2.7 (Win11), < 22000 => schema 2.3 (Win10)
    std::string userSid;
    std::string owner = "WSL-Portable";
    std::optional<std::string> debugComPipeName;
};

// Schema & command-line helpers.
std::pair<uint32_t, uint32_t> HcsSchemaVersionForBuild(uint32_t windowsBuild) noexcept;
std::string BuildKernelCommandLine(const VmConfig& config);
std::string BuildHvSocketSecurityDescriptor(std::string_view userSid);

// HCS CreateComputeSystem / ModifyComputeSystem JSON builders.
std::string BuildCreateComputeSystemJson(const HcsCreateVmOptions& options);
std::string BuildScsiAttachJson(uint32_t lun, std::string_view vhdxPath, bool readOnly = false);
std::string BuildScsiDetachJson(uint32_t lun);
std::string BuildPlan9ShareAddJson(
    uint32_t port,
    bool useShareRootIdentity = true,
    std::string_view shareName = proto::kDrvFsShareName,
    std::string_view accessName = proto::kDrvFsShareName,
    std::string_view hostPath = R"(\\?)");
std::string BuildPlan9ShareRemoveJson(uint32_t port, std::string_view accessName = proto::kDrvFsShareName);
std::string BuildNetworkAdapterAddJson(const proto::Guid& endpointId, std::string_view macAddress);
std::string BuildNetworkAdapterRemoveJson(const proto::Guid& endpointId);

// HNS NAT network & endpoint JSON builders.
std::string BuildHnsNatNetworkJson(
    std::string_view networkName = "WSL-Portable",
    std::string_view subnetPrefix = "172.28.160.0/20",
    std::string_view gatewayAddress = "172.28.160.1");
std::string BuildHnsEndpointJson(const proto::Guid& networkId);

// GNS JSON builders (PROTOCOL_SPEC.md §6) shared with Wave 2 WslGuestSession.
std::string BuildGnsInterfaceConfigJson(const NetworkConfig& net, std::string_view portFriendlyName = "eth0");
std::string BuildGnsDefaultRouteJson(const NetworkConfig& net, uint16_t winAddressFamily = kWinAfInet);
std::string BuildGnsDnsUpdateJson(const NetworkConfig& net);
std::string BuildGnsInterfaceMtuJson(uint32_t mtu = 1500, bool connected = true);

// HCS / HNS response JSON parsers.
std::optional<proto::Guid> ParseHcsRuntimeId(std::string_view propertiesJson);
std::optional<NetworkConfig> ParseHnsEndpointProperties(std::string_view endpointJson, const proto::Guid& networkId);

} // namespace wsl::portable::vm
