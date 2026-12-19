// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "HcsSchema.h"

#include "../common/Utf8.h"
#include "../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <cctype>

namespace wsl::portable::vm {

namespace {

constexpr uint64_t kMiB = 1024ull * 1024ull;

std::vector<std::string> SplitCommaList(std::string_view text)
{
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < text.size())
    {
        const size_t comma = text.find(',', pos);
        std::string_view token =
            (comma == std::string_view::npos) ? text.substr(pos) : text.substr(pos, comma - pos);
        while (!token.empty() && std::isspace(static_cast<unsigned char>(token.front())))
        {
            token.remove_prefix(1);
        }
        while (!token.empty() && std::isspace(static_cast<unsigned char>(token.back())))
        {
            token.remove_suffix(1);
        }
        if (!token.empty())
        {
            out.emplace_back(token);
        }
        if (comma == std::string_view::npos)
        {
            break;
        }
        pos = comma + 1;
    }
    return out;
}

std::string JoinComma(const std::vector<std::string>& items)
{
    std::string out;
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (i > 0)
        {
            out.push_back(',');
        }
        out += items[i];
    }
    return out;
}

} // namespace

std::pair<uint32_t, uint32_t> HcsSchemaVersionForBuild(uint32_t windowsBuild) noexcept
{
    // Matches HcsVirtualMachineBackend.cpp:304-305 (Win11 build >= 22000 => 2.7, Win10 => 2.3).
    return (windowsBuild >= 22000u) ? std::pair<uint32_t, uint32_t>{2u, 7u}
                                    : std::pair<uint32_t, uint32_t>{2u, 3u};
}

std::string BuildKernelCommandLine(const VmConfig& config)
{
    std::string cmd(proto::kDefaultKernelCommandLine);
    const uint32_t cpus = std::max<uint32_t>(1u, config.processors);
    if (config.kernelCommandLine.find("nr_cpus=") == std::string::npos)
    {
        cmd += " nr_cpus=" + std::to_string(cpus);
    }
    if (config.debugConsole && config.kernelCommandLine.find("console=") == std::string::npos)
    {
        cmd += " console=ttyS0,115200 debug";
    }
    if (!config.kernelCommandLine.empty())
    {
        cmd += ' ';
        cmd += config.kernelCommandLine;
    }
    return cmd;
}

std::string BuildHvSocketSecurityDescriptor(std::string_view userSid)
{
    // Permit SYSTEM, Built-in Administrators, and (when known) the current user SID.
    std::string sddl = "D:P(A;;FA;;;SY)";
    if (!userSid.empty())
    {
        sddl += "(A;;FA;;;";
        sddl += userSid;
        sddl += ")";
    }
    sddl += "(A;;FA;;;BA)";
    return sddl;
}

std::string BuildCreateComputeSystemJson(const HcsCreateVmOptions& options)
{
    const auto [major, minor] = HcsSchemaVersionForBuild(options.windowsBuild);
    // Round down to 2 MiB (even MB) alignment matching WslCoreVm.cpp:1409 for Hyper-V large-page backing.
    const uint64_t memMb = std::max<uint64_t>(512ull, (options.config.memoryBytes / (2ull * kMiB)) * 2ull);
    const uint32_t cpus = std::max<uint32_t>(1u, options.config.processors);
    const std::string sddl = BuildHvSocketSecurityDescriptor(options.userSid);

    nlohmann::json memory = {
        {"SizeInMB", memMb},
        {"AllowOvercommit", true},
        {"EnableDeferredCommit", true},
        {"EnableColdDiscardHint", true},
    };

    nlohmann::json processor = {
        {"Count", cpus},
    };

    nlohmann::json topology = {
        {"Memory", std::move(memory)},
        {"Processor", std::move(processor)},
    };
    // Matches HcsVirtualMachineBackend.cpp:311-315 (Germanium / Win11 24H2 build >= 26100).
    if (options.windowsBuild >= 26100u)
    {
        topology["Numa"] = nlohmann::json::object();
    }

    nlohmann::json comPorts = nlohmann::json::object();
    if (options.config.debugConsole && options.debugComPipeName && !options.debugComPipeName->empty())
    {
        comPorts["0"] = nlohmann::json{{"NamedPipe", *options.debugComPipeName}};
    }

    nlohmann::json scsi = {
        {"0", nlohmann::json{{"Attachments", nlohmann::json::object()}}},
    };

    nlohmann::json devices = {
        {"ComPorts", std::move(comPorts)},
        {"Plan9", nlohmann::json::object()},
        {"Battery", nlohmann::json::object()},
        {
            "HvSocket",
            nlohmann::json{
                {
                    "HvSocketConfig",
                    nlohmann::json{
                        {"DefaultBindSecurityDescriptor", sddl},
                        {"DefaultConnectSecurityDescriptor", sddl},
                    },
                },
            },
        },
        {"Scsi", std::move(scsi)},
    };

    nlohmann::json chipset = {
        {"UseUtc", true},
        {
            "LinuxKernelDirect",
            nlohmann::json{
                {"KernelFilePath", utf8::FromPathStrict(options.config.kernelPath)},
                {"InitRdPath", utf8::FromPathStrict(options.config.initrdPath)},
                {"KernelCmdLine", BuildKernelCommandLine(options.config)},
            },
        },
    };

    nlohmann::json root = {
        {"Owner", options.owner.empty() ? std::string("WSL-Portable") : options.owner},
        {"ShouldTerminateOnLastHandleClosed", true},
        {"SchemaVersion", nlohmann::json{{"Major", major}, {"Minor", minor}}},
        {
            "VirtualMachine",
            nlohmann::json{
                {"StopOnReset", true},
                {"Chipset", std::move(chipset)},
                {"ComputeTopology", std::move(topology)},
                {"Devices", std::move(devices)},
                {"DebugOptions", nlohmann::json::object()},
            },
        },
    };

    return root.dump();
}

std::string BuildScsiAttachJson(uint32_t lun, std::string_view vhdxPath, bool readOnly)
{
    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/Scsi/0/Attachments/" + std::to_string(lun)},
        {"RequestType", "Add"},
        {
            "Settings",
            nlohmann::json{
                {"Type", "VirtualDisk"},
                {"Path", std::string(vhdxPath)},
                {"ReadOnly", readOnly},
                {"SupportCompressedVolumes", true},
                {"AlwaysAllowSparseFiles", true},
                {"SupportEncryptedFiles", true},
            },
        },
    };
    return req.dump();
}

std::string BuildScsiDetachJson(uint32_t lun)
{
    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/Scsi/0/Attachments/" + std::to_string(lun)},
        {"RequestType", "Remove"},
    };
    return req.dump();
}

std::string BuildPlan9ShareAddJson(
    uint32_t port,
    bool useShareRootIdentity,
    std::string_view shareName,
    std::string_view accessName,
    std::string_view hostPath)
{
    uint32_t flags = kPlan9FlagAllowOptions | kPlan9FlagAllowSubPaths; // 0x60 = 96
    if (useShareRootIdentity)
    {
        flags |= kPlan9FlagUseShareRootIdentity; // 0x70 = 112
    }

    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/Plan9/Shares"},
        {"RequestType", "Add"},
        {
            "Settings",
            nlohmann::json{
                {"Name", std::string(shareName)},
                {"AccessName", std::string(accessName)},
                {"Path", std::string(hostPath)},
                {"Port", port},
                {"Flags", flags},
            },
        },
    };
    return req.dump();
}

std::string BuildPlan9ShareRemoveJson(uint32_t port, std::string_view accessName)
{
    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/Plan9/Shares"},
        {"RequestType", "Remove"},
        {
            "Settings",
            nlohmann::json{
                {"AccessName", std::string(accessName)},
                {"Port", port},
            },
        },
    };
    return req.dump();
}

std::string BuildNetworkAdapterAddJson(const proto::Guid& endpointId, std::string_view macAddress)
{
    const std::string unbraced = endpointId.ToString(false);
    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/NetworkAdapters/" + endpointId.ToString(true)},
        {"RequestType", "Add"},
        {
            "Settings",
            nlohmann::json{
                {"EndpointId", unbraced},
                {"InstanceId", unbraced},
                {"MacAddress", std::string(macAddress)},
            },
        },
    };
    return req.dump();
}

std::string BuildNetworkAdapterRemoveJson(const proto::Guid& endpointId)
{
    nlohmann::json req = {
        {"ResourcePath", "VirtualMachine/Devices/NetworkAdapters/" + endpointId.ToString(true)},
        {"RequestType", "Remove"},
    };
    return req.dump();
}

std::string BuildHnsNatNetworkJson(
    std::string_view networkName,
    std::string_view subnetPrefix,
    std::string_view gatewayAddress)
{
    nlohmann::json subnets = nlohmann::json::array();
    if (!subnetPrefix.empty())
    {
        nlohmann::json subnet = {
            {"AddressPrefix", std::string(subnetPrefix)},
            {"GatewayAddress", std::string(gatewayAddress)},
            {"IpSubnets", nlohmann::json::array({nlohmann::json{{"IpAddressPrefix", std::string(subnetPrefix)}}})},
        };
        subnets.push_back(std::move(subnet));
    }

    // Matches NatNetworking.cpp:825-842 (Type="ICS", IsolateSwitch=true, EnableDns|EnableNonPersistent=9).
    nlohmann::json net = {
        {"Name", std::string(networkName)},
        {"Type", "ICS"},
        {"IsolateSwitch", true},
        {"Flags", static_cast<uint32_t>(kHnsNetworkFlagEnableDns | kHnsNetworkFlagEnableNonPersistent)},
        {"Subnets", std::move(subnets)},
    };
    return net.dump();
}

std::string BuildHnsEndpointJson(const proto::Guid& networkId)
{
    // Matches NatNetworking.cpp:241-259 & hns_schema.h:118-126.
    nlohmann::json endpoint = {
        {"SchemaVersion", nlohmann::json{{"Major", 2}, {"Minor", 16}}},
        {"HostComputeNetwork", networkId.ToString(false)},
        {
            "Policies",
            nlohmann::json::array({
                nlohmann::json{
                    {"Type", "PortName"},
                    {"Settings", nlohmann::json{{"Name", ""}}},
                },
            }),
        },
        {"IpConfigurations", nlohmann::json::array()},
    };
    return endpoint.dump();
}

std::string BuildGnsInterfaceConfigJson(const NetworkConfig& net, std::string_view portFriendlyName)
{
    const proto::Guid& id = !net.interfaceGuid.IsZero() ? net.interfaceGuid : net.endpointId;
    nlohmann::json cfg = {
        {"ID", id.ToString(false)},
        {"IPAddress", net.ipAddress},
        {"PrefixLength", net.prefixLength},
        {"GatewayAddress", net.gatewayAddress},
        {"MacAddress", net.macAddress},
        {"PortFriendlyName", std::string(portFriendlyName)},
    };
    return cfg.dump();
}

std::string BuildGnsDefaultRouteJson(const NetworkConfig& net, uint16_t winAddressFamily)
{
    const std::string destPrefix = (winAddressFamily == kWinAfInet6) ? "::/0" : "0.0.0.0/0";
    nlohmann::json req = {
        {"RequestType", "Add"},
        {"ResourceType", "Route"},
        {
            "Settings",
            nlohmann::json{
                {"DestinationPrefix", destPrefix},
                {"Family", winAddressFamily},
                {"NextHop", net.gatewayAddress},
                {"Metric", 0},
                {"SitePrefixLength", 0},
            },
        },
    };
    return req.dump();
}

std::string BuildGnsDnsUpdateJson(const NetworkConfig& net)
{
    std::string serverList = JoinComma(net.dnsServers);
    if (serverList.empty() && !net.gatewayAddress.empty())
    {
        serverList = net.gatewayAddress;
    }

    nlohmann::json req = {
        {"RequestType", "Update"},
        {"ResourceType", "DNS"},
        {
            "Settings",
            nlohmann::json{
                {"Domain", ""},
                {"Options", std::string(proto::kResolvConfFullHeader)},
                {"Search", net.dnsSuffix},
                {"ServerList", std::move(serverList)},
            },
        },
    };
    return req.dump();
}

std::string BuildGnsInterfaceMtuJson(uint32_t mtu, bool connected)
{
    nlohmann::json req = {
        {"RequestType", "Update"},
        {"ResourceType", "Interface"},
        {
            "Settings",
            nlohmann::json{
                {"Connected", connected},
                {"NlMtu", mtu},
                {"Metric", 0},
            },
        },
    };
    return req.dump();
}

std::optional<proto::Guid> ParseHcsRuntimeId(std::string_view propertiesJson)
{
    try
    {
        const auto j = nlohmann::json::parse(propertiesJson.begin(), propertiesJson.end());
        if (!j.is_object() || !j.contains("RuntimeId") || !j["RuntimeId"].is_string())
        {
            return std::nullopt;
        }
        return proto::Guid::FromString(j["RuntimeId"].get<std::string>());
    }
    catch (...)
    {
        return std::nullopt;
    }
}

std::optional<NetworkConfig> ParseHnsEndpointProperties(std::string_view endpointJson, const proto::Guid& networkId)
{
    try
    {
        const auto j = nlohmann::json::parse(endpointJson.begin(), endpointJson.end());
        if (!j.is_object())
        {
            return std::nullopt;
        }

        NetworkConfig net{};
        net.mode = PortableNetworkingMode::Nat;
        net.networkId = networkId;
        net.prefixLength = 0; // Populated from top-level PrefixLength or IpConfigurations[0], default 20 below.

        if (j.contains("ID") && j["ID"].is_string())
        {
            if (auto g = proto::Guid::FromString(j["ID"].get<std::string>()))
            {
                net.endpointId = *g;
                net.interfaceGuid = *g;
            }
        }

        // HNS v2 endpoint JSON may place IP/Gateway either at top level (HNSEndpoint)
        // or inside IpConfigurations[0] / Routes[0]. Support both cleanly.
        if (j.contains("IPAddress") && j["IPAddress"].is_string())
        {
            net.ipAddress = j["IPAddress"].get<std::string>();
        }
        if (j.contains("PrefixLength") && j["PrefixLength"].is_number_unsigned())
        {
            net.prefixLength = static_cast<uint8_t>(j["PrefixLength"].get<uint32_t>());
        }
        if (j.contains("GatewayAddress") && j["GatewayAddress"].is_string())
        {
            net.gatewayAddress = j["GatewayAddress"].get<std::string>();
        }
        if (j.contains("MacAddress") && j["MacAddress"].is_string())
        {
            net.macAddress = j["MacAddress"].get<std::string>();
        }
        if (j.contains("DNSServerList") && j["DNSServerList"].is_string())
        {
            net.dnsServers = SplitCommaList(j["DNSServerList"].get<std::string>());
        }

        // HNS v2 structured fallback fields (check ipAddress and prefixLength independently):
        if (j.contains("IpConfigurations") && j["IpConfigurations"].is_array() &&
            !j["IpConfigurations"].empty() && j["IpConfigurations"][0].is_object())
        {
            const auto& cfg0 = j["IpConfigurations"][0];
            if (net.ipAddress.empty() && cfg0.contains("IpAddress") && cfg0["IpAddress"].is_string())
            {
                net.ipAddress = cfg0["IpAddress"].get<std::string>();
            }
            if (net.prefixLength == 0 && cfg0.contains("PrefixLength") && cfg0["PrefixLength"].is_number_unsigned())
            {
                net.prefixLength = static_cast<uint8_t>(cfg0["PrefixLength"].get<uint32_t>());
            }
        }
        if (net.prefixLength == 0)
        {
            net.prefixLength = 20;
        }
        if (net.gatewayAddress.empty() && j.contains("Routes") && j["Routes"].is_array())
        {
            for (const auto& route : j["Routes"])
            {
                if (route.is_object() && route.contains("NextHop") && route["NextHop"].is_string())
                {
                    net.gatewayAddress = route["NextHop"].get<std::string>();
                    break;
                }
            }
        }
        if (net.dnsServers.empty() && j.contains("Dns") && j["Dns"].is_object())
        {
            const auto& dns = j["Dns"];
            if (dns.contains("ServerList") && dns["ServerList"].is_array())
            {
                for (const auto& s : dns["ServerList"])
                {
                    if (s.is_string() && !s.get<std::string>().empty())
                    {
                        net.dnsServers.push_back(s.get<std::string>());
                    }
                }
            }
            if (dns.contains("Search") && dns["Search"].is_array())
            {
                std::vector<std::string> suffixes;
                for (const auto& s : dns["Search"])
                {
                    if (s.is_string() && !s.get<std::string>().empty())
                    {
                        suffixes.push_back(s.get<std::string>());
                    }
                }
                net.dnsSuffix = JoinComma(suffixes);
            }
        }

        if (net.dnsServers.empty() && !net.gatewayAddress.empty())
        {
            net.dnsServers.push_back(net.gatewayAddress);
        }

        if (net.ipAddress.empty())
        {
            return std::nullopt;
        }
        return net;
    }
    catch (...)
    {
        return std::nullopt;
    }
}

} // namespace wsl::portable::vm
