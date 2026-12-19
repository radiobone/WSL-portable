// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "../third_party/nlohmann/json.hpp"
#include "../vm/HcsSchema.h"
#include "TestSupport.h"

#include <iostream>
#include <string>

namespace {

void TestHcsCreateWin11AndWin10()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;

    VmConfig cfg{};
    cfg.kernelPath = R"(C:\Portable\wsl-portable-data\runtime\kernel)";
    cfg.initrdPath = R"(C:\Portable\wsl-portable-data\runtime\initrd.img)";
    cfg.memoryBytes = 4ull * 1024 * 1024 * 1024;
    cfg.processors = 4;
    cfg.debugConsole = false;

    // Windows 11 23H2 (build 22631) => SchemaVersion 2.7, no Numa
    {
        HcsCreateVmOptions opts{};
        opts.config = cfg;
        opts.windowsBuild = 22631;
        opts.userSid = "S-1-5-21-100-200-300-1001";

        const auto j = nlohmann::json::parse(BuildCreateComputeSystemJson(opts));
        EXPECT_EQ(j.at("Owner").get<std::string>(), std::string("WSL-Portable"));
        EXPECT_EQ(j.at("ShouldTerminateOnLastHandleClosed").get<bool>(), true);
        EXPECT_EQ(j.at("SchemaVersion").at("Major").get<uint32_t>(), 2u);
        EXPECT_EQ(j.at("SchemaVersion").at("Minor").get<uint32_t>(), 7u);

        const auto& vm = j.at("VirtualMachine");
        EXPECT_EQ(vm.at("StopOnReset").get<bool>(), true);
        EXPECT_EQ(vm.at("Chipset").at("UseUtc").get<bool>(), true);

        const auto& lkd = vm.at("Chipset").at("LinuxKernelDirect");
        EXPECT_EQ(lkd.at("KernelFilePath").get<std::string>(), std::string(R"(C:\Portable\wsl-portable-data\runtime\kernel)"));
        EXPECT_EQ(lkd.at("InitRdPath").get<std::string>(), std::string(R"(C:\Portable\wsl-portable-data\runtime\initrd.img)"));
        const auto cmdline = lkd.at("KernelCmdLine").get<std::string>();
        EXPECT_TRUE(cmdline.find(R"(initrd=\initrd.img)") != std::string::npos);
        EXPECT_TRUE(cmdline.find("WSL_ROOT_INIT=1") != std::string::npos);
        EXPECT_TRUE(cmdline.find("panic=-1") != std::string::npos);
        EXPECT_TRUE(cmdline.find("nr_cpus=4") != std::string::npos);

        const auto& topo = vm.at("ComputeTopology");
        EXPECT_EQ(topo.at("Memory").at("SizeInMB").get<uint64_t>(), 4096ull);
        EXPECT_EQ(topo.at("Memory").at("AllowOvercommit").get<bool>(), true);
        EXPECT_EQ(topo.at("Memory").at("EnableDeferredCommit").get<bool>(), true);
        EXPECT_EQ(topo.at("Memory").at("EnableColdDiscardHint").get<bool>(), true);
        EXPECT_EQ(topo.at("Processor").at("Count").get<uint32_t>(), 4u);
        EXPECT_TRUE(!topo.contains("Numa"));

        const auto& devices = vm.at("Devices");
        EXPECT_TRUE(devices.at("Plan9").is_object());
        EXPECT_TRUE(devices.at("Battery").is_object());
        EXPECT_TRUE(devices.at("Scsi").at("0").at("Attachments").is_object());
        EXPECT_TRUE(devices.at("ComPorts").empty());

        const auto& hvCfg = devices.at("HvSocket").at("HvSocketConfig");
        const std::string expectedSddl = "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200-300-1001)(A;;FA;;;BA)";
        EXPECT_EQ(hvCfg.at("DefaultBindSecurityDescriptor").get<std::string>(), expectedSddl);
        EXPECT_EQ(hvCfg.at("DefaultConnectSecurityDescriptor").get<std::string>(), expectedSddl);
    }

    // Windows 11 24H2 (build 26100) => SchemaVersion 2.7 + Numa object
    {
        HcsCreateVmOptions opts{};
        opts.config = cfg;
        opts.windowsBuild = 26100;
        const auto j = nlohmann::json::parse(BuildCreateComputeSystemJson(opts));
        EXPECT_EQ(j.at("SchemaVersion").at("Minor").get<uint32_t>(), 7u);
        EXPECT_TRUE(j.at("VirtualMachine").at("ComputeTopology").contains("Numa"));
    }

    // Windows 10 (build 19045) + odd MB rounding + debugConsole COM port => SchemaVersion 2.3
    {
        HcsCreateVmOptions opts{};
        opts.config = cfg;
        opts.config.memoryBytes = 1025ull * 1024 * 1024; // 1025 MiB -> rounds down to even 1024 MiB
        opts.config.debugConsole = true;
        opts.config.kernelCommandLine = "loglevel=7";
        opts.windowsBuild = 19045;
        opts.debugComPipeName = R"(\\.\pipe\wsl-portable-com1)";

        const auto j = nlohmann::json::parse(BuildCreateComputeSystemJson(opts));
        EXPECT_EQ(j.at("SchemaVersion").at("Major").get<uint32_t>(), 2u);
        EXPECT_EQ(j.at("SchemaVersion").at("Minor").get<uint32_t>(), 3u);
        EXPECT_EQ(j.at("VirtualMachine").at("ComputeTopology").at("Memory").at("SizeInMB").get<uint64_t>(), 1024ull);
        EXPECT_TRUE(!j.at("VirtualMachine").at("ComputeTopology").contains("Numa"));
        EXPECT_EQ(
            j.at("VirtualMachine").at("Devices").at("ComPorts").at("0").at("NamedPipe").get<std::string>(),
            std::string(R"(\\.\pipe\wsl-portable-com1)"));
        const auto cmdline = j.at("VirtualMachine").at("Chipset").at("LinuxKernelDirect").at("KernelCmdLine").get<std::string>();
        EXPECT_TRUE(cmdline.find("console=ttyS0,115200 debug") != std::string::npos);
        EXPECT_TRUE(cmdline.find("loglevel=7") != std::string::npos);
    }
}

void TestScsiAndPlan9AndNicJson()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;

    // SCSI hot-attach
    {
        const auto j = nlohmann::json::parse(BuildScsiAttachJson(2, R"(C:\Data\ext4.vhdx)", false));
        EXPECT_EQ(j.at("ResourcePath").get<std::string>(), std::string("VirtualMachine/Devices/Scsi/0/Attachments/2"));
        EXPECT_EQ(j.at("RequestType").get<std::string>(), std::string("Add"));
        EXPECT_EQ(j.at("Settings").at("Type").get<std::string>(), std::string("VirtualDisk"));
        EXPECT_EQ(j.at("Settings").at("Path").get<std::string>(), std::string(R"(C:\Data\ext4.vhdx)"));
        EXPECT_EQ(j.at("Settings").at("ReadOnly").get<bool>(), false);
        EXPECT_EQ(j.at("Settings").at("SupportCompressedVolumes").get<bool>(), true);
        EXPECT_EQ(j.at("Settings").at("AlwaysAllowSparseFiles").get<bool>(), true);
        EXPECT_EQ(j.at("Settings").at("SupportEncryptedFiles").get<bool>(), true);
    }

    // SCSI detach
    {
        const auto j = nlohmann::json::parse(BuildScsiDetachJson(2));
        EXPECT_EQ(j.at("ResourcePath").get<std::string>(), std::string("VirtualMachine/Devices/Scsi/0/Attachments/2"));
        EXPECT_EQ(j.at("RequestType").get<std::string>(), std::string("Remove"));
        EXPECT_TRUE(!j.contains("Settings"));
    }

    // Plan9 DrvFs share (0x70 = 112 with identity, 0x60 = 96 without identity, distinct share Names)
    {
        const auto j = nlohmann::json::parse(BuildPlan9ShareAddJson(50002, false, "drvfs", "drvfs"));
        EXPECT_EQ(j.at("ResourcePath").get<std::string>(), std::string("VirtualMachine/Devices/Plan9/Shares"));
        EXPECT_EQ(j.at("RequestType").get<std::string>(), std::string("Add"));
        EXPECT_EQ(j.at("Settings").at("Name").get<std::string>(), std::string("drvfs"));
        EXPECT_EQ(j.at("Settings").at("AccessName").get<std::string>(), std::string("drvfs"));
        EXPECT_EQ(j.at("Settings").at("Path").get<std::string>(), std::string(R"(\\?)"));
        EXPECT_EQ(j.at("Settings").at("Port").get<uint32_t>(), 50002u);
        EXPECT_EQ(j.at("Settings").at("Flags").get<uint32_t>(), 96u);

        const auto jId = nlohmann::json::parse(BuildPlan9ShareAddJson(50003, true, "drvfs-admin", "drvfs"));
        EXPECT_EQ(jId.at("Settings").at("Name").get<std::string>(), std::string("drvfs-admin"));
        EXPECT_EQ(jId.at("Settings").at("AccessName").get<std::string>(), std::string("drvfs"));
        EXPECT_EQ(jId.at("Settings").at("Port").get<uint32_t>(), 50003u);
        EXPECT_EQ(jId.at("Settings").at("Flags").get<uint32_t>(), 112u);

        const auto jRem = nlohmann::json::parse(BuildPlan9ShareRemoveJson(50002));
        EXPECT_EQ(jRem.at("RequestType").get<std::string>(), std::string("Remove"));
        EXPECT_EQ(jRem.at("Settings").at("Port").get<uint32_t>(), 50002u);
    }

    // NetworkAdapter attach/detach
    {
        const auto epGuid = proto::Guid::FromString("{11111111-2222-3333-4444-555555555555}").value();
        const auto jAdd = nlohmann::json::parse(BuildNetworkAdapterAddJson(epGuid, "00-15-5D-AA-BB-CC"));
        EXPECT_EQ(
            jAdd.at("ResourcePath").get<std::string>(),
            std::string("VirtualMachine/Devices/NetworkAdapters/{11111111-2222-3333-4444-555555555555}"));
        EXPECT_EQ(jAdd.at("RequestType").get<std::string>(), std::string("Add"));
        EXPECT_EQ(jAdd.at("Settings").at("EndpointId").get<std::string>(), std::string("11111111-2222-3333-4444-555555555555"));
        EXPECT_EQ(jAdd.at("Settings").at("InstanceId").get<std::string>(), std::string("11111111-2222-3333-4444-555555555555"));
        EXPECT_EQ(jAdd.at("Settings").at("MacAddress").get<std::string>(), std::string("00-15-5D-AA-BB-CC"));

        const auto jRem = nlohmann::json::parse(BuildNetworkAdapterRemoveJson(epGuid));
        EXPECT_EQ(jRem.at("RequestType").get<std::string>(), std::string("Remove"));
        EXPECT_TRUE(!jRem.contains("Settings"));
    }
}

void TestHnsAndGnsJson()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;

    // HNS NAT network JSON (constrained and unconstrained)
    {
        const auto j = nlohmann::json::parse(BuildHnsNatNetworkJson("WSL-Portable", "172.28.160.0/20", "172.28.160.1"));
        EXPECT_EQ(j.at("Name").get<std::string>(), std::string("WSL-Portable"));
        EXPECT_EQ(j.at("Type").get<std::string>(), std::string("ICS"));
        EXPECT_EQ(j.at("IsolateSwitch").get<bool>(), true);
        EXPECT_EQ(j.at("Flags").get<uint32_t>(), 9u);
        EXPECT_EQ(j.at("Subnets").size(), size_t(1));
        EXPECT_EQ(j.at("Subnets")[0].at("AddressPrefix").get<std::string>(), std::string("172.28.160.0/20"));
        EXPECT_EQ(j.at("Subnets")[0].at("GatewayAddress").get<std::string>(), std::string("172.28.160.1"));

        const auto jAuto = nlohmann::json::parse(BuildHnsNatNetworkJson("WSL-Portable", "", ""));
        EXPECT_TRUE(jAuto.at("Subnets").is_array() && jAuto.at("Subnets").empty());
    }

    // HNS endpoint JSON
    {
        const auto netGuid = proto::Guid::FromString("7b94b96e-9a7d-4c2e-8a5f-3b2f4d6c8e11").value();
        const auto j = nlohmann::json::parse(BuildHnsEndpointJson(netGuid));
        EXPECT_EQ(j.at("SchemaVersion").at("Major").get<uint32_t>(), 2u);
        EXPECT_EQ(j.at("SchemaVersion").at("Minor").get<uint32_t>(), 16u);
        EXPECT_EQ(j.at("HostComputeNetwork").get<std::string>(), std::string("7b94b96e-9a7d-4c2e-8a5f-3b2f4d6c8e11"));
        EXPECT_EQ(j.at("Policies")[0].at("Type").get<std::string>(), std::string("PortName"));
    }

    // GNS payloads per PROTOCOL_SPEC.md §6
    NetworkConfig net{};
    net.mode = PortableNetworkingMode::Nat;
    net.endpointId = proto::Guid::FromString("11111111-2222-3333-4444-555555555555").value();
    net.interfaceGuid = net.endpointId;
    net.ipAddress = "172.28.160.2";
    net.prefixLength = 20;
    net.gatewayAddress = "172.28.160.1";
    net.macAddress = "00-15-5D-AA-BB-CC";
    net.dnsServers = {"172.28.160.1", "1.1.1.1"};
    net.dnsSuffix = "localdomain";

    {
        const auto j = nlohmann::json::parse(BuildGnsInterfaceConfigJson(net));
        EXPECT_EQ(j.at("ID").get<std::string>(), std::string("11111111-2222-3333-4444-555555555555"));
        EXPECT_EQ(j.at("IPAddress").get<std::string>(), std::string("172.28.160.2"));
        EXPECT_EQ(j.at("PrefixLength").get<uint32_t>(), 20u);
        EXPECT_EQ(j.at("GatewayAddress").get<std::string>(), std::string("172.28.160.1"));
        EXPECT_EQ(j.at("MacAddress").get<std::string>(), std::string("00-15-5D-AA-BB-CC"));
        EXPECT_EQ(j.at("PortFriendlyName").get<std::string>(), std::string("eth0"));
    }

    {
        const auto j4 = nlohmann::json::parse(BuildGnsDefaultRouteJson(net, kWinAfInet));
        EXPECT_EQ(j4.at("RequestType").get<std::string>(), std::string("Add"));
        EXPECT_EQ(j4.at("ResourceType").get<std::string>(), std::string("Route"));
        EXPECT_EQ(j4.at("Settings").at("DestinationPrefix").get<std::string>(), std::string("0.0.0.0/0"));
        EXPECT_EQ(j4.at("Settings").at("Family").get<uint16_t>(), uint16_t(2));
        EXPECT_EQ(j4.at("Settings").at("NextHop").get<std::string>(), std::string("172.28.160.1"));

        // Verify Windows AF_INET6 == 23 (NOT Linux 10!) per PROTOCOL_SPEC.md §6.
        const auto j6 = nlohmann::json::parse(BuildGnsDefaultRouteJson(net, kWinAfInet6));
        EXPECT_EQ(j6.at("Settings").at("DestinationPrefix").get<std::string>(), std::string("::/0"));
        EXPECT_EQ(j6.at("Settings").at("Family").get<uint16_t>(), uint16_t(23));
    }

    {
        const auto jDns = nlohmann::json::parse(BuildGnsDnsUpdateJson(net));
        EXPECT_EQ(jDns.at("RequestType").get<std::string>(), std::string("Update"));
        EXPECT_EQ(jDns.at("ResourceType").get<std::string>(), std::string("DNS"));
        EXPECT_EQ(jDns.at("Settings").at("ServerList").get<std::string>(), std::string("172.28.160.1,1.1.1.1"));
        EXPECT_EQ(jDns.at("Settings").at("Search").get<std::string>(), std::string("localdomain"));
        EXPECT_EQ(jDns.at("Settings").at("Options").get<std::string>(), std::string(proto::kResolvConfFullHeader));
    }

    {
        const auto jMtu = nlohmann::json::parse(BuildGnsInterfaceMtuJson(1500, true));
        EXPECT_EQ(jMtu.at("RequestType").get<std::string>(), std::string("Update"));
        EXPECT_EQ(jMtu.at("ResourceType").get<std::string>(), std::string("Interface"));
        EXPECT_EQ(jMtu.at("Settings").at("Connected").get<bool>(), true);
        EXPECT_EQ(jMtu.at("Settings").at("NlMtu").get<uint32_t>(), 1500u);
    }
}

void TestResponseParsers()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;

    // RuntimeId parser
    const auto rt = ParseHcsRuntimeId(R"({"Id":"abc","SystemType":"VirtualMachine","RuntimeId":"a1b2c3d4-1111-2222-3333-444455556666"})");
    EXPECT_TRUE(rt.has_value());
    EXPECT_EQ(rt->ToString(false), std::string("a1b2c3d4-1111-2222-3333-444455556666"));
    EXPECT_TRUE(!ParseHcsRuntimeId("not-json").has_value());

    const auto netGuid = proto::Guid::FromString("7b94b96e-9a7d-4c2e-8a5f-3b2f4d6c8e11").value();

    // HNS v1 flat endpoint properties
    const auto ep1 = ParseHnsEndpointProperties(
        R"({"ID":"11111111-2222-3333-4444-555555555555","IPAddress":"172.28.160.5","PrefixLength":20,"GatewayAddress":"172.28.160.1","MacAddress":"00-15-5D-01-02-03","DNSServerList":"172.28.160.1,8.8.8.8"})",
        netGuid);
    EXPECT_TRUE(ep1.has_value());
    EXPECT_EQ(ep1->ipAddress, std::string("172.28.160.5"));
    EXPECT_EQ(ep1->prefixLength, uint8_t(20));
    EXPECT_EQ(ep1->gatewayAddress, std::string("172.28.160.1"));
    EXPECT_EQ(ep1->macAddress, std::string("00-15-5D-01-02-03"));
    EXPECT_EQ(ep1->dnsServers.size(), size_t(2));
    EXPECT_EQ(ep1->dnsServers[1], std::string("8.8.8.8"));

    // HNS v2 nested endpoint properties
    const auto ep2 = ParseHnsEndpointProperties(
        R"({"ID":"22222222-2222-3333-4444-555555555555","MacAddress":"00-15-5D-04-05-06","IpConfigurations":[{"IpAddress":"172.28.160.9","PrefixLength":20}],"Routes":[{"NextHop":"172.28.160.1","DestinationPrefix":"0.0.0.0/0"}],"Dns":{"ServerList":["172.28.160.1"],"Search":["corp.local"]}})",
        netGuid);
    EXPECT_TRUE(ep2.has_value());
    EXPECT_EQ(ep2->ipAddress, std::string("172.28.160.9"));
    EXPECT_EQ(ep2->gatewayAddress, std::string("172.28.160.1"));
    EXPECT_EQ(ep2->dnsServers.size(), size_t(1));
    EXPECT_EQ(ep2->dnsSuffix, std::string("corp.local"));

    // HNS mixed response: top-level IPAddress without PrefixLength -> falls back to IpConfigurations[0].PrefixLength (or default 20)
    const auto ep3 = ParseHnsEndpointProperties(
        R"({"ID":"33333333-2222-3333-4444-555555555555","IPAddress":"172.28.160.12","GatewayAddress":"172.28.160.1","IpConfigurations":[{"IpAddress":"172.28.160.12","PrefixLength":24}]})",
        netGuid);
    EXPECT_TRUE(ep3.has_value());
    EXPECT_EQ(ep3->prefixLength, uint8_t(24));

    const auto ep4 = ParseHnsEndpointProperties(
        R"({"ID":"44444444-2222-3333-4444-555555555555","IPAddress":"172.28.160.13","GatewayAddress":"172.28.160.1"})",
        netGuid);
    EXPECT_TRUE(ep4.has_value());
    EXPECT_EQ(ep4->prefixLength, uint8_t(20));
}

} // namespace

int main()
{
    test::RunTest("HcsCreateWin11AndWin10", TestHcsCreateWin11AndWin10);
    test::RunTest("ScsiAndPlan9AndNicJson", TestScsiAndPlan9AndNicJson);
    test::RunTest("HnsAndGnsJson", TestHnsAndGnsJson);
    test::RunTest("ResponseParsers", TestResponseParsers);

    return test::Summary();
}
