// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "../common/Interfaces.h"
#include "../session/Channel.h"
#include "../third_party/nlohmann/json.hpp"
#include "../vm/BridgeProtocol.h"
#include "../vm/QemuInternal.h"
#include "../vm/QemuPortableVm.h"
#include "SocketTestSupport.h"
#include "TestSupport.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using test::ConnectLoopback;
using test::ShutdownWrite;
using wsl::portable::kInvalidSocket;
using wsl::portable::NativeSocket;
using wsl::portable::session::CloseNativeSocket;
using wsl::portable::session::RecvExactRawSocket;

constexpr auto SendAllBytes = test::SendAll<test::SocketPeer::Bridge>;

bool RecvExactBytes(NativeSocket sock, void* data, size_t size)
{
    auto result = RecvExactRawSocket(sock, {static_cast<uint8_t*>(data), size}, 5000);
    return result && result.Value() == size;
}

bool ReceiveRequest(NativeSocket sock, wsl::portable::vm::BridgeConnectRequest& request)
{
    return RecvExactBytes(sock, &request, sizeof(request));
}

bool AtEof(NativeSocket sock)
{
    uint8_t byte{};
    const auto received = RecvExactRawSocket(sock, {&byte, 1}, 5000);
    return received && received.Value() == 0;
}

void ExpectMessageAndEof(NativeSocket sock, std::string_view expected)
{
    std::string actual(expected.size(), '\0');
    EXPECT_TRUE(RecvExactBytes(sock, actual.data(), actual.size()));
    EXPECT_EQ(actual, expected);
    EXPECT_TRUE(AtEof(sock));
}

NativeSocket DialGuestBridge(uint16_t port, uint32_t targetPort, uint64_t token, uint32_t magic = wsl::portable::vm::kBridgeMagicGuest)
{
    NativeSocket s = ConnectLoopback(port);
    if (s == kInvalidSocket)
    {
        return kInvalidSocket;
    }
    wsl::portable::vm::BridgeConnHeader hdr{magic, targetPort, token};
    if (!SendAllBytes(s, &hdr, sizeof(hdr)))
    {
        CloseNativeSocket(s);
    }
    return s;
}

bool WaitForControl(const wsl::portable::vm::qemu_internal::ILoopbackBridge& bridge)
{
    using namespace std::chrono;
    const auto deadline = steady_clock::now() + seconds(5);
    while (!bridge.IsControlConnected())
    {
        if (steady_clock::now() >= deadline)
        {
            return false;
        }
        std::this_thread::sleep_for(milliseconds(10));
    }
    return true;
}

bool WasRejected(NativeSocket sock)
{
    // Require EOF without data. An invalid socket or a missing close must fail the test.
    const bool rejected = AtEof(sock);
    CloseNativeSocket(sock);
    return rejected;
}

// ============================================================================
// Tests
// ============================================================================

void TestBridgeControlAndPort50000Fifo()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    auto bridge = CreateLoopbackBridgeForTest();
    EXPECT_TRUE(bridge->Start().Ok());
    EXPECT_TRUE(bridge->Port() != 0);
    EXPECT_TRUE(bridge->Token() != 0);
    EXPECT_TRUE(!bridge->IsControlConnected());

    // 1. Establish guest control channel (WSLB + kBridgeControlPort).
    NativeSocket ctrl = DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token());
    EXPECT_TRUE(ctrl != kInvalidSocket);

    EXPECT_TRUE(WaitForControl(*bridge));

    // 2. Connect 3 guest sockets on port 50000 and verify strict FIFO delivery order.
    const std::string markers[3] = {"MINI_INIT", "NOTIFY_CH", "GNS_CHANN"};
    NativeSocket guestSocks[3] = {kInvalidSocket, kInvalidSocket, kInvalidSocket};
    for (int i = 0; i < 3; ++i)
    {
        guestSocks[i] = DialGuestBridge(bridge->Port(), proto::kUtilityVmInitPort, bridge->Token());
        EXPECT_TRUE(guestSocks[i] != kInvalidSocket);
        EXPECT_TRUE(SendAllBytes(guestSocks[i], markers[i].data(), markers[i].size()));
        // Brief pause ensures OS TCP accept ordering matches connect ordering.
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    for (int i = 0; i < 3; ++i)
    {
        auto acc = bridge->AcceptHostPort(proto::kUtilityVmInitPort, 5000);
        EXPECT_TRUE(acc.Ok());
        NativeSocket hostSide = acc.Value();
        std::string got(markers[i].size(), '\0');
        EXPECT_TRUE(RecvExactBytes(hostSide, got.data(), got.size()));
        EXPECT_EQ(got, markers[i]);
        CloseNativeSocket(hostSide);
        CloseNativeSocket(guestSocks[i]);
    }

    // 3. Explicit AllowHostPort for custom port + reject unallowed port.
    bridge->AllowHostPort(50010);
    NativeSocket customGuest = DialGuestBridge(bridge->Port(), 50010, bridge->Token());
    EXPECT_TRUE(customGuest != kInvalidSocket);
    auto customAcc = bridge->AcceptHostPort(50010, 5000);
    EXPECT_TRUE(customAcc.Ok());
    NativeSocket customHost = customAcc.Value();
    CloseNativeSocket(customHost);
    CloseNativeSocket(customGuest);

    // Waiting for a port does not authorize it.
    EXPECT_EQ(bridge->AcceptHostPort(50099, 0).Error().code, ErrorCode::Timeout);
    EXPECT_TRUE(WasRejected(DialGuestBridge(bridge->Port(), 50099, bridge->Token())));

    CloseNativeSocket(ctrl);
    bridge->Stop();

    // Stopping releases queued sockets but preserves explicit listeners on restart.
    EXPECT_EQ(bridge->AcceptHostPort(50010, 0).Error().code, ErrorCode::Cancelled);
    EXPECT_TRUE(bridge->Start().Ok());
    EXPECT_EQ(bridge->ConnectGuestPort(60000, 0).Error().code, ErrorCode::Timeout);
    customGuest = DialGuestBridge(bridge->Port(), 50010, bridge->Token());
    EXPECT_TRUE(customGuest != kInvalidSocket);
    customAcc = bridge->AcceptHostPort(50010, 5000);
    EXPECT_TRUE(customAcc.Ok());
    customHost = customAcc.Value();
    CloseNativeSocket(customHost);
    CloseNativeSocket(customGuest);
    bridge->Stop();
}

void TestReverseConnectCorrelationOutOfOrder()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    auto bridge = CreateLoopbackBridgeForTest();
    EXPECT_TRUE(bridge->Start().Ok());

    NativeSocket ctrl = DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token());
    EXPECT_TRUE(ctrl != kInvalidSocket);

    constexpr std::array ports{60001u, 60002u, 60003u};
    std::array<std::future<Result<NativeSocket>>, ports.size()> pending;
    for (size_t i = 0; i < ports.size(); ++i)
    {
        pending[i] = std::async(std::launch::async, [&, i] { return bridge->ConnectGuestPort(ports[i], 5000); });
    }

    // Reply in reverse order to prove correlation by connection ID.
    std::array<BridgeConnectRequest, ports.size()> requests{};
    for (auto& request : requests)
    {
        EXPECT_TRUE(ReceiveRequest(ctrl, request));
        EXPECT_TRUE((request.connId & kBridgeReverseConnBit) != 0);
        EXPECT_TRUE(request.connId != kBridgeControlPort);
        EXPECT_TRUE(request.connId != proto::kUtilityVmInvalidPort);
    }
    std::reverse(requests.begin(), requests.end());
    for (const auto& request : requests)
    {
        auto guest = DialGuestBridge(bridge->Port(), request.connId, bridge->Token());
        EXPECT_TRUE(guest != kInvalidSocket);
        const std::string tag = "PORT:" + std::to_string(request.guestPort);
        const bool sent = SendAllBytes(guest, tag.data(), tag.size());
        ShutdownWrite(guest);
        CloseNativeSocket(guest);
        EXPECT_TRUE(sent);
    }
    for (size_t i = 0; i < ports.size(); ++i)
    {
        auto connected = pending[i].get();
        EXPECT_TRUE(connected.Ok());
        ExpectMessageAndEof(connected.Value(), "PORT:" + std::to_string(ports[i]));
        CloseNativeSocket(connected.Value());
    }
    CloseNativeSocket(ctrl);
    bridge->Stop();
}

void TestReverseConnectTimeoutAndCancellation()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    auto bridge = CreateLoopbackBridgeForTest();
    EXPECT_TRUE(bridge->Start().Ok());
    NativeSocket ctrl = DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token());
    EXPECT_TRUE(ctrl != kInvalidSocket);
    EXPECT_TRUE(WaitForControl(*bridge));

    BridgeConnectRequest req{};
    auto timedOut = bridge->ConnectGuestPort(60001, 200);
    EXPECT_EQ(timedOut.Error().code, ErrorCode::Timeout);
    EXPECT_TRUE(ReceiveRequest(ctrl, req));
    EXPECT_TRUE(WasRejected(DialGuestBridge(bridge->Port(), req.connId, bridge->Token())));

    auto pending = std::async(std::launch::async, [&] { return bridge->ConnectGuestPort(60002, 5000); });
    EXPECT_TRUE(ReceiveRequest(ctrl, req));
    bridge->NotifyVmExited();
    EXPECT_EQ(pending.get().Error().code, ErrorCode::Cancelled);
    EXPECT_EQ(bridge->ConnectGuestPort(60003, 0).Error().code, ErrorCode::Timeout);
    EXPECT_EQ(bridge->ConnectGuestPort(60003, 1000).Error().code, ErrorCode::Cancelled);
    CloseNativeSocket(ctrl);
    bridge->Stop();
    EXPECT_EQ(bridge->ConnectGuestPort(60003, 1000).Error().code, ErrorCode::NotRunning);
}

void TestSecondaryClientSocketOrder()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    auto bridge = CreateLoopbackBridgeForTest();
    EXPECT_TRUE(bridge->Start().Ok());

    // Queue all five channels before the guest connects. Their roles depend on
    // accept order, even when workers wake together and the guest replies out of order.
    std::array<NativeSocket, proto::kUtilityVmCreateProcessSocketCount> clients{};
    for (auto& client : clients)
    {
        auto connected = BridgeTcpConnect(bridge->Port(), bridge->Token(), 61000, 5000);
        EXPECT_TRUE(connected.Ok());
        client = connected.Value();
    }
    NativeSocket ctrl = DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token());
    EXPECT_TRUE(ctrl != kInvalidSocket);
    std::array<BridgeConnectRequest, proto::kUtilityVmCreateProcessSocketCount> requests{};
    for (auto& req : requests)
    {
        EXPECT_TRUE(ReceiveRequest(ctrl, req));
        EXPECT_EQ(req.guestPort, 61000u);
    }
    for (size_t i = requests.size(); i-- > 0;)
    {
        NativeSocket guest = DialGuestBridge(bridge->Port(), requests[i].connId, bridge->Token());
        EXPECT_TRUE(guest != kInvalidSocket);
        const char marker = static_cast<char>('0' + i);
        EXPECT_TRUE(SendAllBytes(guest, &marker, 1));
        ShutdownWrite(guest);
        CloseNativeSocket(guest);
    }
    for (size_t i = 0; i < clients.size(); ++i)
    {
        ExpectMessageAndEof(clients[i], std::to_string(i));
        CloseNativeSocket(clients[i]);
    }
    CloseNativeSocket(ctrl);
    bridge->Stop();
}

void TestSecondaryClientSpliceAndHalfCloseFin()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    auto bridge = CreateLoopbackBridgeForTest();
    EXPECT_TRUE(bridge->Start().Ok());

    NativeSocket ctrl = DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token());
    EXPECT_TRUE(ctrl != kInvalidSocket);

    // Each peer must receive all bytes and FIN before replying on the same connection.
    auto sendThenFinish = [](NativeSocket from, NativeSocket to, std::string_view message) {
        EXPECT_TRUE(SendAllBytes(from, message.data(), message.size()));
        ShutdownWrite(from);
        ExpectMessageAndEof(to, message);
    };
    for (uint32_t port : {61001u, 61002u})
    {
        auto connected = BridgeTcpConnect(bridge->Port(), bridge->Token(), port, 5000);
        EXPECT_TRUE(connected.Ok());
        NativeSocket client = connected.Value();
        BridgeConnectRequest req{};
        EXPECT_TRUE(ReceiveRequest(ctrl, req));
        EXPECT_EQ(req.guestPort, port);
        auto guest = DialGuestBridge(bridge->Port(), req.connId, bridge->Token());
        EXPECT_TRUE(guest != kInvalidSocket);
        if (port == 61001u)
        {
            sendThenFinish(client, guest, "PIPED_STDIN_PAYLOAD");
            sendThenFinish(guest, client, "REPLY_AFTER_CLIENT_FIN");
        }
        else
        {
            sendThenFinish(guest, client, "GUEST_BANNER_THEN_FIN");
            sendThenFinish(client, guest, "CLIENT_ACK_AFTER_GUEST_FIN");
        }
        CloseNativeSocket(guest);
        CloseNativeSocket(client);
    }

    CloseNativeSocket(ctrl);
    bridge->Stop();
}

void TestPlan9DispatchAndBadTokenRejection()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;
    using namespace wsl::portable::vm::qemu_internal;

    std::atomic<int> plan9Calls{0};
    auto bridge = CreateLoopbackBridgeForTest([&plan9Calls](NativeSocket sock) {
        std::string req(4, '\0');
        if (RecvExactBytes(sock, req.data(), req.size()) && req == "9P2L")
        {
            const std::string ack = "OK9P";
            plan9Calls.fetch_add(1);
            (void)SendAllBytes(sock, ack.data(), ack.size());
        }
        CloseNativeSocket(sock);
    });
    EXPECT_TRUE(bridge->Start().Ok());

    // 1. Bad token must be closed immediately and NEVER queued on port 50000.
    EXPECT_TRUE(WasRejected(DialGuestBridge(bridge->Port(), proto::kUtilityVmInitPort, bridge->Token() ^ 0x1ull)));

    // 2. Bad magic with valid token must be closed immediately.
    EXPECT_TRUE(WasRejected(DialGuestBridge(bridge->Port(), proto::kUtilityVmInitPort, bridge->Token(), 0xDEADBEEFu)));

    // 3. Invalid WSLC targetPort (kBridgeControlPort) must be rejected immediately.
    EXPECT_TRUE(WasRejected(DialGuestBridge(bridge->Port(), kBridgeControlPort, bridge->Token(), kBridgeMagicClient)));

    // 4. Truncated header closed abruptly must not harm subsequent valid connections.
    {
        NativeSocket trunc = ConnectLoopback(bridge->Port());
        EXPECT_TRUE(trunc != kInvalidSocket);
        const uint32_t partial = kBridgeMagicGuest;
        EXPECT_TRUE(SendAllBytes(trunc, &partial, sizeof(partial)));
        CloseNativeSocket(trunc);
    }

    // Confirm port 50000 queue is still empty (none of the bad connections leaked through).
    auto timeoutAcc = bridge->AcceptHostPort(proto::kUtilityVmInitPort, 80);
    EXPECT_TRUE(!timeoutAcc.Ok());
    EXPECT_EQ(timeoutAcc.Error().code, ErrorCode::Timeout);

    // 5. Valid Plan9 DrvFs connections on both 50002 and 50003 dispatch cleanly.
    for (uint32_t p9Port : {proto::kUtilityVmPlan9DrvFsPort, proto::kUtilityVmPlan9DrvFsAdminPort})
    {
        NativeSocket p9 = DialGuestBridge(bridge->Port(), p9Port, bridge->Token());
        EXPECT_TRUE(p9 != kInvalidSocket);
        EXPECT_TRUE(SendAllBytes(p9, "9P2L", 4));
        std::string ack(4, '\0');
        EXPECT_TRUE(RecvExactBytes(p9, ack.data(), ack.size()));
        EXPECT_EQ(ack, std::string("OK9P"));
        CloseNativeSocket(p9);
    }
    EXPECT_EQ(plan9Calls.load(), 2);

    bridge->Stop();
}

void TestQmpJsonBuildersAndParser()
{
    using namespace wsl::portable::vm::qemu_internal;

    // qmp_capabilities & query-accelerators & quit
    {
        const auto jCaps = nlohmann::json::parse(BuildQmpCapabilitiesJson());
        EXPECT_EQ(jCaps.at("execute").get<std::string>(), std::string("qmp_capabilities"));

        const auto jAcc = nlohmann::json::parse(BuildQmpQueryAcceleratorsJson());
        EXPECT_EQ(jAcc.at("execute").get<std::string>(), std::string("query-accelerators"));

        const auto jQuit = nlohmann::json::parse(BuildQmpQuitJson());
        EXPECT_EQ(jQuit.at("execute").get<std::string>(), std::string("quit"));
    }

    // blockdev-add (RW and RO)
    {
        const auto jRw = nlohmann::json::parse(BuildQmpBlockdevAddJson(3, R"(C:\Portable\ext4.vhdx)", false));
        EXPECT_EQ(jRw.at("execute").get<std::string>(), std::string("blockdev-add"));
        const auto& args = jRw.at("arguments");
        EXPECT_EQ(args.at("driver").get<std::string>(), std::string("vhdx"));
        EXPECT_EQ(args.at("node-name").get<std::string>(), std::string("wsl-lun-3"));
        EXPECT_EQ(args.at("read-only").get<bool>(), false);
        EXPECT_EQ(args.at("file").at("driver").get<std::string>(), std::string("file"));
        EXPECT_EQ(args.at("file").at("filename").get<std::string>(), std::string(R"(C:\Portable\ext4.vhdx)"));

        const auto jRo = nlohmann::json::parse(BuildQmpBlockdevAddJson(0, "/tmp/alpine.vhdx", true));
        EXPECT_EQ(jRo.at("arguments").at("read-only").get<bool>(), true);
        EXPECT_EQ(jRo.at("arguments").at("node-name").get<std::string>(), std::string("wsl-lun-0"));
    }

    // device_add (scsi-hd) / device_del / blockdev-del
    {
        const auto jDev = nlohmann::json::parse(BuildQmpDeviceAddScsiJson(3));
        EXPECT_EQ(jDev.at("execute").get<std::string>(), std::string("device_add"));
        const auto& a = jDev.at("arguments");
        EXPECT_EQ(a.at("driver").get<std::string>(), std::string("scsi-hd"));
        EXPECT_EQ(a.at("id").get<std::string>(), std::string("wsl-scsi-3"));
        EXPECT_EQ(a.at("bus").get<std::string>(), std::string("scsi0.0"));
        EXPECT_EQ(a.at("channel").get<int>(), 0);
        EXPECT_EQ(a.at("scsi-id").get<int>(), 0);
        EXPECT_EQ(a.at("lun").get<uint32_t>(), 3u);
        EXPECT_EQ(a.at("drive").get<std::string>(), std::string("wsl-lun-3"));

        const auto jDel = nlohmann::json::parse(BuildQmpDeviceDelScsiJson(3));
        EXPECT_EQ(jDel.at("execute").get<std::string>(), std::string("device_del"));
        EXPECT_EQ(jDel.at("arguments").at("id").get<std::string>(), std::string("wsl-scsi-3"));

        const auto jBdel = nlohmann::json::parse(BuildQmpBlockdevDelJson(3));
        EXPECT_EQ(jBdel.at("execute").get<std::string>(), std::string("blockdev-del"));
        EXPECT_EQ(jBdel.at("arguments").at("node-name").get<std::string>(), std::string("wsl-lun-3"));
    }

    // Parser coverage: greeting, return, query-accelerators return, error, DEVICE_DELETED, malformed
    {
        const auto mGreet = ParseQmpMessage(R"({"QMP":{"version":{"qemu":{"major":11,"minor":2,"micro":0}}}})");
        EXPECT_TRUE(mGreet.has_value() && mGreet->isGreeting);

        const auto mRet = ParseQmpMessage(R"({"return":{"enabled":"whpx","present":["whpx","tcg"]}})");
        EXPECT_TRUE(mRet.has_value() && mRet->isReturn);
        EXPECT_EQ(mRet->enabledAccel, std::string("whpx"));

        const auto mErr = ParseQmpMessage(R"({"error":{"class":"DeviceNotFound","desc":"Device 'wsl-scsi-9' not found"}})");
        EXPECT_TRUE(mErr.has_value() && mErr->isError);
        EXPECT_EQ(mErr->errorClass, std::string("DeviceNotFound"));
        EXPECT_TRUE(mErr->errorDesc.find("wsl-scsi-9") != std::string::npos);

        const auto mEv = ParseQmpMessage(R"({"event":"DEVICE_DELETED","data":{"device":"wsl-scsi-3","path":"/machine/peripheral/wsl-scsi-3"}})");
        EXPECT_TRUE(mEv.has_value() && mEv->isEvent);
        EXPECT_EQ(mEv->eventName, std::string("DEVICE_DELETED"));
        EXPECT_EQ(mEv->eventDeviceId, std::string("wsl-scsi-3"));

        EXPECT_TRUE(!ParseQmpMessage("not json").has_value());
        EXPECT_TRUE(!ParseQmpMessage("[]").has_value());
    }

    // WHPX fallback log detection
    {
        EXPECT_TRUE(DetectWhpxFallbackFromLogs("qemu-system-x86_64: WHPX: No accelerator found, hr=80370102\nfalling back to tcg\n"));
        EXPECT_TRUE(DetectWhpxFallbackFromLogs("Failed to initialize WHPX: error"));
        EXPECT_TRUE(!DetectWhpxFallbackFromLogs("Windows Hypervisor Platform accelerator is operational\n"));
    }
}

void TestQemuArgvBuilderAndQuoting()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm::qemu_internal;

    auto findFlagValue = [](const std::vector<std::string>& argv, std::string_view flag) -> std::optional<std::string> {
        for (size_t i = 0; i + 1 < argv.size(); ++i)
        {
            if (argv[i] == flag)
            {
                return argv[i + 1];
            }
        }
        return std::nullopt;
    };

    auto hasPair = [](const std::vector<std::string>& argv, std::string_view a, std::string_view b) -> bool {
        for (size_t i = 0; i + 1 < argv.size(); ++i)
        {
            if (argv[i] == a && argv[i + 1] == b)
            {
                return true;
            }
        }
        return false;
    };

    EXPECT_EQ(FormatTokenHex64(0x0123456789abcdefull), std::string("0123456789abcdef"));
    EXPECT_EQ(FormatTokenHex64(0x42ull), std::string("0000000000000042"));

    // 1. Windows NAT mode (WHPX + TCG fallback, quiet enabled)
    {
        QemuLaunchSpec spec{};
        spec.windowsHost = true;
        spec.linuxHost = false;
        spec.forceTcg = false;
        spec.qemuExe = R"(C:\Portable\runtime\qemu\qemu-system-x86_64.exe)";
        spec.firmwareDir = R"(C:\Portable\runtime\qemu)";
        spec.initrdPath = R"(C:\Portable\runtime\initrd-portable.img)";
        spec.bridgePort = 54321;
        spec.bridgeToken = 0xdeadbeefcafebabeull;
        spec.qmpPort = 54322;
        spec.config.kernelPath = R"(C:\Portable\runtime\kernel)";
        spec.config.memoryBytes = 2ull * 1024 * 1024 * 1024;
        spec.config.processors = 4;
        spec.config.networkingMode = PortableNetworkingMode::Nat;
        spec.config.debugConsole = false;

        const auto argv = BuildQemuArgv(spec);
        EXPECT_EQ(argv[0], spec.qemuExe);
        EXPECT_TRUE(hasPair(argv, "-M", "q35"));
        EXPECT_TRUE(std::find(argv.begin(), argv.end(), "-nodefaults") != argv.end());
        EXPECT_TRUE(std::find(argv.begin(), argv.end(), "-nographic") != argv.end());
        EXPECT_TRUE(std::find(argv.begin(), argv.end(), "-no-reboot") != argv.end());
        EXPECT_TRUE(hasPair(argv, "-L", spec.firmwareDir));
        EXPECT_TRUE(hasPair(argv, "-accel", "whpx"));
        EXPECT_TRUE(hasPair(argv, "-accel", "tcg,thread=multi"));
        EXPECT_TRUE(hasPair(argv, "-cpu", "max"));
        EXPECT_TRUE(hasPair(argv, "-m", "2048M"));
        EXPECT_TRUE(hasPair(argv, "-smp", "4"));
        EXPECT_TRUE(hasPair(argv, "-device", "virtio-scsi-pci,id=scsi0"));
        EXPECT_TRUE(hasPair(argv, "-netdev", "user,id=net0"));
        EXPECT_TRUE(hasPair(argv, "-device", "virtio-net-pci,netdev=net0,romfile="));
        EXPECT_TRUE(hasPair(argv, "-chardev", "socket,id=qmp0,host=127.0.0.1,port=54322,server=off"));
        EXPECT_TRUE(hasPair(argv, "-mon", "chardev=qmp0,mode=control"));

        const auto append = findFlagValue(argv, "-append");
        EXPECT_TRUE(append.has_value());
        EXPECT_TRUE(append->find("console=ttyS0,115200") != std::string::npos);
        EXPECT_TRUE(append->find("panic=-1") != std::string::npos);
        EXPECT_TRUE(append->find("quiet") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_host_ip=10.0.2.2") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_host_port=54321") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_token=deadbeefcafebabe") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_net=nat") != std::string::npos);
    }

    // 2. Windows TCG fallback + networkingMode=None + debugConsole=true + custom kernelCommandLine
    {
        QemuLaunchSpec spec{};
        spec.windowsHost = true;
        spec.linuxHost = false;
        spec.forceTcg = true;
        spec.qemuExe = R"(C:\Portable\qemu.exe)";
        spec.initrdPath = R"(C:\Portable\initrd-portable.img)";
        spec.bridgePort = 49152;
        spec.bridgeToken = 0x1122334455667788ull;
        spec.qmpPort = 49153;
        spec.config.kernelPath = R"(C:\Portable\kernel)";
        spec.config.memoryBytes = 512ull * 1024 * 1024;
        spec.config.processors = 2;
        spec.config.networkingMode = PortableNetworkingMode::None;
        spec.config.debugConsole = true;
        spec.config.kernelCommandLine = "loglevel=7";

        const auto argv = BuildQemuArgv(spec);
        EXPECT_TRUE(!hasPair(argv, "-accel", "whpx"));
        EXPECT_TRUE(hasPair(argv, "-accel", "tcg,thread=multi"));
        EXPECT_TRUE(hasPair(argv, "-cpu", "qemu64"));
        EXPECT_TRUE(hasPair(argv, "-netdev", "user,id=net0,ipv6=off"));
        EXPECT_TRUE(!findFlagValue(argv, "-L").has_value());

        const auto append = findFlagValue(argv, "-append");
        EXPECT_TRUE(append.has_value());
        EXPECT_TRUE(append->find("loglevel=7") != std::string::npos);
        EXPECT_TRUE(append->find("quiet") == std::string::npos);
        EXPECT_TRUE(append->find("wsl_host_ip=10.0.2.2") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_host_port=49152") != std::string::npos);
        EXPECT_TRUE(append->find("wsl_net=none") != std::string::npos);
    }

    // 3. macOS host defaults (TCG multi-threaded, -cpu max)
    {
        QemuLaunchSpec spec{};
        spec.windowsHost = false;
        spec.linuxHost = false;
        spec.forceTcg = false;
        spec.qemuExe = "/opt/homebrew/bin/qemu-system-x86_64";
        spec.initrdPath = "/tmp/initrd-portable.img";
        spec.bridgePort = 40000;
        spec.bridgeToken = 1;
        spec.qmpPort = 40001;
        spec.config.kernelPath = "/tmp/kernel";

        const auto argv = BuildQemuArgv(spec);
        EXPECT_TRUE(!hasPair(argv, "-accel", "whpx"));
        EXPECT_TRUE(!hasPair(argv, "-accel", "kvm"));
        EXPECT_TRUE(hasPair(argv, "-accel", "tcg,thread=multi"));
        EXPECT_TRUE(hasPair(argv, "-cpu", "max"));

        spec.linuxHost = true;
        const auto linuxArgs = BuildQemuArgv(spec);
        EXPECT_EQ(findFlagValue(linuxArgs, "-accel"), std::optional<std::string>("kvm"));
        EXPECT_TRUE(hasPair(linuxArgs, "-accel", "tcg,thread=multi"));
        spec.forceTcg = true;
        const auto retry = BuildQemuArgv(spec);
        EXPECT_TRUE(!hasPair(retry, "-accel", "kvm"));
        EXPECT_TRUE(hasPair(retry, "-cpu", "qemu64"));
    }

    // 4. Windows command-line quoting rules
    {
        EXPECT_EQ(QuoteWindowsArg(""), std::string("\"\""));
        EXPECT_EQ(QuoteWindowsArg("-nodefaults"), std::string("-nodefaults"));
        EXPECT_EQ(QuoteWindowsArg("a\vb"), std::string("\"a\vb\""));
        EXPECT_EQ(QuoteWindowsArg("a\rb"), std::string("a\rb"));
        EXPECT_EQ(QuoteWindowsArg("C:\\Program Files\\QEMU\\"), std::string("\"C:\\Program Files\\QEMU\\\\\""));
        EXPECT_EQ(QuoteWindowsArg("a \"quoted\" arg"), std::string("\"a \\\"quoted\\\" arg\""));
    }
}

void TestSidecarRuntimeDiscovery()
{
    test::TempDir tmp("qemu_runtime");
    wsl::portable::PortablePaths paths;
    paths.exeDir = tmp.path / "QEMU bundle";
    paths.runtimeDir = tmp.path / "managed";
    const auto qemuDir = paths.exeDir / "qemu";
    std::filesystem::create_directories(qemuDir);
#if defined(_WIN32)
    constexpr auto binary = "qemu-system-x86_64.exe";
#else
    constexpr auto binary = "qemu-system-x86_64";
#endif
    std::ofstream(qemuDir / binary).put('x');
    std::ofstream(qemuDir / "bios-256k.bin").put('x');
    std::ofstream(qemuDir / "linuxboot_dma.bin").put('x');

    std::string exe = "stale", firmware = "stale", initrd = "stale";
    EXPECT_TRUE(!wsl::portable::vm::HasQemuRuntime(paths, exe, firmware, initrd));
    EXPECT_TRUE(exe.empty() && firmware.empty() && initrd.empty());
    std::ofstream(paths.exeDir / "initrd-portable.img").put('x');
    EXPECT_TRUE(wsl::portable::vm::HasQemuRuntime(paths, exe, firmware, initrd));
    EXPECT_TRUE(exe.find("QEMU bundle") != std::string::npos && exe.ends_with(binary));
    EXPECT_TRUE(firmware.find("QEMU bundle") != std::string::npos && firmware.ends_with("qemu"));
    EXPECT_TRUE(initrd.ends_with("initrd-portable.img"));
}

void TestQemuVmPreconditionChecks()
{
    using namespace wsl::portable;
    using namespace wsl::portable::vm;

    auto vm = CreateQemuPortableVm();
    EXPECT_TRUE(vm != nullptr);
    EXPECT_TRUE(!vm->IsRunning());

    // Missing kernel must fail cleanly with NotFound.
    VmConfig cfg{};
    cfg.kernelPath = "/nonexistent/path/wsl-portable-missing-kernel";
    cfg.portableInitrdPath = "/nonexistent/path/wsl-portable-missing-initrd";
    auto startRes = vm->Start(cfg);
    EXPECT_TRUE(!startRes.Ok());
    EXPECT_EQ(startRes.Error().code, ErrorCode::NotFound);

    // Shutdown when not started must be safe and idempotent.
    EXPECT_TRUE(vm->Shutdown(false).Ok());
    EXPECT_TRUE(vm->Shutdown(true).Ok());
}

} // namespace

int main()
{
#if defined(_WIN32)
    WSADATA wsa{};
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    test::RunTest("BridgeControlAndPort50000Fifo", TestBridgeControlAndPort50000Fifo);
    test::RunTest("ReverseConnectCorrelationOutOfOrder", TestReverseConnectCorrelationOutOfOrder);
    test::RunTest("ReverseConnectTimeoutAndCancellation", TestReverseConnectTimeoutAndCancellation);
    test::RunTest("SecondaryClientSocketOrder", TestSecondaryClientSocketOrder);
    test::RunTest("SecondaryClientSpliceAndHalfCloseFin", TestSecondaryClientSpliceAndHalfCloseFin);
    test::RunTest("Plan9DispatchAndBadTokenRejection", TestPlan9DispatchAndBadTokenRejection);
    test::RunTest("QmpJsonBuildersAndParser", TestQmpJsonBuildersAndParser);
    test::RunTest("QemuArgvBuilderAndQuoting", TestQemuArgvBuilderAndQuoting);
    test::RunTest("SidecarRuntimeDiscovery", TestSidecarRuntimeDiscovery);
    test::RunTest("QemuVmPreconditionChecks", TestQemuVmPreconditionChecks);

    return test::Summary();
}
