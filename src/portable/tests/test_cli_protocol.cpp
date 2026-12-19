// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "../cli/CliParser.h"
#include "../cli/DistroOps.h"
#include "../common/DistroStore.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"
#include "../common/WslProtocolTypes.h"
#include "../session/Channel.h"
#include "../session/ConsoleTerminal.h"
#include "../session/LocalhostRelay.h"
#include "../session/NtInterop.h"
#include "../session/SessionMux.h"
#include "../session/WslGuestSession.h"
#include "../third_party/nlohmann/json.hpp"
#include "../vm/QemuPortableVm.h"
#include "TestSupport.h"

#include <chrono>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

// ============================================================================
// In-Memory Bidirectional Pipe Transport for Deterministic Channel Tests
// ============================================================================

struct BytePipe
{
    std::mutex mu;
    std::condition_variable cv;
    std::deque<uint8_t> queue;
    bool closed = false;

    void Write(std::span<const uint8_t> data)
    {
        std::lock_guard<std::mutex> lock(mu);
        if (closed)
        {
            return;
        }
        queue.insert(queue.end(), data.begin(), data.end());
        cv.notify_all();
    }

    void Close()
    {
        std::lock_guard<std::mutex> lock(mu);
        closed = true;
        cv.notify_all();
    }

    wsl::portable::Result<size_t> ReadExact(std::span<uint8_t> buf, uint32_t timeoutMs)
    {
        std::unique_lock<std::mutex> lock(mu);
        size_t got = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (got < buf.size())
        {
            while (queue.empty() && !closed)
            {
                if (timeoutMs == wsl::portable::session::kInfiniteTimeout)
                {
                    cv.wait(lock);
                }
                else
                {
                    if (cv.wait_until(lock, deadline) == std::cv_status::timeout)
                    {
                        return wsl::portable::Result<size_t>::Fail(wsl::portable::ErrorCode::Timeout, "pipe timeout");
                    }
                }
            }
            if (queue.empty() && closed)
            {
                if (got == 0)
                {
                    return wsl::portable::Result<size_t>::Success(0);
                }
                return wsl::portable::Result<size_t>::Fail(wsl::portable::ErrorCode::ProtocolError, "mid-message EOF");
            }
            while (got < buf.size() && !queue.empty())
            {
                buf[got++] = queue.front();
                queue.pop_front();
            }
        }
        return wsl::portable::Result<size_t>::Success(got);
    }
};

class MemoryTransport final : public wsl::portable::session::IChannelTransport
{
public:
    MemoryTransport(std::shared_ptr<BytePipe> tx, std::shared_ptr<BytePipe> rx)
        : m_tx(std::move(tx)), m_rx(std::move(rx))
    {
    }

    ~MemoryTransport() override
    {
        Close();
    }

    wsl::portable::Result<void> SendAll(std::span<const uint8_t> data, uint32_t) override
    {
        if (!m_open)
        {
            return wsl::portable::Result<void>::Fail(wsl::portable::ErrorCode::NotRunning, "closed");
        }
        m_tx->Write(data);
        return wsl::portable::Result<void>::Success();
    }

    wsl::portable::Result<size_t> RecvExact(std::span<uint8_t> buf, uint32_t timeoutMs) override
    {
        if (!m_open)
        {
            return wsl::portable::Result<size_t>::Success(0);
        }
        return m_rx->ReadExact(buf, timeoutMs);
    }

    void Close() noexcept override
    {
        if (m_open)
        {
            m_open = false;
            m_tx->Close();
        }
    }

    bool IsOpen() const noexcept override
    {
        return m_open;
    }

private:
    std::shared_ptr<BytePipe> m_tx;
    std::shared_ptr<BytePipe> m_rx;
    bool m_open = true;
};

std::pair<wsl::portable::session::Channel, wsl::portable::session::Channel> MakeChannelPair(
    std::string aName,
    std::string bName)
{
    auto aToB = std::make_shared<BytePipe>();
    auto bToA = std::make_shared<BytePipe>();
    wsl::portable::session::Channel a(std::make_unique<MemoryTransport>(aToB, bToA), std::move(aName));
    wsl::portable::session::Channel b(std::make_unique<MemoryTransport>(bToA, aToB), std::move(bName));
    return {std::move(a), std::move(b)};
}

// ============================================================================
// 1. CliParser Tests
// ============================================================================

void TestCliParser()
{
    using namespace wsl::portable;
    using namespace wsl::portable::cli;

    // Default interactive login shell (no args)
    {
        auto r = ParseCliArguments({});
        EXPECT_TRUE(r.Ok());
        EXPECT_EQ(r.Value().command, CliCommand::Run);
        EXPECT_TRUE(r.Value().commandArgs.empty());
        LaunchOptions lo{};
        ApplyCliToLaunchOptions(r.Value(), lo);
        EXPECT_TRUE(!lo.filename.has_value());
        EXPECT_TRUE(lo.arguments.empty());
        EXPECT_TRUE(lo.isLoginShell);
    }

    // Run with -d, -u, --cd, and positional Linux command carrying its own flags (-la --color=auto)
    {
        auto r = ParseCliArguments({"-d", "Alpine", "-u", "alice", "--cd", "/tmp", "ls", "-la", "--color=auto"});
        EXPECT_TRUE(r.Ok());
        EXPECT_EQ(r.Value().command, CliCommand::Run);
        EXPECT_EQ(r.Value().distroName, std::optional<std::string>("Alpine"));
        EXPECT_EQ(r.Value().user, std::optional<std::string>("alice"));
        EXPECT_EQ(r.Value().workingDirectory, std::optional<std::string>("/tmp"));
        EXPECT_TRUE(!r.Value().execDirect);
        EXPECT_EQ(r.Value().commandArgs.size(), size_t(3));
        EXPECT_EQ(r.Value().commandArgs[0], std::string("ls"));
        EXPECT_EQ(r.Value().commandArgs[1], std::string("-la"));
        EXPECT_EQ(r.Value().commandArgs[2], std::string("--color=auto"));

        LaunchOptions lo{};
        ApplyCliToLaunchOptions(r.Value(), lo);
        EXPECT_TRUE(!lo.filename.has_value());
        EXPECT_EQ(lo.arguments.size(), size_t(2));
        EXPECT_EQ(lo.arguments[0], std::string("-c"));
        EXPECT_EQ(lo.arguments[1], std::string("ls -la --color=auto"));
    }

    // -e / --exec direct execution (no shell wrapper)
    {
        auto r = ParseCliArguments({"--distribution", "Alpine", "-e", "/bin/sh", "-c", "echo hi"});
        EXPECT_TRUE(r.Ok());
        EXPECT_TRUE(r.Value().execDirect);
        LaunchOptions lo{};
        ApplyCliToLaunchOptions(r.Value(), lo);
        EXPECT_EQ(lo.filename, std::optional<std::string>("/bin/sh"));
        EXPECT_EQ(lo.arguments.size(), size_t(3));
        EXPECT_EQ(lo.arguments[0], std::string("/bin/sh"));
        EXPECT_EQ(lo.arguments[2], std::string("echo hi"));
        EXPECT_TRUE(!lo.isLoginShell);
    }

    // -- stop-parsing preserves flags starting with '-'
    {
        auto r = ParseCliArguments({"~", "--", "-d", "not-a-distro"});
        EXPECT_TRUE(r.Ok());
        EXPECT_EQ(r.Value().workingDirectory, std::optional<std::string>("~"));
        EXPECT_EQ(r.Value().commandArgs.size(), size_t(2));
        EXPECT_EQ(r.Value().commandArgs[0], std::string("-d"));
        EXPECT_EQ(r.Value().commandArgs[1], std::string("not-a-distro"));
    }

    // -v standalone => Version; -l -v => List verbose; --list --data-dir works after --list!
    {
        auto v = ParseCliArguments({"-v"});
        EXPECT_TRUE(v.Ok());
        EXPECT_EQ(v.Value().command, CliCommand::Version);

        auto lv = ParseCliArguments({"--list", "-v", "--data-dir", "/tmp/data"});
        EXPECT_TRUE(lv.Ok());
        EXPECT_EQ(lv.Value().command, CliCommand::List);
        EXPECT_TRUE(lv.Value().list.verbose);
        EXPECT_EQ(lv.Value().dataDir, std::optional<std::filesystem::path>("/tmp/data"));

        auto lr = ParseCliArguments({"-l", "-q", "--running"});
        EXPECT_TRUE(lr.Ok());
        EXPECT_TRUE(lr.Value().list.quiet);
        EXPECT_TRUE(lr.Value().list.running);

        auto lo = ParseCliArguments({"--list", "--online"});
        EXPECT_TRUE(lo.Ok());
        EXPECT_TRUE(lo.Value().list.online);
    }

    // --extract-only + global portable flags (including --backend auto|user|hcs)
    {
        auto r = ParseCliArguments({"--extract-only", "--data-dir=/opt/wsl", "--backend", "user", "--no-elevate", "--debug-console", "--force"});
        EXPECT_TRUE(r.Ok());
        EXPECT_EQ(r.Value().command, CliCommand::ExtractOnly);
        EXPECT_EQ(r.Value().dataDir, std::optional<std::filesystem::path>("/opt/wsl"));
        EXPECT_EQ(r.Value().backend, std::optional<VmBackendMode>(VmBackendMode::User));
        EXPECT_TRUE(r.Value().noElevate);
        EXPECT_TRUE(r.Value().debugConsole);
        EXPECT_TRUE(r.Value().force);

        auto rEq = ParseCliArguments({"--backend=hcs", "uname", "-a"});
        EXPECT_TRUE(rEq.Ok());
        EXPECT_EQ(rEq.Value().command, CliCommand::Run);
        EXPECT_EQ(rEq.Value().backend, std::optional<VmBackendMode>(VmBackendMode::Hcs));
        EXPECT_EQ(rEq.Value().commandArgs.size(), size_t(2));

        EXPECT_TRUE(!ParseCliArguments({"--backend"}).Ok());
        EXPECT_TRUE(!ParseCliArguments({"--backend", "bogus"}).Ok());
        EXPECT_TRUE(!ParseCliArguments({"--backend=bogus"}).Ok());
    }

    // Management commands: --set-default, --unregister, --import, --import-in-place, --export, --shutdown, -t, --status
    {
        auto sd = ParseCliArguments({"-s", "Debian"});
        EXPECT_TRUE(sd.Ok());
        EXPECT_EQ(sd.Value().command, CliCommand::SetDefault);
        EXPECT_EQ(sd.Value().targetDistro, std::string("Debian"));

        auto ur = ParseCliArguments({"--unregister", "Debian"});
        EXPECT_TRUE(ur.Ok());
        EXPECT_EQ(ur.Value().command, CliCommand::Unregister);
        EXPECT_EQ(ur.Value().targetDistro, std::string("Debian"));

        auto imp = ParseCliArguments({"--import", "MyDistro", "/tmp/install", "/tmp/disk.vhdx", "--vhd", "--version", "2"});
        EXPECT_TRUE(imp.Ok());
        EXPECT_EQ(imp.Value().command, CliCommand::Import);
        EXPECT_EQ(imp.Value().importArgs.distroName, std::string("MyDistro"));
        EXPECT_TRUE(imp.Value().importArgs.isVhd);
        EXPECT_EQ(imp.Value().importArgs.version, 2u);

        auto iip = ParseCliArguments({"--import-in-place", "InPlace", "/tmp/ext4.vhdx"});
        EXPECT_TRUE(iip.Ok());
        EXPECT_EQ(iip.Value().command, CliCommand::ImportInPlace);
        EXPECT_EQ(iip.Value().targetDistro, std::string("InPlace"));
        EXPECT_EQ(iip.Value().importInPlacePath, std::filesystem::path("/tmp/ext4.vhdx"));

        auto exp = ParseCliArguments({"--export", "Alpine", "/tmp/out.vhdx", "--vhd"});
        EXPECT_TRUE(exp.Ok());
        EXPECT_EQ(exp.Value().command, CliCommand::Export);
        EXPECT_EQ(exp.Value().exportArgs.distroName, std::string("Alpine"));
        EXPECT_TRUE(exp.Value().exportArgs.isVhd);

        auto sh = ParseCliArguments({"--shutdown"});
        EXPECT_TRUE(sh.Ok());
        EXPECT_EQ(sh.Value().command, CliCommand::Shutdown);

        auto tm = ParseCliArguments({"-t", "Alpine"});
        EXPECT_TRUE(tm.Ok());
        EXPECT_EQ(tm.Value().command, CliCommand::Terminate);
        EXPECT_EQ(tm.Value().targetDistro, std::string("Alpine"));

        auto st = ParseCliArguments({"--status"});
        EXPECT_TRUE(st.Ok());
        EXPECT_EQ(st.Value().command, CliCommand::Status);
    }

    // Global flags may interrupt a subcommand, but each subcommand owns its aliases.
    {
        auto install = ParseCliArguments({"wsl-portable.exe", "--install", "Old", "--backend=QeMu", "-d", "New", "-n"}, true);
        EXPECT_TRUE(install.Ok());
        EXPECT_EQ(install.Value().targetDistro, "New");
        EXPECT_TRUE(install.Value().installNoLaunch);
        EXPECT_EQ(install.Value().backend, VmBackendMode::User);

        auto exp = ParseCliArguments({"--export", "--format", "VhDx", "Demo", "--data-dir", "data", "out", "--force"});
        EXPECT_TRUE(exp.Ok());
        EXPECT_EQ(exp.Value().exportArgs.format, "vhdx");
        EXPECT_TRUE(exp.Value().exportArgs.isVhd && exp.Value().force);
        EXPECT_EQ(exp.Value().exportArgs.filePath, std::filesystem::path("out"));
        EXPECT_EQ(exp.Value().dataDir, std::filesystem::path("data"));
    }

    // Report the first invalid option even when a command is also missing operands.
    EXPECT_EQ(ParseCliArguments({"--import-in-place", "--vhd"}).Error().message,
              "Unknown option '--vhd' for --import-in-place.");
    EXPECT_EQ(ParseCliArguments({"--status", "-s"}).Error().message,
              "Conflicting command options specified. Run 'wsl-portable.exe --help' for usage.");
    EXPECT_EQ(ParseCliArguments({"--backend=BAD"}).Error().message,
              "Invalid '--backend=' value 'BAD' (expected auto, user, or hcs).");

    // Invalid invocations rejected cleanly
    EXPECT_TRUE(!ParseCliArguments({"-d"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--unknown-flag"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--list", "-q", "-v"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--list", "--all", "--running"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--list", "--verbose", "--online"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--import", "OnlyTwo", "/dir"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--import", "Name", "/dir", "/f.vhdx", "--vhd", "--version", "1"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"--import-in-place", "Name", "--bogus", "/f.vhdx"}).Ok());
    EXPECT_TRUE(!ParseCliArguments({"-e"}).Ok());

    // Help & Version strings non-empty
    EXPECT_TRUE(FormatHelpText().find("--extract-only") != std::string::npos);
    EXPECT_TRUE(FormatHelpText().find("--backend") != std::string::npos);
    EXPECT_TRUE(FormatVersionText("6.6.87-WSL2", "qemu-whpx").find("6.6.87-WSL2") != std::string::npos);
    EXPECT_TRUE(FormatVersionText("6.6.87-WSL2", "qemu-whpx").find("qemu-whpx") != std::string::npos);
}

// ============================================================================
// 2. Channel Framing Tests (Non-Tx, Tx, Stale Skip, Raw, MaxSize, Exit Echo)
// ============================================================================

void TestChannelFraming()
{
    using namespace wsl::portable;
    using namespace wsl::portable::proto;
    using namespace wsl::portable::session;

    // Non-transaction 1-based monotonic TransactionId & Step=0
    {
        auto [host, guest] = MakeChannelPair("host", "guest");

        LX_INIT_PROCESS_EXIT_STATUS m1{};
        m1.ExitCode = 0;
        EXPECT_TRUE(guest.SendStruct(m1, 2000).Ok());
        EXPECT_EQ(guest.SentNonTxCount(), 1u);

        LX_INIT_PROCESS_EXIT_STATUS m2{};
        m2.ExitCode = (42 << 8);
        EXPECT_TRUE(guest.SendStruct(m2, 2000).Ok());
        EXPECT_EQ(guest.SentNonTxCount(), 2u);

        std::vector<uint8_t> rx1, rx2;
        EXPECT_TRUE(host.ReceiveMessage(rx1, 2000).Ok());
        EXPECT_EQ(host.ReceivedNonTxCount(), 1u);
        MessageReader r1(rx1);
        EXPECT_EQ(r1.Header()->TransactionId, 1u);
        EXPECT_EQ(r1.Header()->TransactionStep, 0u);
        EXPECT_EQ(r1.As<LX_INIT_PROCESS_EXIT_STATUS>()->ExitCode, 0);

        EXPECT_TRUE(host.ReceiveMessage(rx2, 2000).Ok());
        EXPECT_EQ(host.ReceivedNonTxCount(), 2u);
        MessageReader r2(rx2);
        EXPECT_EQ(r2.Header()->TransactionId, 2u);
        EXPECT_EQ(r2.Header()->TransactionStep, 0u);
        EXPECT_EQ(r2.As<LX_INIT_PROCESS_EXIT_STATUS>()->ExitCode, 42 << 8);

        // Mandatory ExitStatus echo ACK back from host -> guest (host's 1-based send #1)
        EXPECT_TRUE(host.SendMessage(rx2, 2000).Ok());
        std::vector<uint8_t> ackBuf;
        EXPECT_TRUE(guest.ReceiveMessage(ackBuf, 2000).Ok());
        MessageReader ackReader(ackBuf);
        EXPECT_EQ(ackReader.Header()->TransactionId, 1u);
        EXPECT_EQ(ackReader.Header()->TransactionStep, 0u);
        EXPECT_EQ(ackReader.As<LX_INIT_PROCESS_EXIT_STATUS>()->ExitCode, 42 << 8);
    }

    // Sequence mismatch rejection vs IgnoreSequenceNumbers()
    {
        auto [host, guest] = MakeChannelPair("host", "guest");
        // Send raw packet with bogus TransactionId=99, Step=0 -> must fail strict receive!
        LX_INIT_WINDOW_SIZE_CHANGED bad{};
        bad.Header.MessageType = LxInitMessageWindowSizeChanged;
        bad.Header.MessageSize = sizeof(bad);
        bad.Header.TransactionId = 99;
        bad.Header.TransactionStep = 0;
        bad.Rows = 30;
        bad.Columns = 120;
        EXPECT_TRUE(guest.SendRaw(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&bad), sizeof(bad)), 2000).Ok());

        std::vector<uint8_t> rx;
        auto res = host.ReceiveMessage(rx, 2000);
        EXPECT_TRUE(!res.Ok());
        EXPECT_EQ(res.Error().code, ErrorCode::ProtocolError);

        // With IgnoreSequenceNumbers() enabled (TerminalControl socket [3]), arbitrary seq succeeds!
        host.IgnoreSequenceNumbers(true);
        EXPECT_TRUE(guest.SendRaw(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&bad), sizeof(bad)), 2000).Ok());
        EXPECT_TRUE(host.ReceiveMessage(rx, 2000).Ok());
        EXPECT_EQ(MessageReader(rx).As<LX_INIT_WINDOW_SIZE_CHANGED>()->Columns, 120u);
    }

    // Transaction mode: 0-based TransactionId, Step=1 -> Step=2, AND skipping stale Step=0 packets!
    {
        auto [host, guest] = MakeChannelPair("host", "guest");

        std::thread responder([&]() {
            // Inject a stale non-tx message (Step=0) BEFORE the real reply to verify skipping!
            LX_INIT_CREATE_SESSION reqCheck{};
            (void)reqCheck;
            std::vector<uint8_t> reqBuf;
            auto tx = guest.ReceiveTransaction(2000);
            auto rx = tx.ReceiveOrClosed(reqBuf);
            if (!rx.Ok() || !rx.Value())
            {
                return;
            }
            // Send stale non-tx packet first
            LX_INIT_PROCESS_EXIT_STATUS stale{};
            stale.ExitCode = 7;
            (void)guest.SendStruct(stale, 2000);

            // Now send proper transaction reply (Step=2, same Id=0)
            LX_INIT_CREATE_SESSION_RESPONSE resp{};
            resp.Port = 54321;
            (void)tx.SendStruct(resp);
        });

        LX_INIT_CREATE_SESSION req{};
        req.ConsoleId = kNoConsole;
        std::vector<uint8_t> replyBuf;
        auto txRes = host.TransactionStruct(req, replyBuf, 2000);
        responder.join();

        EXPECT_TRUE(txRes.Ok());
        EXPECT_EQ(host.NextTransactionId(), 1u); // Allocated 0, next is 1
        MessageReader r(replyBuf);
        EXPECT_TRUE(r.HasValidHeader());
        EXPECT_EQ(r.Header()->TransactionId, 0u);
        EXPECT_EQ(r.Header()->TransactionStep, static_cast<uint32_t>(TRANSACTION_STEP::FIRST_REPLY));
        const auto* sessResp = r.As<LX_INIT_CREATE_SESSION_RESPONSE>();
        EXPECT_TRUE(sessResp != nullptr);
        EXPECT_EQ(sessResp->Port, 54321u);
    }

    // Oversized (> kMaxMessageSize) header rejected cleanly without OOM
    {
        auto aToB = std::make_shared<BytePipe>();
        auto bToA = std::make_shared<BytePipe>();
        Channel receiver(std::make_unique<MemoryTransport>(bToA, aToB), "rx");

        MESSAGE_HEADER huge{};
        huge.MessageType = LxInitMessageExitStatus;
        huge.MessageSize = kMaxMessageSize + 1;
        huge.TransactionId = 1;
        huge.TransactionStep = 0;
        aToB->Write(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&huge), sizeof(huge)));

        std::vector<uint8_t> out;
        auto rx = receiver.ReceiveMessage(out, 2000);
        EXPECT_TRUE(!rx.Ok());
        EXPECT_EQ(rx.Error().code, ErrorCode::ProtocolError);
    }
}

// ============================================================================
// 3. LocalhostRelay AF Translation & Wire Parsing Tests
// ============================================================================

void TestLocalhostRelayCodecs()
{
    using namespace wsl::portable::proto;
    using namespace wsl::portable::session;

    // Linux AF <-> Windows AF
    EXPECT_EQ(LinuxAfToWindowsAf(kLinuxAfInet), std::optional<uint16_t>(kWindowsAfInet));
    EXPECT_EQ(LinuxAfToWindowsAf(kLinuxAfInet6), std::optional<uint16_t>(kWindowsAfInet6));
    EXPECT_TRUE(!LinuxAfToWindowsAf(23).has_value()); // 23 is Windows AF_INET6, NOT valid Linux AF!
    EXPECT_EQ(WindowsAfToLinuxAf(kWindowsAfInet), std::optional<uint16_t>(kLinuxAfInet));
    EXPECT_EQ(WindowsAfToLinuxAf(kWindowsAfInet6), std::optional<uint16_t>(kLinuxAfInet6));
    EXPECT_TRUE(!WindowsAfToLinuxAf(10).has_value());

    // Localhost/ANY address classification
    {
        uint32_t v4Any[4] = {0, 0, 0, 0};
        uint32_t v4Loop[4] = {0, 0, 0, 0};
        const uint8_t loopBytes[4] = {127, 0, 0, 1};
        std::memcpy(&v4Loop[0], loopBytes, 4);

        uint32_t v4Lan[4] = {0, 0, 0, 0};
        const uint8_t lanBytes[4] = {192, 168, 1, 10};
        std::memcpy(&v4Lan[0], lanBytes, 4);

        EXPECT_TRUE(IsLocalhostOrAnyAddress(kLinuxAfInet, v4Any));
        EXPECT_TRUE(IsLocalhostOrAnyAddress(kLinuxAfInet, v4Loop));
        EXPECT_TRUE(!IsLocalhostOrAnyAddress(kLinuxAfInet, v4Lan));

        uint32_t v6Any[4] = {0, 0, 0, 0};
        uint8_t v6LoopBytes[16]{};
        v6LoopBytes[15] = 1;
        uint32_t v6Loop[4]{};
        std::memcpy(v6Loop, v6LoopBytes, 16);

        uint8_t v6OtherBytes[16]{};
        v6OtherBytes[15] = 2;
        uint32_t v6Other[4]{};
        std::memcpy(v6Other, v6OtherBytes, 16);

        EXPECT_TRUE(IsLocalhostOrAnyAddress(kLinuxAfInet6, v6Any));
        EXPECT_TRUE(IsLocalhostOrAnyAddress(kLinuxAfInet6, v6Loop));
        EXPECT_TRUE(!IsLocalhostOrAnyAddress(kLinuxAfInet6, v6Other));
    }

    // Parse LX_GNS_PORT_LISTENER_RELAY (Start=59, Stop=60)
    {
        LX_GNS_PORT_LISTENER_RELAY msg{};
        msg.Header.MessageType = LxGnsMessagePortListenerRelayStart;
        msg.Header.MessageSize = sizeof(msg);
        msg.Family = kLinuxAfInet6;
        msg.Port = 8080;
        uint8_t v6Loop[16]{};
        v6Loop[15] = 1;
        std::memcpy(msg.Address, v6Loop, 16);

        const auto parsed = ParseLocalhostRelayMessage(
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&msg), sizeof(msg)));
        EXPECT_TRUE(parsed.has_value());
        EXPECT_EQ(parsed->kind, ParsedLocalhostRelayOp::Kind::Start);
        EXPECT_EQ(parsed->linuxFamily, kLinuxAfInet6);
        EXPECT_EQ(parsed->port, static_cast<uint16_t>(8080));
        EXPECT_TRUE(parsed->bindsLocalhost);
    }

    // BuildStartSocketRelayMessage exact 32-byte raw wire layout
    {
        const auto raw = BuildStartSocketRelayMessage(kLinuxAfInet6, 3000, 0x20000);
        EXPECT_EQ(raw.size(), sizeof(LX_INIT_START_SOCKET_RELAY));
        MessageReader r(raw);
        EXPECT_TRUE(r.HasValidHeader());
        const auto* msg = r.As<LX_INIT_START_SOCKET_RELAY>();
        EXPECT_TRUE(msg != nullptr);
        EXPECT_EQ(msg->Header.MessageType, LxInitMessageStartSocketRelay);
        EXPECT_EQ(msg->Header.TransactionId, 0u);
        EXPECT_EQ(msg->Header.TransactionStep, 0u);
        EXPECT_EQ(msg->Family, kLinuxAfInet6);
        EXPECT_EQ(msg->Port, static_cast<uint16_t>(3000));
        EXPECT_EQ(msg->BufferSize, uint64_t(0x20000));
    }
}

// ============================================================================
// 4. NtInterop Parsing & Command-Line Quoting Tests
// ============================================================================

void TestNtInteropParsing()
{
    using namespace wsl::portable::proto;
    using namespace wsl::portable::session;

    // Build exact binfmt.cpp layout with Common-relative offsets starting at byte 20 + 25 = 45
    constexpr size_t kCommonOff = offsetof(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common);
    constexpr size_t kBufOff = offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer);
    std::vector<uint8_t> buf(kCommonOff + kBufOff, 0);

    auto appendNul = [&](std::string_view s) -> uint32_t {
        const uint32_t rel = static_cast<uint32_t>(buf.size() - kCommonOff);
        buf.insert(buf.end(), s.begin(), s.end());
        buf.push_back(0);
        return rel;
    };

    const uint32_t fnOff = appendNul(R"(C:\Windows\System32\cmd.exe)");
    const uint32_t cwdOff = appendNul(R"(C:\Users\alice)");
    const uint32_t cmdOff = appendNul("cmd.exe");
    appendNul("/c");
    appendNul("echo hello world");
    const uint32_t envOff = appendNul("FOO=bar");
    appendNul("UNSET_ME=");
    buf.push_back(0); // Double-NUL terminator for environment block

    auto* msg = reinterpret_cast<LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(buf.data());
    msg->Header.MessageType = LxInitMessageCreateProcessUtilityVm;
    msg->Header.MessageSize = static_cast<uint32_t>(buf.size());
    msg->Port = 51234;
    msg->Common.FilenameOffset = fnOff;
    msg->Common.CurrentWorkingDirectoryOffset = cwdOff;
    msg->Common.CommandLineOffset = cmdOff;
    msg->Common.CommandLineCount = 3;
    msg->Common.EnvironmentOffset = envOff;
    msg->Common.Rows = 40;
    msg->Common.Columns = 100;
    msg->Common.CreatePseudoconsole = true;

    const auto parsed = ParseCreateNtProcessMessage(buf);
    EXPECT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->port, 51234u);
    EXPECT_EQ(parsed->filename, std::string(R"(C:\Windows\System32\cmd.exe)"));
    EXPECT_EQ(parsed->cwd, std::string(R"(C:\Users\alice)"));
    EXPECT_EQ(parsed->args.size(), size_t(3));
    EXPECT_EQ(parsed->args[2], std::string("echo hello world"));
    EXPECT_EQ(parsed->envOverrides.size(), size_t(2));
    EXPECT_EQ(parsed->envOverrides[0].first, std::string("FOO"));
    EXPECT_EQ(parsed->envOverrides[0].second, std::string("bar"));
    EXPECT_EQ(parsed->envOverrides[1].first, std::string("UNSET_ME"));
    EXPECT_EQ(parsed->envOverrides[1].second, std::string(""));
    EXPECT_EQ(parsed->rows, static_cast<uint16_t>(40));
    EXPECT_EQ(parsed->columns, static_cast<uint16_t>(100));
    EXPECT_TRUE(parsed->createPseudoconsole);

    // Windows CreateProcessW CRT quoting rules
    EXPECT_EQ(
        FormatWindowsCommandLine({"cmd.exe", "/c", "hello world", "", R"(a"b)", R"(C:\dir with space\)"}),
        std::string(R"(cmd.exe /c "hello world" "" "a\"b" "C:\dir with space\\")"));
    // Interop quotes carriage returns, but passes vertical tabs through.
    EXPECT_EQ(FormatWindowsCommandLine({"a\rb", "c\vd"}), std::string("\"a\rb\" c\vd"));
}

// ============================================================================
// 5. SessionMux IPC Frame & Payload Codec Tests
// ============================================================================

void TestSessionMuxCodec()
{
    using namespace wsl::portable;
    using namespace wsl::portable::session;

    // Pong round-trip (including active backendName)
    {
        MuxPongInfo pong{};
        pong.hostPid = 4242;
        pong.vmId = GenerateRandomGuid();
        pong.guestKernelVersion = "6.6.87.2-microsoft-standard-WSL2";
        pong.backendName = "qemu-whpx";

        const auto frame = EncodeMuxFrame(MuxMessageType::Pong, EncodePong(pong));
        const auto decFrame = DecodeMuxFrame(frame);
        EXPECT_TRUE(decFrame.Ok());
        EXPECT_EQ(decFrame.Value().type, MuxMessageType::Pong);

        const auto decPong = DecodePong(decFrame.Value().payload);
        EXPECT_TRUE(decPong.Ok());
        EXPECT_EQ(decPong.Value().hostPid, 4242u);
        EXPECT_EQ(decPong.Value().vmId, pong.vmId);
        EXPECT_EQ(decPong.Value().guestKernelVersion, pong.guestKernelVersion);
        EXPECT_EQ(decPong.Value().backendName, std::string("qemu-whpx"));
    }

    // LaunchSessionRequest & LaunchSessionResponse round-trip
    {
        LaunchOptions opts{};
        opts.distroName = "Alpine";
        opts.user = "root";
        opts.workingDirectory = "/mnt/c/Users/dev";
        opts.filename = "/bin/sh";
        opts.arguments = {"/bin/sh", "-c", "uname -a"};
        opts.extraEnvironment = {"FOO=1"};
        opts.ntPath = R"(C:\Windows\System32)";
        opts.ntEnvironment = {"BAR=2"};
        opts.isLoginShell = false;
        opts.columns = 132;
        opts.rows = 43;

        const auto reqFrame = EncodeMuxFrame(MuxMessageType::LaunchSessionRequest, EncodeLaunchRequest(opts));
        const auto decReqFrame = DecodeMuxFrame(reqFrame);
        EXPECT_TRUE(decReqFrame.Ok());
        const auto decOpts = DecodeLaunchRequest(decReqFrame.Value().payload);
        EXPECT_TRUE(decOpts.Ok());
        EXPECT_EQ(decOpts.Value().distroName, opts.distroName);
        EXPECT_EQ(decOpts.Value().user, opts.user);
        EXPECT_EQ(decOpts.Value().workingDirectory, opts.workingDirectory);
        EXPECT_EQ(decOpts.Value().filename, opts.filename);
        EXPECT_EQ(decOpts.Value().arguments, opts.arguments);
        EXPECT_EQ(decOpts.Value().columns, static_cast<uint16_t>(132));
        EXPECT_EQ(decOpts.Value().rows, static_cast<uint16_t>(43));
        EXPECT_TRUE(!decOpts.Value().isLoginShell);

        MuxLaunchResponse resp{};
        resp.ok = true;
        resp.vmId = GenerateRandomGuid();
        resp.instanceId = GenerateRandomGuid();
        resp.processPort = 60001;
        resp.distroName = "Alpine";
        resp.transportMode = "tcp-bridge";
        resp.bridgePort = 54321;
        resp.bridgeToken = 0x1122334455667788ull;
        const auto respFrame = EncodeMuxFrame(MuxMessageType::LaunchSessionResponse, EncodeLaunchResponse(resp));
        const auto decRespFrame = DecodeMuxFrame(respFrame);
        EXPECT_TRUE(decRespFrame.Ok());
        const auto decResp = DecodeLaunchResponse(decRespFrame.Value().payload);
        EXPECT_TRUE(decResp.Ok());
        EXPECT_TRUE(decResp.Value().ok);
        EXPECT_EQ(decResp.Value().vmId, resp.vmId);
        EXPECT_EQ(decResp.Value().instanceId, resp.instanceId);
        EXPECT_EQ(decResp.Value().processPort, 60001u);
        EXPECT_EQ(decResp.Value().distroName, std::string("Alpine"));
        EXPECT_EQ(decResp.Value().transportMode, std::string("tcp-bridge"));
        EXPECT_EQ(decResp.Value().bridgePort, static_cast<uint16_t>(54321));
        EXPECT_EQ(decResp.Value().bridgeToken, 0x1122334455667788ull);
    }

    // ListRunningResponse, Terminate, Shutdown, Status round-trips
    {
        RunningDistroInfo info{};
        info.name = "Alpine";
        info.guid = GenerateRandomGuid();
        info.scsiLun = 0;
        info.defaultUid = 1000;
        info.isRunning = true;
        const auto listDec = DecodeListRunningResponse(EncodeListRunningResponse({info}));
        EXPECT_TRUE(listDec.Ok());
        EXPECT_EQ(listDec.Value().size(), size_t(1));
        EXPECT_EQ(listDec.Value()[0].name, std::string("Alpine"));
        EXPECT_EQ(listDec.Value()[0].defaultUid, 1000u);

        const auto termDec = DecodeTerminateRequest(EncodeTerminateRequest("Alpine", true));
        EXPECT_TRUE(termDec.Ok());
        EXPECT_EQ(termDec.Value().distroName, std::string("Alpine"));
        EXPECT_TRUE(termDec.Value().force);

        const auto shutDec = DecodeShutdownRequest(EncodeShutdownRequest(true));
        EXPECT_TRUE(shutDec.Ok());
        EXPECT_TRUE(shutDec.Value());

        MuxStatusResponse st{false, ErrorCode::NotFound, "no such distro"};
        const auto stDec = DecodeStatusResponse(EncodeStatusResponse(st));
        EXPECT_TRUE(stDec.Ok());
        EXPECT_TRUE(!stDec.Value().ok);
        EXPECT_EQ(stDec.Value().errorCode, ErrorCode::NotFound);
        EXPECT_EQ(stDec.Value().errorMessage, std::string("no such distro"));
    }

    // Bad magic / version / truncated / oversized frame rejection
    {
        auto bad = EncodeMuxFrame(MuxMessageType::Ping, "{}");
        bad[0] ^= 0xFF;
        EXPECT_TRUE(!DecodeMuxFrame(bad).Ok());

        auto badVer = EncodeMuxFrame(MuxMessageType::Ping, "{}");
        badVer[4] = 99;
        EXPECT_TRUE(!DecodeMuxFrame(badVer).Ok());

        auto trunc = EncodeMuxFrame(MuxMessageType::Ping, "{\"abc\":1}");
        trunc.pop_back();
        EXPECT_TRUE(!DecodeMuxFrame(trunc).Ok());
    }
}

// ============================================================================
// 6. Terminal WaitStatus, Path Translation, GNS JSON & DistroOps Tests
// ============================================================================

void TestSessionHelpersAndDistroOps()
{
    using namespace wsl::portable;
    using namespace wsl::portable::cli;
    using namespace wsl::portable::session;

    // A detached interop request may try to connect after the console session is gone.
    TerminalSessionOptions terminal{};
    {
        WslGuestSession guest(vm::CreateQemuPortableVm(), {}, {}, nullptr, false);
        terminal.connectHvSocket = guest.MakeSocketConnector();
        EXPECT_EQ(guest.ConnectHvSocket(60001).Error().code, ErrorCode::NotRunning);
    }
    EXPECT_EQ(terminal.connectHvSocket(60001).Error().code, ErrorCode::NotRunning);

    // DecodeLinuxWaitStatus (guest init.cpp:2144-2155 already unpacks WIFEXITED -> WEXITSTATUS)
    EXPECT_EQ(DecodeLinuxWaitStatus(0), 0);
    EXPECT_EQ(DecodeLinuxWaitStatus(1), 1);
    EXPECT_EQ(DecodeLinuxWaitStatus(42), 42);
    EXPECT_EQ(DecodeLinuxWaitStatus(127), 127);
    EXPECT_EQ(DecodeLinuxWaitStatus(128), 128);
    EXPECT_EQ(DecodeLinuxWaitStatus(255), 255);

    // TranslateWindowsPathToWslPath
    EXPECT_EQ(TranslateWindowsPathToWslPath(R"(C:\Users\Alice\proj)"), std::string("/mnt/c/Users/Alice/proj"));
    EXPECT_EQ(TranslateWindowsPathToWslPath(R"(\\?\D:\Work\Repo\)"), std::string("/mnt/d/Work/Repo"));
    EXPECT_EQ(TranslateWindowsPathToWslPath("C:\\"), std::string("/mnt/c"));
    EXPECT_EQ(TranslateWindowsPathToWslPath("/etc/alpine-release"), std::string("/etc/alpine-release"));
    EXPECT_EQ(TranslateWindowsPathToWslPath("~"), std::string("~"));

    // GNS JSON builders (exact field names & Windows AF_INET = 2)
    {
        NetworkConfig net{};
        net.mode = PortableNetworkingMode::Nat;
        net.interfaceGuid = *proto::Guid::FromString("{11111111-2222-3333-4444-555555555555}");
        net.ipAddress = "172.28.160.2";
        net.prefixLength = 20;
        net.gatewayAddress = "172.28.160.1";
        net.macAddress = "00-15-5D-AA-BB-CC";
        net.dnsServers = {"172.28.160.1", "1.1.1.1"};
        net.dnsSuffix = "localdomain";

        const auto ifaceJson = nlohmann::json::parse(BuildGnsInterfaceConfigJson(net));
        EXPECT_EQ(ifaceJson["ID"].get<std::string>(), std::string("{11111111-2222-3333-4444-555555555555}"));
        EXPECT_EQ(ifaceJson["IPAddress"].get<std::string>(), std::string("172.28.160.2"));
        EXPECT_EQ(ifaceJson["PrefixLength"].get<int>(), 20);
        EXPECT_EQ(ifaceJson["PortFriendlyName"].get<std::string>(), std::string("eth0"));

        const auto routeJson = nlohmann::json::parse(BuildGnsDefaultRouteJson(net));
        EXPECT_EQ(routeJson["RequestType"].get<std::string>(), std::string("Add"));
        EXPECT_EQ(routeJson["ResourceType"].get<std::string>(), std::string("Route"));
        EXPECT_EQ(routeJson["Settings"]["Family"].get<int>(), 2);
        EXPECT_EQ(routeJson["Settings"]["NextHop"].get<std::string>(), std::string("172.28.160.1"));

        const auto dnsJson = nlohmann::json::parse(BuildGnsDnsUpdateJson(net));
        EXPECT_EQ(dnsJson["RequestType"].get<std::string>(), std::string("Update"));
        EXPECT_EQ(dnsJson["ResourceType"].get<std::string>(), std::string("DNS"));
        EXPECT_EQ(dnsJson["Settings"]["ServerList"].get<std::string>(), std::string("172.28.160.1,1.1.1.1"));
        EXPECT_TRUE(dnsJson["Settings"]["Options"].get<std::string>().find("generateResolvConf = false") != std::string::npos);
    }

    // BuildMergedLinuxEnvironment
    {
        const auto env = BuildMergedLinuxEnvironment({"TERM=xterm", "LANG=C"}, {"TERM=xterm-256color", "CUSTOM=yes"});
        bool sawPortable = false;
        int termCount = 0;
        std::string termVal;
        for (const auto& e : env)
        {
            if (e == "WSL_PORTABLE=1") sawPortable = true;
            if (e.rfind("TERM=", 0) == 0)
            {
                ++termCount;
                termVal = e;
            }
        }
        EXPECT_TRUE(sawPortable);
        EXPECT_EQ(termCount, 1);
        EXPECT_EQ(termVal, std::string("TERM=xterm-256color"));
    }

    // DistroOps end-to-end filesystem workflow
    test::TempDir tmp("distroops");
    PathResolveOptions popts{};
    popts.dataDirOverride = tmp.path / "data";
    popts.exePathOverride = tmp.path / "wsl-portable.exe";
    const PortablePaths paths = ResolvePortablePaths(popts);
    EXPECT_TRUE(paths.EnsureDirectories());

    // Create a fake VHDX file with valid "vhdxfile" signature
    EXPECT_TRUE(test::WriteFileBytes(paths.distrosDir / "default" / "ext4.vhdx", "vhdxfileALPINE_DISK_BODY"));
    const auto externalVhdx = tmp.path / "external" / "my-ext4.vhdx";
    EXPECT_TRUE(test::WriteFileBytes(externalVhdx, "vhdxfileEXTERNAL_DISK_BODY"));

    DistroStore store(paths.distrosJsonPath);
    EXPECT_TRUE(store.EnsureDefaultDistro("Alpine", "distros/default", "ext4.vhdx", 0));
    EXPECT_TRUE(store.Save());

    // Both import modes validate VHDX headers before registration or copying.
    {
        ImportFlags imp{"Broken", paths.distrosDir / "failed", tmp.path / "short.VHDX", true};
        EXPECT_TRUE(test::WriteFileBytes(imp.filePath, "vhdxfil"));
        std::ostringstream out, err;
        EXPECT_EQ(RunImportInPlaceDistro(imp.distroName, imp.filePath, paths, store, out, err), 1);
        EXPECT_EQ(RunImportDistro(imp, paths, store, out, err), 1);
        EXPECT_TRUE(!store.FindByName(imp.distroName));
        EXPECT_TRUE(!std::filesystem::exists(imp.installLocation));

        // Duplicate names fail before copying. A failed registration removes only the copy.
        imp.filePath = externalVhdx;
        imp.distroName = "aLPine";
        EXPECT_EQ(RunImportDistro(imp, paths, store, out, err), 1);
        EXPECT_TRUE(!std::filesystem::exists(imp.installLocation));
        imp.distroName.clear();
        EXPECT_EQ(RunImportDistro(imp, paths, store, out, err), 1);
        EXPECT_EQ(RunImportInPlaceDistro("", externalVhdx, paths, store, out, err), 1);
        EXPECT_TRUE(!std::filesystem::exists(imp.installLocation / "ext4.vhdx"));
        EXPECT_TRUE(std::filesystem::is_regular_file(externalVhdx));
    }

    // --import-in-place
    {
        std::ostringstream out, err;
        EXPECT_EQ(RunImportInPlaceDistro("Custom", externalVhdx, paths, store, out, err), 0);
        EXPECT_TRUE(store.FindByName("Custom").has_value());
    }

    // --import --vhd (copies disk)
    {
        ImportFlags imp{};
        imp.distroName = "Copied";
        imp.installLocation = paths.distrosDir / "copied";
        imp.filePath = externalVhdx;
        imp.isVhd = true;
        std::ostringstream out, err;
        EXPECT_EQ(RunImportDistro(imp, paths, store, out, err), 0);
        EXPECT_TRUE(std::filesystem::is_regular_file(paths.distrosDir / "copied" / "ext4.vhdx"));
        const auto copied = store.FindByName("copied");
        EXPECT_TRUE(copied && !copied->guid.IsZero());
        EXPECT_EQ(copied->defaultEnvironment, DefaultLinuxEnvironment());
    }

    // --list -v with Alpine running
    {
        ParsedCli listCli{};
        listCli.command = CliCommand::List;
        listCli.list.verbose = true;
        RunningDistroInfo runningAlpine{};
        runningAlpine.name = "Alpine";
        runningAlpine.isRunning = true;

        std::ostringstream out, err;
        EXPECT_EQ(RunListDistros(listCli, paths, store, {runningAlpine}, out, err), 0);
        const std::string text = out.str();
        EXPECT_TRUE(text.find("* Alpine") != std::string::npos);
        EXPECT_TRUE(text.find("Running") != std::string::npos);
        EXPECT_TRUE(text.find("Custom") != std::string::npos);
        EXPECT_TRUE(text.find("Stopped") != std::string::npos);
    }

    // --export --vhd rejects running distro, succeeds when stopped
    {
        ExportFlags exp{};
        exp.distroName = "Alpine";
        exp.filePath = tmp.path / "exported.vhdx";
        exp.isVhd = true;

        RunningDistroInfo runningAlpine{};
        runningAlpine.name = "Alpine";
        runningAlpine.isRunning = true;

        std::ostringstream out, err;
        EXPECT_EQ(RunExportDistro(exp, paths, store, {runningAlpine}, out, err), 1);

        out.str("");
        err.str("");
        EXPECT_EQ(RunExportDistro(exp, paths, store, {}, out, err), 0);
        EXPECT_TRUE(std::filesystem::is_regular_file(exp.filePath));
    }

    // --set-default & --unregister (managed deleted, external preserved!)
    {
        std::ostringstream out, err;
        EXPECT_EQ(RunSetDefaultDistro("Copied", store, out, err), 0);
        EXPECT_EQ(store.DefaultDistroName(), std::string("Copied"));

        // Unregister managed distro -> deletes directory under distrosDir
        EXPECT_EQ(RunUnregisterDistro("Copied", paths, store, nullptr, out, err), 0);
        EXPECT_TRUE(!std::filesystem::exists(paths.distrosDir / "copied"));

        // Unregister external --import-in-place distro -> preserves user's external VHDX!
        EXPECT_EQ(RunUnregisterDistro("Custom", paths, store, nullptr, out, err), 0);
        EXPECT_TRUE(std::filesystem::is_regular_file(externalVhdx));
    }

    // The distros directory itself and a sibling with the same prefix are never managed children.
    for (const auto& dir : {paths.distrosDir, paths.dataDir / "distros.other"})
    {
        const auto image = dir / "keep.vhdx";
        EXPECT_TRUE(test::WriteFileBytes(image, "vhdxfileKEEP"));
        std::ostringstream out, err;
        EXPECT_EQ(RunImportInPlaceDistro("Keep", image, paths, store, out, err), 0);
        EXPECT_EQ(RunUnregisterDistro("Keep", paths, store, nullptr, out, err), 0);
        EXPECT_TRUE(std::filesystem::is_regular_file(image));
    }

    // Modern entries take precedence over case-insensitive legacy duplicates.
    {
        const auto entries = ParseDistributionInfoJson(R"({
            "ModernDistributions": {"family": [{"Name":"Demo","FriendlyName":"Modern"}]},
            "Distributions": [{"Name":"DEMO","FriendlyName":"Legacy"}, {"Name":"Other"}]
        })");
        EXPECT_EQ(entries.size(), size_t(2));
        EXPECT_EQ(entries[0].friendlyName, "Modern");
        EXPECT_EQ(entries[1].name, "Other");
        EXPECT_TRUE(entries[1].friendlyName.empty());
    }

    // ParseDistributionInfoJson on real repository distributions/DistributionInfo.json (when available)
#ifdef WSL_PORTABLE_REPO_ROOT
    {
        const std::filesystem::path distInfoPath =
            std::filesystem::path(WSL_PORTABLE_REPO_ROOT) / "distributions" / "DistributionInfo.json";
        if (std::filesystem::is_regular_file(distInfoPath))
        {
            const auto parsed = ParseDistributionInfoJson(test::ReadFileBytes(distInfoPath));
            EXPECT_TRUE(parsed.size() >= 5);
            bool sawUbuntu = false;
            bool sawDebian = false;
            for (const auto& e : parsed)
            {
                if (e.name == "Ubuntu") sawUbuntu = true;
                if (e.name == "Debian") sawDebian = true;
            }
            EXPECT_TRUE(sawUbuntu);
            EXPECT_TRUE(sawDebian);
        }
    }
#endif
}

} // namespace

int main()
{
    test::RunTest("CliParser", TestCliParser);
    test::RunTest("ChannelFraming", TestChannelFraming);
    test::RunTest("LocalhostRelayCodecs", TestLocalhostRelayCodecs);
    test::RunTest("NtInteropParsing", TestNtInteropParsing);
    test::RunTest("SessionMuxCodec", TestSessionMuxCodec);
    test::RunTest("SessionHelpersAndDistroOps", TestSessionHelpersAndDistroOps);

    return test::Summary();
}
