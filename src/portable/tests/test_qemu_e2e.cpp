// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
//
// Live end-to-end QEMU test driving the REAL production C++ stack:
//   CreateQemuPortableVm() + WslGuestSession + Plan9Server + LocalhostRelay + BridgeTcpConnect
// against Microsoft.WSL.Kernel, initrd-portable.img, and a temp copy of alpine-ext4.vhdx.

#include "../common/DistroStore.h"
#include "../common/Interfaces.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"
#include "../common/Utf8.h"
#include "../common/WslProtocolTypes.h"
#include "../session/Channel.h"
#include "../session/WslGuestSession.h"
#include "../vm/BridgeProtocol.h"
#include "../vm/QemuPortableVm.h"
#include "SocketTestSupport.h"
#include "TestSupport.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#ifdef SendMessage
#undef SendMessage
#endif
#else
#include <cerrno>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

using test::RecvUntilEof;
using test::ShutdownWrite;
using namespace wsl::portable;
using namespace wsl::portable::session;
using namespace wsl::portable::vm;

int g_passed = 0;
int g_failures = 0;

#define E2E_CHECK(cond)                                                                                         \
    do                                                                                                          \
    {                                                                                                           \
        if (!(cond))                                                                                            \
        {                                                                                                       \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond "\n";                           \
            ++g_failures;                                                                                       \
            return false;                                                                                       \
        }                                                                                                       \
    } while (0)

#define E2E_CHECK_MSG(cond, msg)                                                                                \
    do                                                                                                          \
    {                                                                                                           \
        if (!(cond))                                                                                            \
        {                                                                                                       \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond " -- " << (msg) << "\n";        \
            ++g_failures;                                                                                       \
            return false;                                                                                       \
        }                                                                                                       \
    } while (0)

bool SendAllTcp(NativeSocket sock, std::string_view data) noexcept
{
    const auto res = SendAllRawSocket(
        sock,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(data.data()), data.size()),
        15000);
    return res.Ok();
}

uint16_t PickFreeLoopbackPort(uint16_t preferred) noexcept
{
    auto tryBind = [](uint16_t port) -> std::optional<uint16_t> {
        const auto fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        NativeSocket sock = static_cast<NativeSocket>(fd);
        if (sock == kInvalidSocket)
        {
            return std::nullopt;
        }
        auto addr = test::LoopbackAddress(port);
        sockets::Length len = sizeof(addr);
        const bool bound = ::bind(fd, reinterpret_cast<const sockaddr*>(&addr), len) == 0;
        const bool known = bound && (port != 0 || ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
        CloseNativeSocket(sock);
        if (!known)
        {
            return std::nullopt;
        }
        return ntohs(addr.sin_port);
    };

    if (preferred != 0 && tryBind(preferred))
    {
        return preferred;
    }
    return tryBind(0).value_or(preferred);
}

struct CmdResult
{
    bool ok = false;
    int exitCode = -1;
    std::string stdOut;
    std::string stdErr;
    std::string error;
};

CmdResult WaitForExit(Channel& ctrlCh, uint32_t timeoutMs)
{
    CmdResult res{};
    std::vector<uint8_t> msgBuf;
    for (;;)
    {
        auto rx = ctrlCh.ReceiveMessageOrClosed(msgBuf, timeoutMs);
        if (!rx.Ok())
        {
            res.error = "Control channel receive failed: " + rx.Error().message;
            break;
        }
        if (!rx.Value())
        {
            res.error = "Control channel closed before LX_INIT_PROCESS_EXIT_STATUS";
            break;
        }
        proto::MessageReader reader(msgBuf);
        if (!reader.HasValidHeader())
        {
            res.error = "Invalid message header on control channel";
            break;
        }
        if (reader.Header()->MessageType == proto::LxInitMessageExitStatus)
        {
            const auto* exitMsg = reader.As<proto::LX_INIT_PROCESS_EXIT_STATUS>();
            if (exitMsg != nullptr)
            {
                // Mandatory echo ACK before guest shuts down stdout/stderr.
                proto::LX_INIT_PROCESS_EXIT_STATUS ack{};
                ack.Header.MessageType = proto::LxInitMessageExitStatus;
                ack.Header.MessageSize = sizeof(ack);
                ack.ExitCode = exitMsg->ExitCode;
                (void)ctrlCh.SendStruct(ack, 5000);
                res.exitCode = static_cast<int>(exitMsg->ExitCode);
                res.ok = true;
            }
            break;
        }
    }

    return res;
}

// Runs a full 5-socket WSL2 process transaction over already-connected ProcessChannels,
// including optional piped stdin + EOF and mandatory LX_INIT_PROCESS_EXIT_STATUS echo ACK.
CmdResult RunChannelsToCompletion(
    ProcessChannels channels,
    std::optional<std::string_view> stdinPayload = std::nullopt,
    uint32_t timeoutMs = 20000)
{
    if (channels.stdIn == kInvalidSocket || channels.stdOut == kInvalidSocket ||
        channels.stdErr == kInvalidSocket || channels.control == kInvalidSocket ||
        channels.interop == kInvalidSocket)
    {
        CloseProcessChannels(channels);
        CmdResult res{};
        res.error = "Invalid process sockets";
        return res;
    }

    Channel termCtrl(channels.control, "e2e-termctrl");
    channels.control = kInvalidSocket;
    termCtrl.IgnoreSequenceNumbers(true);

    Channel ctrlCh(channels.interop, "e2e-ctrl");
    channels.interop = kInvalidSocket;

    auto out = std::async(std::launch::async, RecvUntilEof, channels.stdOut);
    auto err = std::async(std::launch::async, RecvUntilEof, channels.stdErr);

    std::future<bool> input;
    if (stdinPayload)
    {
        input = std::async(std::launch::async, [sock = channels.stdIn, payload = std::string(*stdinPayload)] {
            const bool ok = payload.empty() || SendAllTcp(sock, payload);
            ShutdownWrite(sock);
            return ok;
        });
    }
    else
    {
        ShutdownWrite(channels.stdIn);
    }

    auto res = WaitForExit(ctrlCh, timeoutMs);
    if (!res.ok)
    {
        sockets::Shutdown(channels.stdOut);
        sockets::Shutdown(channels.stdErr);
        sockets::Shutdown(channels.stdIn);
    }

    if (input.valid() && !input.get() && res.ok)
    {
        res.error = "Failed writing piped stdin payload";
        res.ok = false;
    }
    res.stdOut = out.get();
    res.stdErr = err.get();
    CloseProcessChannels(channels);
    termCtrl.Close();
    ctrlCh.Close();
    return res;
}

LaunchOptions MakeNonConsoleExec(
    std::string filename,
    std::vector<std::string> args)
{
    LaunchOptions opts{};
    opts.distroName = "Alpine";
    opts.filename = std::move(filename);
    opts.arguments = std::move(args);
    opts.isLoginShell = false;
    opts.enableInterop = true;
    opts.translateEnvironment = false;
    opts.isStdInConsole = false;
    opts.isStdOutConsole = false;
    opts.isStdErrConsole = false;
    return opts;
}

CmdResult RunLinuxSh(
    WslGuestSession& session,
    const std::string& script,
    std::optional<std::string_view> stdinPayload = std::nullopt,
    uint32_t timeoutMs = 20000)
{
    auto opts = MakeNonConsoleExec("/bin/sh", {"/bin/sh", "-c", script});
    auto launch = session.LaunchProcess(opts);
    if (!launch.Ok())
    {
        CmdResult r{};
        r.error = "LaunchProcess failed: " + launch.Error().message;
        return r;
    }
    return RunChannelsToCompletion(launch.Value(), stdinPayload, timeoutMs);
}

#if !defined(_WIN32)

std::optional<std::filesystem::path> FindExecutableInPaths(
    const std::vector<std::filesystem::path>& candidates,
    const std::string& envName)
{
    std::error_code ec;
    for (const auto& c : candidates)
    {
        if (std::filesystem::is_regular_file(c, ec))
        {
            return c;
        }
    }
    if (const char* pathEnv = std::getenv("PATH"))
    {
        std::istringstream paths(pathEnv);
        std::string dir;
        while (std::getline(paths, dir, ':'))
        {
            if (!dir.empty())
            {
                auto path = std::filesystem::path(dir) / envName;
                if (std::filesystem::is_regular_file(path, ec))
                {
                    return path;
                }
            }
        }
    }
    return std::nullopt;
}

struct HostToolResult
{
    bool launched = false;
    int exitCode = -1;
    std::string output;
};

HostToolResult RunHostTool(const std::filesystem::path& exe, const std::vector<std::string>& args)
{
    HostToolResult res{};
    int pipeFds[2] = {-1, -1};
    if (::pipe(pipeFds) != 0)
    {
        return res;
    }

    std::vector<std::string> owned;
    owned.reserve(args.size() + 1);
    owned.push_back(utf8::FromPathStrict(exe));
    for (const auto& a : args)
    {
        owned.push_back(a);
    }
    std::vector<char*> cargv;
    cargv.reserve(owned.size() + 1);
    for (auto& s : owned)
    {
        cargv.push_back(s.data());
    }
    cargv.push_back(nullptr);

    const pid_t pid = ::fork();
    if (pid < 0)
    {
        ::close(pipeFds[0]);
        ::close(pipeFds[1]);
        return res;
    }
    if (pid == 0)
    {
        ::close(pipeFds[0]);
        (void)::dup2(pipeFds[1], STDOUT_FILENO);
        (void)::dup2(pipeFds[1], STDERR_FILENO);
        ::close(pipeFds[1]);
        ::execv(cargv[0], cargv.data());
        ::_exit(127);
    }

    ::close(pipeFds[1]);
    res.launched = true;
    std::array<char, 4096> buf{};
    for (;;)
    {
        const ssize_t n = ::read(pipeFds[0], buf.data(), buf.size());
        if (n < 0 && errno == EINTR)
        {
            continue;
        }
        if (n <= 0)
        {
            break;
        }
        res.output.append(buf.data(), static_cast<size_t>(n));
    }
    ::close(pipeFds[0]);

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR)
    {
    }
    if (WIFEXITED(status))
    {
        res.exitCode = WEXITSTATUS(status);
    }
    else if (WIFSIGNALED(status))
    {
        res.exitCode = 128 + WTERMSIG(status);
    }
    return res;
}

#endif // !defined(_WIN32)

struct RuntimeAssets
{
    std::filesystem::path kernelPath;
    std::filesystem::path portableInitrdPath;
    std::filesystem::path alpineVhdxPath;
    std::filesystem::path qemuExePath;
    std::filesystem::path firmwareDir;
    std::string skipReason;
};

RuntimeAssets DiscoverRuntimeAssets()
{
    RuntimeAssets a{};
    std::error_code ec;

#if defined(WSL_PORTABLE_ASSETS_DIR)
    const std::filesystem::path assetsDir(WSL_PORTABLE_ASSETS_DIR);
#elif defined(WSL_PORTABLE_REPO_ROOT)
    const auto assetsDir = std::filesystem::path(WSL_PORTABLE_REPO_ROOT) / "build" / "portable" / "assets";
#else
    const auto assetsDir = std::filesystem::current_path(ec) / "build" / "portable" / "assets";
#endif

    a.kernelPath = assetsDir / "kernel";
    a.portableInitrdPath = assetsDir / "initrd-portable.img";
    a.alpineVhdxPath = assetsDir / "alpine-ext4.vhdx";

    if (!std::filesystem::is_regular_file(a.kernelPath, ec))
    {
        a.skipReason = "Missing kernel asset: " + utf8::FromPathStrict(a.kernelPath);
        return a;
    }
    if (!std::filesystem::is_regular_file(a.portableInitrdPath, ec))
    {
        a.skipReason = "Missing portable initrd asset: " + utf8::FromPathStrict(a.portableInitrdPath);
        return a;
    }
    if (!std::filesystem::is_regular_file(a.alpineVhdxPath, ec))
    {
        a.skipReason = "Missing Alpine VHDX asset: " + utf8::FromPathStrict(a.alpineVhdxPath);
        return a;
    }

#if defined(_WIN32)
    const auto winQemu = assetsDir / "qemu" / "qemu-system-x86_64.exe";
    if (!std::filesystem::is_regular_file(winQemu, ec))
    {
        a.skipReason = "Missing Windows QEMU binary: " + utf8::FromPathStrict(winQemu);
        return a;
    }
    a.qemuExePath = winQemu;
    const auto fwCand = assetsDir / "qemu";
    if (!std::filesystem::is_regular_file(fwCand / "bios-256k.bin", ec) ||
        !std::filesystem::is_regular_file(fwCand / "linuxboot_dma.bin", ec))
    {
        a.skipReason = "Missing QEMU firmware files in " + utf8::FromPathStrict(fwCand);
        return a;
    }
    a.firmwareDir = fwCand;
#else
    auto foundQemu = FindExecutableInPaths(
        {
            "/opt/homebrew/bin/qemu-system-x86_64",
            "/usr/local/bin/qemu-system-x86_64",
            "/usr/bin/qemu-system-x86_64",
        },
        "qemu-system-x86_64");
    if (!foundQemu.has_value())
    {
        a.skipReason = "qemu-system-x86_64 not installed on host";
        return a;
    }
    a.qemuExePath = *foundQemu;

    const std::filesystem::path fwCandidates[] = {
        assetsDir / "qemu",
        "/opt/homebrew/share/qemu",
        "/usr/local/share/qemu",
        "/usr/share/qemu",
        "/usr/share/seabios",
    };
    for (const auto& d : fwCandidates)
    {
        if (std::filesystem::is_regular_file(d / "bios-256k.bin", ec) &&
            std::filesystem::is_regular_file(d / "linuxboot_dma.bin", ec))
        {
            a.firmwareDir = d;
            break;
        }
    }
    if (a.firmwareDir.empty())
    {
        a.skipReason = "Could not locate QEMU firmware dir with bios-256k.bin + linuxboot_dma.bin";
        return a;
    }
#endif

    return a;
}

// ============================================================================
// Live Scenarios (1..7)
// ============================================================================

bool Scenario1_BootShellAndExitCodes(WslGuestSession& session)
{
    const auto t0 = std::chrono::steady_clock::now();
    auto startRes = session.EnsureDistroStarted("Alpine");
    const auto bootMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
    E2E_CHECK_MSG(startRes.Ok(), "EnsureDistroStarted failed: " + startRes.Error().message);

    std::cout << "  [info] VM + Alpine booted in " << bootMs << " ms (backend=" << session.GetBackendName()
              << ", kernel=" << session.GuestKernelVersion() << ")\n";

    E2E_CHECK_MSG(
        session.GuestKernelVersion().find("microsoft-standard-WSL2") != std::string::npos,
        "Unexpected GuestKernelVersion: " + session.GuestKernelVersion());

    // 1a. uname -r
    {
        auto opts = MakeNonConsoleExec("/bin/uname", {"/bin/uname", "-r"});
        auto launch = session.LaunchProcess(opts);
        E2E_CHECK_MSG(launch.Ok(), launch.Error().message);
        auto r = RunChannelsToCompletion(launch.Value());
        E2E_CHECK_MSG(r.ok, r.error);
        E2E_CHECK_MSG(r.exitCode == 0, "uname -r exit code=" + std::to_string(r.exitCode));
        E2E_CHECK_MSG(
            r.stdOut.find("microsoft-standard-WSL2") != std::string::npos,
            "uname -r output='" + r.stdOut + "'");
        E2E_CHECK_MSG(r.stdErr.empty(), "Expected empty stderr, got='" + r.stdErr + "'");
    }

    // 1b. /etc/os-release is Alpine
    {
        auto r = RunLinuxSh(session, "cat /etc/os-release");
        E2E_CHECK_MSG(r.ok, r.error);
        E2E_CHECK_MSG(r.exitCode == 0, "os-release exit=" + std::to_string(r.exitCode));
        E2E_CHECK_MSG(
            r.stdOut.find("Alpine") != std::string::npos && r.stdOut.find("ID=alpine") != std::string::npos,
            "Unexpected /etc/os-release:\n" + r.stdOut);
    }

    // 1c. Exact non-zero exit code 42 + stdout/stderr separation
    {
        auto r = RunLinuxSh(session, "printf 'STDOUT_ONLY_123'; printf 'STDERR_ONLY_456' >&2; exit 42");
        E2E_CHECK_MSG(r.ok, r.error);
        E2E_CHECK_MSG(r.exitCode == 42, "Expected exit 42, got " + std::to_string(r.exitCode));
        E2E_CHECK_MSG(r.stdOut == "STDOUT_ONLY_123", "stdout mismatch: '" + r.stdOut + "'");
        E2E_CHECK_MSG(r.stdErr == "STDERR_ONLY_456", "stderr mismatch: '" + r.stdErr + "'");
    }

    return true;
}

bool Scenario2_PipedStdinEof(WslGuestSession& session)
{
    std::string payload = "Hello piped stdin!\nLine 2 with UTF-8: café 🚀\n";
    for (int i = 0; i < 512; ++i)
    {
        payload += "chunk-" + std::to_string(i) + "-0123456789abcdef\n";
    }

    auto opts = MakeNonConsoleExec("/bin/cat", {"/bin/cat"});
    auto launch = session.LaunchProcess(opts);
    E2E_CHECK_MSG(launch.Ok(), launch.Error().message);

    auto r = RunChannelsToCompletion(launch.Value(), std::string_view(payload));
    E2E_CHECK_MSG(r.ok, r.error);
    E2E_CHECK_MSG(r.exitCode == 0, "cat exit=" + std::to_string(r.exitCode));
    E2E_CHECK_MSG(
        r.stdOut == payload,
        "cat output size=" + std::to_string(r.stdOut.size()) + " expected=" + std::to_string(payload.size()));
    E2E_CHECK_MSG(r.stdErr.empty(), "cat stderr='" + r.stdErr + "'");
    return true;
}

bool Scenario3_InteractivePtyAndLiveResize(WslGuestSession& session)
{
    LaunchOptions opts{};
    opts.distroName = "Alpine";
    opts.filename = "/bin/sh";
    opts.arguments = {"/bin/sh", "-c", "stty size; read _ack; stty size"};
    opts.isLoginShell = false;
    opts.enableInterop = true;
    opts.translateEnvironment = false;
    opts.isStdInConsole = true;
    opts.isStdOutConsole = true;
    opts.isStdErrConsole = true;
    opts.columns = 80;
    opts.rows = 24;

    auto launch = session.LaunchProcess(opts);
    E2E_CHECK_MSG(launch.Ok(), launch.Error().message);
    ProcessChannels ch = launch.Value();

    Channel termCtrl(ch.control, "e2e-pty-termctrl");
    ch.control = kInvalidSocket;
    termCtrl.IgnoreSequenceNumbers(true);

    Channel ctrlCh(ch.interop, "e2e-pty-ctrl");
    ch.interop = kInvalidSocket;

    std::string liveOut;
    std::atomic<bool> sawInitialSize{false};

    std::thread outThread([sock = ch.stdOut, &liveOut, &sawInitialSize]() {
        test::ReadUntilEof(sock, [&](std::string_view chunk) {
            liveOut.append(chunk);
            if (liveOut.find("24 80") != std::string::npos)
            {
                sawInitialSize.store(true, std::memory_order_release);
            }
        });
    });

    auto err = std::async(std::launch::async, RecvUntilEof, ch.stdErr);

    // Wait for initial `stty size` ("24 80") before issuing live TIOCSWINSZ resize.
    const auto waitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!sawInitialSize.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < waitDeadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    const bool gotInitial = sawInitialSize.load(std::memory_order_acquire);

    // Send live LX_INIT_WINDOW_SIZE_CHANGED (120x36) over TerminalControl (Sockets[3]).
    proto::LX_INIT_WINDOW_SIZE_CHANGED resize{};
    resize.Header.MessageType = proto::LxInitMessageWindowSizeChanged;
    resize.Header.MessageSize = sizeof(resize);
    resize.Rows = 36;
    resize.Columns = 120;
    auto resizeRes = termCtrl.SendStruct(resize, 5000);

    // Give guest PTY relay a brief moment to apply ioctl(TIOCSWINSZ) before releasing `read _ack`.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    const bool sentEnter = SendAllTcp(ch.stdIn, "\n");

    const auto status = WaitForExit(ctrlCh, 15000);
    if (!status.ok)
    {
        sockets::Shutdown(ch.stdOut);
        sockets::Shutdown(ch.stdErr);
    }
    outThread.join();
    (void)err.get();
    CloseProcessChannels(ch);
    termCtrl.Close();
    ctrlCh.Close();

    E2E_CHECK_MSG(gotInitial, "Did not observe initial PTY '24 80'; liveOut='" + liveOut + "'");
    E2E_CHECK_MSG(resizeRes.Ok(), "Sending LX_INIT_WINDOW_SIZE_CHANGED failed: " + resizeRes.Error().message);
    E2E_CHECK_MSG(sentEnter, "Failed sending newline to PTY stdin");
    E2E_CHECK_MSG(status.ok && status.exitCode == 0,
                  "PTY process failed (gotExit=" + std::to_string(status.ok) +
                      ", exit=" + std::to_string(status.exitCode) + ")");
    E2E_CHECK_MSG(
        liveOut.find("36 120") != std::string::npos,
        "Expected resized PTY '36 120' in output, got: '" + liveOut + "'");
    return true;
}

bool Scenario4_LivePlan9DrvFs(
    WslGuestSession& session,
    const std::filesystem::path& hostDir,
    const std::string& guestBasePath)
{
    // Verify /proc/mounts has live 9p mount on /mnt/<drive> (default /mnt/c).
    std::string mountPoint = "/mnt/c";
    if (guestBasePath.size() >= 6 && guestBasePath.rfind("/mnt/", 0) == 0)
    {
        mountPoint = guestBasePath.substr(0, 6);
    }
    {
        auto r = RunLinuxSh(session, "grep ' " + mountPoint + " 9p ' /proc/mounts");
        E2E_CHECK_MSG(r.ok && r.exitCode == 0, "Expected " + mountPoint + " 9p mount in /proc/mounts; out='" +
                                                   r.stdOut + "' err='" + r.stdErr + "'");
    }

    // Read host-seeded hello.txt from Linux, then perform write + mkdir + rename + delete + ls + df.
    const std::string expectedSeed = "Hello from host via live 9P2000.L!\n";
    const std::string expectedFromLinux = "Created inside Linux kernel 9p client!\n";
    const std::string expectedRenamed = "Renamed payload 9P OK\n";

    {
        auto r = RunLinuxSh(session, "cat '" + guestBasePath + "/hello.txt'");
        E2E_CHECK_MSG(r.ok && r.exitCode == 0, "Failed reading hello.txt via 9p: " + r.stdErr + " " + r.error);
        E2E_CHECK_MSG(r.stdOut == expectedSeed, "hello.txt mismatch: '" + r.stdOut + "'");
    }

    {
        std::ostringstream script;
        script << "set -e\n"
               << "BASE='" << guestBasePath << "'\n"
               << "printf 'Created inside Linux kernel 9p client!\\n' > \"$BASE/from-linux.txt\"\n"
               << "mkdir \"$BASE/sub9p\"\n"
               << "printf 'Renamed payload 9P OK\\n' > \"$BASE/sub9p/orig.txt\"\n"
               << "mv \"$BASE/sub9p/orig.txt\" \"$BASE/sub9p/renamed.txt\"\n"
               << "printf 'delete me\\n' > \"$BASE/to-delete.txt\"\n"
               << "rm \"$BASE/to-delete.txt\"\n"
               << "ls \"$BASE/sub9p\"\n"
               << "df -k \"$BASE\" >/dev/null\n";
        auto r = RunLinuxSh(session, script.str());
        E2E_CHECK_MSG(r.ok && r.exitCode == 0, "9p write/mkdir/rename/delete script failed: exit=" +
                                                   std::to_string(r.exitCode) + " out='" + r.stdOut + "' err='" +
                                                   r.stdErr + "' " + r.error);
        E2E_CHECK_MSG(
            r.stdOut.find("renamed.txt") != std::string::npos,
            "ls sub9p did not list renamed.txt: '" + r.stdOut + "'");
    }

    // Verify exact host filesystem state!
    std::error_code ec;
    E2E_CHECK_MSG(
        std::filesystem::is_regular_file(hostDir / "from-linux.txt", ec),
        "Host missing from-linux.txt");
    E2E_CHECK_MSG(
        test::ReadFileBytes(hostDir / "from-linux.txt") == expectedFromLinux,
        "Host from-linux.txt content mismatch: '" + test::ReadFileBytes(hostDir / "from-linux.txt") + "'");

    E2E_CHECK_MSG(std::filesystem::is_directory(hostDir / "sub9p", ec), "Host missing sub9p/");
    E2E_CHECK_MSG(!std::filesystem::exists(hostDir / "sub9p" / "orig.txt", ec), "Host still has orig.txt after rename");
    E2E_CHECK_MSG(
        std::filesystem::is_regular_file(hostDir / "sub9p" / "renamed.txt", ec),
        "Host missing sub9p/renamed.txt");
    E2E_CHECK_MSG(
        test::ReadFileBytes(hostDir / "sub9p" / "renamed.txt") == expectedRenamed,
        "Host sub9p/renamed.txt content mismatch");
    E2E_CHECK_MSG(!std::filesystem::exists(hostDir / "to-delete.txt", ec), "Host still has to-delete.txt after rm");

    return true;
}

bool Scenario5_LiveLocalhostRelay(WslGuestSession& session)
{
    const uint16_t relayPort = PickFreeLoopbackPort(18888);
    E2E_CHECK_MSG(relayPort != 0, "Failed picking free loopback port");

    // Launch a single-shot TCP echo server inside Linux via busybox nc.
    // Once host connects, sends payload + SHUT_WR, and receives echoed bytes, nc exits cleanly with 0!
    const std::string cmd = "nc -l -p " + std::to_string(relayPort) + " -e /bin/cat";
    auto launch = session.LaunchProcess(MakeNonConsoleExec("/bin/sh", {"/bin/sh", "-c", cmd}));
    E2E_CHECK_MSG(launch.Ok(), "Failed launching guest nc server: " + launch.Error().message);

    auto server = std::async(std::launch::async, [ch = launch.Value()] {
        return RunChannelsToCompletion(ch, std::nullopt, 25000);
    });

    // Wait up to 10s for portable_init's /proc/net/tcp(6) tracker + host LocalhostRelay to bind 127.0.0.1:<relayPort>.
    NativeSocket clientSock = kInvalidSocket;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline)
    {
        clientSock = test::ConnectLoopback(relayPort);
        if (clientSock != kInvalidSocket)
        {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    std::string echoed;
    bool sentOk = false;
    if (clientSock != kInvalidSocket)
    {
        const std::string ping = "LOCALHOST_RELAY_ROUNDTRIP_PAYLOAD_2026\n";
        sentOk = SendAllTcp(clientSock, ping);
        ShutdownWrite(clientSock);
        echoed = RecvUntilEof(clientSock);
        CloseNativeSocket(clientSock);
    }

    const auto serverRes = server.get();

    E2E_CHECK_MSG(sentOk, "Failed connecting/sending to forwarded 127.0.0.1:" + std::to_string(relayPort) +
                              " (server err='" + serverRes.stdErr + "')");
    E2E_CHECK_MSG(
        echoed == "LOCALHOST_RELAY_ROUNDTRIP_PAYLOAD_2026\n",
        "LocalhostRelay echo mismatch: '" + echoed + "'");
    E2E_CHECK_MSG(
        serverRes.ok && serverRes.exitCode == 0,
        "Guest nc server exited unexpectedly: exit=" + std::to_string(serverRes.exitCode) +
            " err='" + serverRes.stdErr + "'");
    return true;
}

bool Scenario6_SecondaryBridgeWslcConcurrent(WslGuestSession& session)
{
    const ClientTransportInfo transport = session.GetClientTransportInfo();
    E2E_CHECK_MSG(transport.mode == "tcp-bridge", "Unexpected transport mode: " + transport.mode);
    E2E_CHECK(transport.bridgePort != 0);
    E2E_CHECK(transport.bridgeToken != 0);

    // Verify unauthorized WSLC token is rejected immediately (EOF on socket).
    {
        auto badSockRes = BridgeTcpConnect(transport.bridgePort, transport.bridgeToken ^ 0x1ULL, 12345u, 5000);
        if (badSockRes.Ok())
        {
            NativeSocket s = badSockRes.Value();
            const std::string data = RecvUntilEof(s);
            CloseNativeSocket(s);
            E2E_CHECK_MSG(data.empty(), "Expected immediate EOF on wrong WSLC bridge token");
        }
    }

    // Start Primary process A concurrently on thread 1.
    auto primaryLaunch = session.LaunchProcess(
        MakeNonConsoleExec("/bin/sh", {"/bin/sh", "-c", "sleep 0.4; echo PRIMARY_CONCURRENT_OK"}));
    E2E_CHECK_MSG(primaryLaunch.Ok(), "Primary LaunchProcess failed: " + primaryLaunch.Error().message);

    auto primary = std::async(std::launch::async, [ch = primaryLaunch.Value()] {
        return RunChannelsToCompletion(ch);
    });

    // Concurrently launch Secondary process B using LaunchProcessGetPort + BridgeTcpConnect (WSLC)!
    auto secPortRes = session.LaunchProcessGetPort(
        MakeNonConsoleExec("/bin/sh", {"/bin/sh", "-c", "sleep 0.2; echo SECONDARY_WSLC_OK"}));
    E2E_CHECK_MSG(secPortRes.Ok(), "LaunchProcessGetPort failed: " + secPortRes.Error().message);

    const LaunchedProcessPort& lp = secPortRes.Value();
    E2E_CHECK_MSG(lp.transportMode == "tcp-bridge", "Expected tcp-bridge, got " + lp.transportMode);
    E2E_CHECK(lp.bridgePort == transport.bridgePort);
    E2E_CHECK(lp.bridgeToken == transport.bridgeToken);
    E2E_CHECK(lp.processPort != 0 && lp.processPort != proto::kUtilityVmInvalidPort);

    NativeSocket socks[proto::kUtilityVmCreateProcessSocketCount] = {
        kInvalidSocket, kInvalidSocket, kInvalidSocket, kInvalidSocket, kInvalidSocket};
    for (uint32_t i = 0; i < proto::kUtilityVmCreateProcessSocketCount; ++i)
    {
        auto c = BridgeTcpConnect(lp.bridgePort, lp.bridgeToken, lp.processPort, 15000);
        if (!c.Ok())
        {
            for (uint32_t j = 0; j < i; ++j)
            {
                CloseNativeSocket(socks[j]);
            }
            E2E_CHECK_MSG(false, "BridgeTcpConnect[" + std::to_string(i) + "] failed: " + c.Error().message);
        }
        socks[i] = c.Value();
    }

    ProcessChannels secCh{};
    secCh.instanceId = lp.instanceId;
    secCh.stdIn = socks[0];
    secCh.stdOut = socks[1];
    secCh.stdErr = socks[2];
    secCh.control = socks[3];
    secCh.interop = socks[4];

    CmdResult secRes = RunChannelsToCompletion(secCh, std::nullopt, 20000);
    const auto primaryRes = primary.get();

    E2E_CHECK_MSG(primaryRes.ok && primaryRes.exitCode == 0, "Primary process failed: " + primaryRes.error);
    E2E_CHECK_MSG(primaryRes.stdOut == "PRIMARY_CONCURRENT_OK\n", "Primary stdout='" + primaryRes.stdOut + "'");

    E2E_CHECK_MSG(secRes.ok && secRes.exitCode == 0, "Secondary WSLC process failed: " + secRes.error);
    E2E_CHECK_MSG(secRes.stdOut == "SECONDARY_WSLC_OK\n", "Secondary stdout='" + secRes.stdOut + "'");
    return true;
}

bool Scenario7_CleanShutdownAndVhdxIntegrity(
    WslGuestSession& session,
    const std::filesystem::path& vhdxPath,
    const std::filesystem::path& tmpDir)
{
    const std::string persistPayload = "WSL_PORTABLE_PERSIST_OK_98765\n";
    {
        auto r = RunLinuxSh(
            session,
            "printf 'WSL_PORTABLE_PERSIST_OK_98765\\n' > /root/persist_test.txt && sync && cat /root/persist_test.txt");
        E2E_CHECK_MSG(r.ok && r.exitCode == 0, "Writing /root/persist_test.txt failed: " + r.stdErr + " " + r.error);
        E2E_CHECK_MSG(r.stdOut == persistPayload, "Readback mismatch: '" + r.stdOut + "'");
    }

    // Reattach immediately, while Linux may still be removing the old SCSI device.
    const auto stopped = session.TerminateDistro("Alpine");
    E2E_CHECK_MSG(stopped.Ok(), stopped.Error().message);
    E2E_CHECK(session.ListRunningDistros().empty());
    const auto restarted = session.EnsureDistroStarted("Alpine");
    E2E_CHECK_MSG(restarted.Ok(), restarted.Error().message);
    E2E_CHECK(restarted.Value().scsiLun == 0);
    const auto readback = RunLinuxSh(session, "cat /root/persist_test.txt");
    E2E_CHECK_MSG(readback.ok && readback.exitCode == 0, readback.error + " " + readback.stdErr);
    E2E_CHECK_MSG(readback.stdOut == persistPayload, "Readback after restart: '" + readback.stdOut + "'");

    const auto t0 = std::chrono::steady_clock::now();
    auto shutRes = session.ShutdownVm(/*force=*/false);
    const auto shutMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - t0)
                            .count();
    E2E_CHECK_MSG(shutRes.Ok(), "ShutdownVm(false) failed: " + shutRes.Error().message);
    E2E_CHECK_MSG(session.ListRunningDistros().empty(), "Expected 0 running distros after ShutdownVm");
    std::cout << "  [info] Clean VM shutdown completed in " << shutMs << " ms\n";

#if !defined(_WIN32)
    auto qemuImg = FindExecutableInPaths(
        {"/opt/homebrew/bin/qemu-img", "/usr/local/bin/qemu-img", "/usr/bin/qemu-img"},
        "qemu-img");
    E2E_CHECK_MSG(qemuImg.has_value(), "qemu-img not found to verify VHDX integrity");

    // 7a. qemu-img check <vhdx>
    {
        auto chk = RunHostTool(*qemuImg, {"check", utf8::FromPathStrict(vhdxPath)});
        E2E_CHECK_MSG(chk.launched && chk.exitCode == 0, "qemu-img check failed (rc=" +
                                                             std::to_string(chk.exitCode) + "): " + chk.output);
        E2E_CHECK_MSG(
            chk.output.find("No errors") != std::string::npos,
            "qemu-img check did not report 'No errors': " + chk.output);
    }

    // 7b. Convert VHDX -> raw and run e2fsck -fn
    const auto rawPath = tmpDir / "verify-ext4.raw";
    {
        auto conv = RunHostTool(*qemuImg, {"convert", "-f", "vhdx", "-O", "raw", utf8::FromPathStrict(vhdxPath), utf8::FromPathStrict(rawPath)});
        E2E_CHECK_MSG(conv.launched && conv.exitCode == 0, "qemu-img convert failed: " + conv.output);
    }

    auto e2fsck = FindExecutableInPaths(
        {
            "/opt/homebrew/opt/e2fsprogs/sbin/e2fsck",
            "/usr/local/opt/e2fsprogs/sbin/e2fsck",
            "/sbin/e2fsck",
            "/usr/sbin/e2fsck",
        },
        "e2fsck");
    E2E_CHECK_MSG(e2fsck.has_value(), "e2fsck not found to verify ext4 integrity");

    {
        auto fsck = RunHostTool(*e2fsck, {"-fn", utf8::FromPathStrict(rawPath)});
        E2E_CHECK_MSG(
            fsck.launched && fsck.exitCode == 0,
            "e2fsck -fn failed (rc=" + std::to_string(fsck.exitCode) + "):\n" + fsck.output);
    }

    // 7c. Verify /root/persist_test.txt actually persisted inside the unmounted ext4 image via debugfs.
    auto debugfs = FindExecutableInPaths(
        {
            "/opt/homebrew/opt/e2fsprogs/sbin/debugfs",
            "/usr/local/opt/e2fsprogs/sbin/debugfs",
            "/sbin/debugfs",
            "/usr/sbin/debugfs",
        },
        "debugfs");
    if (debugfs.has_value())
    {
        auto catRes = RunHostTool(*debugfs, {"-R", "cat /root/persist_test.txt", utf8::FromPathStrict(rawPath)});
        E2E_CHECK_MSG(
            catRes.launched && catRes.exitCode == 0 && catRes.output.find(persistPayload) != std::string::npos,
            "debugfs failed verifying persisted /root/persist_test.txt: " + catRes.output);
    }

    std::error_code ec;
    std::filesystem::remove(rawPath, ec);
#else
    (void)vhdxPath;
    (void)tmpDir;
#endif
    return true;
}

} // namespace

int main()
{
#if defined(_WIN32)
    WSADATA wsa{};
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#else
    ::signal(SIGPIPE, SIG_IGN);
#endif

    const RuntimeAssets assets = DiscoverRuntimeAssets();
    if (!assets.skipReason.empty())
    {
        std::cout << "[SKIP] test_qemu_e2e: " << assets.skipReason << "\n";
        return 0;
    }

    std::error_code ec;
    const auto tempDir = std::filesystem::temp_directory_path(ec);
    if (ec)
    {
        std::cerr << "FAIL: Could not create temp workspace: " << ec.message() << "\n";
        return 1;
    }

    test::TempDir tmpRoot("e2e", tempDir);
    const auto dataDir = tmpRoot.path / "data";
    const auto defaultDistroDir = dataDir / "distros" / "default";
    std::filesystem::create_directories(defaultDistroDir, ec);
    const auto vhdxCopy = defaultDistroDir / "ext4.vhdx";
    std::filesystem::copy_file(assets.alpineVhdxPath, vhdxCopy, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec)
    {
        std::cerr << "FAIL: Failed copying Alpine VHDX: " << ec.message() << "\n";
        return 1;
    }

    // Prepare host directory for live 9P DrvFs verification.
    const auto plan9HostDir = tmpRoot.path / "plan9_root";
    if (!test::WriteFileBytes(plan9HostDir / "hello.txt", "Hello from host via live 9P2000.L!\n"))
    {
        std::cerr << "FAIL: Failed seeding hello.txt in Plan9 host dir\n";
        return 1;
    }

    std::string posixPlan9Root;
    std::string guestPlan9BasePath;
#if defined(_WIN32)
    guestPlan9BasePath = TranslateWindowsPathToWslPath(utf8::FromPathStrict(plan9HostDir));
    if (guestPlan9BasePath.empty())
    {
        std::cout << "[SKIP] test_qemu_e2e: temp directory is not on a Windows drive letter\n";
        return 0;
    }
#else
    posixPlan9Root = utf8::FromPathStrict(plan9HostDir);
    guestPlan9BasePath = "/mnt/c";
#endif

    PathResolveOptions pathOpts{};
    pathOpts.dataDirOverride = dataDir;
    const PortablePaths paths = ResolvePortablePaths(pathOpts);
    std::string dirErr;
    if (!paths.EnsureDirectories(&dirErr))
    {
        std::cerr << "FAIL: EnsureDirectories failed: " << dirErr << "\n";
        return 1;
    }

    DistroStore store(paths.distrosJsonPath);
    store.EnsureDefaultDistro("Alpine", "distros/default", "ext4.vhdx", 0);
    std::string storeErr;
    if (!store.Save(&storeErr))
    {
        std::cerr << "FAIL: DistroStore::Save failed: " << storeErr << "\n";
        return 1;
    }

    PortableConfig cfg = PortableConfig::Defaults();
    cfg.memoryBytes = 512ull * 1024 * 1024;
    cfg.processors = 2;
    cfg.networkingMode = PortableNetworkingMode::Nat;
    cfg.localhostForwarding = true;
    cfg.drvfs = true;
    cfg.debugConsole = (std::getenv("WSL_PORTABLE_E2E_DEBUG") != nullptr);
    cfg.kernel = assets.kernelPath;
    cfg.backend = VmBackendMode::User;

    auto vmBackend = CreateQemuPortableVm();
    WslGuestSession session(std::move(vmBackend), paths, cfg, &store, /*isElevated=*/false);
    session.SetQemuRuntimeOverrides(
        utf8::FromPathStrict(assets.qemuExePath),
        utf8::FromPathStrict(assets.firmwareDir),
        utf8::FromPathStrict(assets.portableInitrdPath),
        posixPlan9Root);

    auto runScenario = [&](const char* name, auto&& fn) -> bool {
        const bool ok = fn();
        if (ok)
        {
            ++g_passed;
            std::cout << "[PASS] " << name << "\n";
        }
        else
        {
            std::cout << "[FAIL] " << name << "\n";
        }
        return ok;
    };

    if (runScenario("1. Boot & Shell Execution + Exit Codes", [&]() {
            return Scenario1_BootShellAndExitCodes(session);
        }))
    {
        (void)runScenario("2. Piped Stdin EOF", [&]() {
            return Scenario2_PipedStdinEof(session);
        });
        (void)runScenario("3. Interactive PTY + Live Resize", [&]() {
            return Scenario3_InteractivePtyAndLiveResize(session);
        });
        (void)runScenario("4. Live Linux 9P <-> C++ Plan9Server (/mnt/c)", [&]() {
            return Scenario4_LivePlan9DrvFs(session, plan9HostDir, guestPlan9BasePath);
        });
        (void)runScenario("5. Live LocalhostRelay TCP Forwarding", [&]() {
            return Scenario5_LiveLocalhostRelay(session);
        });
        (void)runScenario("6. Secondary Terminal WSLC Bridge (Concurrent)", [&]() {
            return Scenario6_SecondaryBridgeWslcConcurrent(session);
        });
        (void)runScenario("7. Clean Shutdown & VHDX/ext4 Integrity", [&]() {
            return Scenario7_CleanShutdownAndVhdxIntegrity(session, vhdxCopy, tmpRoot.path);
        });
    }
    else
    {
        (void)session.ShutdownVm(/*force=*/true);
    }

    std::cout << "test_qemu_e2e summary: " << g_passed << " passed, " << g_failures << " failed\n";
    return g_failures == 0 ? 0 : 1;
}
