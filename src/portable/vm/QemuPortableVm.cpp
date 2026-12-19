// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "QemuPortableVm.h"

#include "../common/DistroStore.h"
#include "../common/SocketUtils.h"
#include "../common/StringUtils.h"
#include "../common/Utf8.h"
#include "../session/Channel.h"
#include "../third_party/nlohmann/json.hpp"
#include "BridgeProtocol.h"
#include "Plan9Server.h"
#include "PortableVm.h"
#include "QemuInternal.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#ifdef SendMessage
#undef SendMessage
#endif
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace wsl::portable::vm {

namespace {

// ============================================================================
// Cross-Platform Socket, Randomness & Path Primitives
// ============================================================================

constexpr size_t kMaxDiagBufferBytes = 32u * 1024u;
constexpr uint32_t kBridgeHeaderReadTimeoutMs = 5000u;
constexpr uint32_t kBridgeClientConnectTimeoutMs = 15000u;
constexpr uint32_t kQmpCommandTimeoutMs = 10000u;
constexpr uint32_t kDeviceDeletedTimeoutMs = 5000u;
constexpr uint32_t kGracefulShutdownWaitMs = 8000u;

void ConfigureTcpSocket(NativeSocket sock) noexcept
{
    if (sock == kInvalidSocket)
    {
        return;
    }
#if defined(_WIN32)
    SetHandleInformation(reinterpret_cast<HANDLE>(sock), HANDLE_FLAG_INHERIT, 0);
#else
    const int fd = static_cast<int>(sock);
    const int flags = ::fcntl(fd, F_GETFD, 0);
    if (flags >= 0)
    {
        (void)::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
#endif
    sockets::SuppressSigPipe(sock);
    sockets::EnableOption(sock, IPPROTO_TCP, TCP_NODELAY);
}

bool SetNonBlocking(NativeSocket sock, bool nonBlocking) noexcept
{
#if defined(_WIN32)
    u_long mode = nonBlocking ? 1u : 0u;
    return ioctlsocket(static_cast<SOCKET>(sock), static_cast<long>(FIONBIO), &mode) == 0;
#else
    const int fd = static_cast<int>(sock);
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0)
    {
        return false;
    }
    const int newFlags = nonBlocking ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return ::fcntl(fd, F_SETFL, newFlags) == 0;
#endif
}

NativeSocket CreateTcpSocket() noexcept
{
#if defined(_WIN32)
    const auto handle = ::WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
#else
    int type = SOCK_STREAM;
#if defined(SOCK_CLOEXEC)
    type |= SOCK_CLOEXEC;
#endif
    const auto handle = ::socket(AF_INET, type, IPPROTO_TCP);
#endif
    const auto sock = static_cast<NativeSocket>(handle);
    ConfigureTcpSocket(sock);
    return sock;
}

enum class PollStatus : uint8_t
{
    Ready = 0,
    Timeout,
    Error,
};

PollStatus PollSocketReady(NativeSocket sock, bool forWrite, uint32_t timeoutMs) noexcept
{
    if (sock == kInvalidSocket)
    {
        return PollStatus::Error;
    }
#if defined(_WIN32)
    const SOCKET s = static_cast<SOCKET>(sock);
    fd_set fds{};
    FD_ZERO(&fds);
    fd_set errFds{};
    FD_ZERO(&errFds);
#if defined(_MSC_VER)
    __pragma(warning(push))
    __pragma(warning(disable : 4127))
#endif
    FD_SET(s, &fds);
    FD_SET(s, &errFds);
#if defined(_MSC_VER)
    __pragma(warning(pop))
#endif

    timeval tv{};
    tv.tv_sec = static_cast<long>(timeoutMs / 1000u);
    tv.tv_usec = static_cast<long>((timeoutMs % 1000u) * 1000u);

    const int rc = select(0, forWrite ? nullptr : &fds, forWrite ? &fds : nullptr, &errFds, &tv);
    if (rc == 0)
    {
        return PollStatus::Timeout;
    }
    if (rc == SOCKET_ERROR)
    {
        return PollStatus::Error;
    }
    return PollStatus::Ready;
#else
    struct pollfd pfd{};
    pfd.fd = static_cast<int>(sock);
    pfd.events = static_cast<short>(forWrite ? POLLOUT : POLLIN);
    const int waitMs = static_cast<int>(
        std::min<uint32_t>(timeoutMs, static_cast<uint32_t>(std::numeric_limits<int>::max())));
    for (;;)
    {
        const int rc = ::poll(&pfd, 1, waitMs);
        if (rc == 0)
        {
            return PollStatus::Timeout;
        }
        if (rc < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return PollStatus::Error;
        }
        return PollStatus::Ready;
    }
#endif
}

uint32_t RemainingBudgetMs(std::chrono::steady_clock::time_point deadline) noexcept
{
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline)
    {
        return 0;
    }
    const auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<uint32_t>(
        std::min<int64_t>(diff, static_cast<int64_t>(std::numeric_limits<uint32_t>::max())));
}

Result<void> SendAllWithDeadline(
    NativeSocket sock,
    const uint8_t* data,
    size_t len,
    std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* stopFlag = nullptr)
{
    size_t offset = 0;
    while (offset < len)
    {
        if (stopFlag != nullptr && stopFlag->load(std::memory_order_acquire))
        {
            return Result<void>::Fail(ErrorCode::Cancelled, "Socket send cancelled");
        }
        const uint32_t rem = RemainingBudgetMs(deadline);
        if (rem == 0)
        {
            return Result<void>::Fail(ErrorCode::Timeout, "Timed out writing to loopback socket");
        }
        const uint32_t slice = (stopFlag != nullptr) ? std::min<uint32_t>(rem, 100u) : rem;
        const PollStatus ps = PollSocketReady(sock, /*forWrite=*/true, slice);
        if (ps == PollStatus::Timeout)
        {
            continue;
        }
        if (ps == PollStatus::Error)
        {
            const int err = sockets::LastError();
            return Result<void>::Fail(
                ErrorCode::IoError,
                "Poll failed while sending on loopback socket (err " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        const int64_t n = sockets::SendChunk(sock, data + offset, len - offset);
        if (n <= 0)
        {
            const int err = sockets::LastError();
            return Result<void>::Fail(
                ErrorCode::IoError,
                "send() failed on loopback socket (err " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }
        offset += static_cast<size_t>(n);
    }
    return Result<void>::Success();
}

Result<void> RecvExactWithDeadline(
    NativeSocket sock,
    uint8_t* outBuf,
    size_t len,
    std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* stopFlag = nullptr)
{
    size_t offset = 0;
    while (offset < len)
    {
        if (stopFlag != nullptr && stopFlag->load(std::memory_order_acquire))
        {
            return Result<void>::Fail(ErrorCode::Cancelled, "Socket receive cancelled");
        }
        const uint32_t rem = RemainingBudgetMs(deadline);
        if (rem == 0)
        {
            return Result<void>::Fail(ErrorCode::Timeout, "Timed out reading from loopback socket");
        }
        const uint32_t slice = (stopFlag != nullptr) ? std::min<uint32_t>(rem, 100u) : rem;
        const PollStatus ps = PollSocketReady(sock, /*forWrite=*/false, slice);
        if (ps == PollStatus::Timeout)
        {
            continue;
        }
        if (ps == PollStatus::Error)
        {
            const int err = sockets::LastError();
            return Result<void>::Fail(
                ErrorCode::IoError,
                "Poll failed while reading loopback socket (err " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        const int64_t n = sockets::RecvChunk(sock, outBuf + offset, len - offset);
        if (n == 0)
        {
            return Result<void>::Fail(ErrorCode::ProtocolError, "Unexpected EOF on loopback socket");
        }
        if (n < 0)
        {
            const int err = sockets::LastError();
            return Result<void>::Fail(
                ErrorCode::IoError,
                "recv() failed on loopback socket (err " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }
        offset += static_cast<size_t>(n);
    }
    return Result<void>::Success();
}

Result<std::pair<NativeSocket, uint16_t>> BindLoopbackListener(int backlog)
{
    using Listener = Result<std::pair<NativeSocket, uint16_t>>;
    if (auto init = sockets::Initialize(); !init)
    {
        return Listener::Fail(init.Error());
    }

    NativeSocket sock = CreateTcpSocket();
    if (sock == kInvalidSocket)
    {
        const auto osErr = static_cast<uint32_t>(sockets::LastError());
        return Listener::Fail(
            ErrorCode::IoError,
            "Failed to create loopback TCP listener socket (err " + std::to_string(osErr) + ")",
            osErr);
    }

    const auto fail = [&](const char* operation) {
        const int err = sockets::LastError();
        session::CloseNativeSocket(sock);
        return Listener::Fail(
            ErrorCode::IoError,
            std::string(operation) + " failed (" + sockets::kErrorLabel + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    };

    const auto fd = static_cast<sockets::Handle>(sock);
#if !defined(_WIN32)
    sockets::EnableOption(sock, SOL_SOCKET, SO_REUSEADDR);
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sockets::Length len = sizeof(addr);
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&addr), len) != 0)
    {
        return fail("bind(127.0.0.1:0)");
    }
    if (::listen(fd, backlog) != 0)
    {
        return fail("listen(127.0.0.1:0)");
    }
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0)
    {
        return fail("getsockname()");
    }

    const uint16_t port = ntohs(addr.sin_port);
    if (port == 0)
    {
        session::CloseNativeSocket(sock);
        return Listener::Fail(ErrorCode::InternalError, "Loopback listener received ephemeral port 0");
    }

    return Listener::Success({sock, port});
}

NativeSocket AcceptRawSocket(NativeSocket listenSock) noexcept
{
#if defined(_WIN32)
    const auto handle = ::accept(static_cast<SOCKET>(listenSock), nullptr, nullptr);
#else
    int handle;
    do
    {
        handle = ::accept(static_cast<int>(listenSock), nullptr, nullptr);
    } while (handle < 0 && errno == EINTR);
#endif
    const auto sock = static_cast<NativeSocket>(handle);
    ConfigureTcpSocket(sock);
    return sock;
}

Result<uint64_t> GenerateCryptoToken64()
{
    uint64_t token = 0;
#if defined(_WIN32)
    const NTSTATUS st = BCryptGenRandom(
        nullptr,
        reinterpret_cast<PUCHAR>(&token),
        static_cast<ULONG>(sizeof(token)),
        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0)
    {
        return Result<uint64_t>::Fail(
            ErrorCode::InternalError,
            "BCryptGenRandom failed generating bridge token",
            static_cast<uint32_t>(st));
    }
#else
    const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        uint8_t* dst = reinterpret_cast<uint8_t*>(&token);
        size_t got = 0;
        while (got < sizeof(token))
        {
            const ssize_t n = ::read(fd, dst + got, sizeof(token) - got);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                break;
            }
            if (n == 0)
            {
                break;
            }
            got += static_cast<size_t>(n);
        }
        ::close(fd);
        if (got != sizeof(token))
        {
            return Result<uint64_t>::Fail(
                ErrorCode::InternalError, "Short read from /dev/urandom generating bridge token");
        }
    }
    else
    {
        std::random_device rd;
        token = (static_cast<uint64_t>(rd()) << 32) | static_cast<uint64_t>(rd());
    }
#endif
    if (token == 0)
    {
        token = 1;
    }
    return Result<uint64_t>::Success(token);
}

bool ConstantTimeEqual64(uint64_t a, uint64_t b) noexcept
{
    volatile uint64_t diff = a ^ b;
    return diff == 0;
}

// ============================================================================
// Loopback TCP Bridge (127.0.0.1:0 — zero Firewall prompts)
// ============================================================================

class LoopbackBridge final : public qemu_internal::ILoopbackBridge
{
public:
    explicit LoopbackBridge(std::function<void(NativeSocket)> plan9Handler = {})
        : m_plan9Handler(std::move(plan9Handler))
    {
        m_acceptQueues.try_emplace(proto::kUtilityVmInitPort);
    }

    ~LoopbackBridge() override
    {
        Stop();
    }

    LoopbackBridge(const LoopbackBridge&) = delete;
    LoopbackBridge& operator=(const LoopbackBridge&) = delete;

    Result<void> Start() override
    {
        if (m_started.load(std::memory_order_acquire))
        {
            return Result<void>::Success();
        }

        auto tokRes = GenerateCryptoToken64();
        if (!tokRes)
        {
            return Result<void>::Fail(tokRes.Error());
        }

        auto bindRes = BindLoopbackListener(128);
        if (!bindRes)
        {
            return Result<void>::Fail(bindRes.Error());
        }

        m_token = tokRes.Value();
        m_listenSock = bindRes.Value().first;
        m_port = bindRes.Value().second;
        m_stop.store(false, std::memory_order_release);
        m_vmExited.store(false, std::memory_order_release);
        m_started.store(true, std::memory_order_release);

        m_acceptThread = std::thread([this]() { AcceptLoop(); });
        return Result<void>::Success();
    }

    void NotifyVmExited() noexcept override
    {
        {
            std::scoped_lock lock(m_acceptMutex, m_controlMutex);
            m_vmExited.store(true, std::memory_order_release);
            for (auto& [id, pending] : m_pendingReverseConns)
            {
                (void)id;
                pending.cancelled = true;
                pending.cv.notify_one();
            }
        }
        m_acceptCv.notify_all();
        m_controlCv.notify_all();
    }

    void ResetVmExited() noexcept override
    {
        std::scoped_lock lock(m_acceptMutex, m_controlMutex);
        m_vmExited.store(false, std::memory_order_release);
    }

    void Stop() noexcept override
    {
        if (!m_started.exchange(false, std::memory_order_acq_rel))
        {
            return;
        }

        m_stop.store(true, std::memory_order_release);
        NotifyVmExited();

        // The accept thread owns the listener until joined. Shutdown wakes it without
        // closing a descriptor while poll() is active.
        sockets::Shutdown(m_listenSock);
        {
            std::lock_guard lock(m_controlMutex);
            if (m_control)
            {
                sockets::Shutdown(m_control->socket);
            }
        }

        // Shut down any active WSLC splice sockets so pump threads exit immediately.
        {
            std::lock_guard<std::mutex> lock(m_spliceSocketsMutex);
            for (NativeSocket s : m_activeSpliceSockets)
            {
                sockets::Shutdown(s);
            }
        }

        // Join AcceptLoop FIRST so no new worker threads can be spawned afterward.
        if (m_acceptThread.joinable())
        {
            m_acceptThread.join();
        }

        // Only the accept thread adds/reaps workers. Once joined, we own the list.
        for (auto& worker : m_workers)
        {
            worker.thread.join();
        }
        m_workers.clear();

        session::CloseNativeSocket(m_listenSock);
        {
            std::lock_guard lock(m_controlMutex);
            m_control.reset();
        }

        // Close any queued unaccepted host-port sockets.
        {
            std::lock_guard<std::mutex> lock(m_acceptMutex);
            for (auto& [port, queue] : m_acceptQueues)
            {
                (void)port;
                for (auto& socket : queue)
                {
                    session::CloseNativeSocket(socket);
                }
                queue.clear();
            }
        }
    }

    uint16_t Port() const noexcept override
    {
        return m_port;
    }

    uint64_t Token() const noexcept override
    {
        return m_token;
    }

    bool IsControlConnected() const noexcept override
    {
        std::lock_guard lock(m_controlMutex);
        return m_control && !m_stop.load(std::memory_order_acquire);
    }

    void AllowHostPort(uint32_t hostPort) override
    {
        std::lock_guard<std::mutex> lock(m_acceptMutex);
        m_acceptQueues.try_emplace(hostPort);
    }

    Result<NativeSocket> AcceptHostPort(uint32_t hostPort, uint32_t timeoutMs) override
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        std::unique_lock<std::mutex> lock(m_acceptMutex);

        // Waiting for a port must never enable it.
        const bool ready = m_acceptCv.wait_until(lock, deadline, [&] {
            const auto it = m_acceptQueues.find(hostPort);
            return m_stop || m_vmExited || (it != m_acceptQueues.end() && !it->second.empty());
        });
        if (!ready)
        {
            return Result<NativeSocket>::Fail(
                ErrorCode::Timeout,
                "Timed out waiting for guest bridge connection on host port " + std::to_string(hostPort));
        }

        auto it = m_acceptQueues.find(hostPort);
        if (it == m_acceptQueues.end() || it->second.empty())
        {
            return Result<NativeSocket>::Fail(
                ErrorCode::Cancelled,
                "VM exited while waiting for guest bridge connection on host port " + std::to_string(hostPort));
        }
        NativeSocket socket = it->second.front();
        it->second.pop_front();
        return Result<NativeSocket>::Success(socket);
    }

    Result<NativeSocket> ConnectGuestPort(uint32_t guestPort, uint32_t timeoutMs) override
    {
        if (!IsGuestPort(guestPort))
        {
            return Result<NativeSocket>::Fail(
                ErrorCode::InvalidArgument, "Invalid guest virtual port " + std::to_string(guestPort));
        }
        return Connect(QueueRequest(guestPort), timeoutMs);
    }

private:
    struct ControlSocket
    {
        explicit ControlSocket(NativeSocket sock) : socket(sock) {}
        ~ControlSocket() { session::CloseNativeSocket(socket); }

        NativeSocket socket;
    };

    struct PendingReverseConn
    {
        std::condition_variable cv;
        NativeSocket socket = kInvalidSocket;
        bool cancelled = false;
    };

    struct WorkerSlot
    {
        std::thread thread;
        std::shared_ptr<std::atomic<bool>> finished;
    };

    static bool IsGuestPort(uint32_t port) noexcept
    {
        // The high bit is reserved for reverse connections and the control port.
        return port != 0 && (port & kBridgeReverseConnBit) == 0;
    }

    BridgeConnectRequest QueueRequest(uint32_t guestPort)
    {
        std::lock_guard lock(m_controlMutex);
        // Keep IDs in [0x80000001, 0xFFFFFFFD], excluding the control and invalid ports.
        const uint32_t connId = m_nextConnId++;
        if (m_nextConnId == kBridgeControlPort)
        {
            m_nextConnId = kBridgeReverseConnBit + 1u;
        }
        m_requestOrder.push_back(connId);
        return {connId, guestPort};
    }

    Result<NativeSocket> Connect(const BridgeConnectRequest& req, uint32_t timeoutMs)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        const auto cancelledError = [&] {
            return Result<NativeSocket>::Fail(
                ErrorCode::Cancelled,
                "Bridge reverse-connect cancelled for guest port " + std::to_string(req.guestPort));
        };
        std::unique_lock lock(m_controlMutex);
        // Serialize just the 8-byte control writes. Workers may start out of order,
        // and the guest may dial the reverse connections back in any order.
        const bool ready = m_controlCv.wait_until(lock, deadline, [&] {
            return m_stop || (m_control ? m_requestOrder.front() == req.connId : m_vmExited.load());
        });
        if (!ready || m_stop || !m_control)
        {
            std::erase(m_requestOrder, req.connId);
            m_controlCv.notify_all();
            if (!ready)
            {
                return Result<NativeSocket>::Fail(
                    ErrorCode::Timeout,
                    "Timed out waiting for guest bridge control channel before connecting guest port " +
                        std::to_string(req.guestPort));
            }
            if (m_control)
            {
                return cancelledError();
            }
            return Result<NativeSocket>::Fail(
                ErrorCode::NotRunning, "Bridge control channel unavailable (VM stopped)");
        }

        // The caller owns this entry until it stops waiting. Delivery and timeout
        // both take m_controlMutex, so a late socket cannot race with removal.
        auto& pending = m_pendingReverseConns[req.connId];
        // On a live control channel the write deadline takes precedence over VM exit.
        pending.cancelled = m_vmExited.load();
        auto control = m_control;
        lock.unlock();
        auto sent = SendAllWithDeadline(
            control->socket, reinterpret_cast<const uint8_t*>(&req), sizeof(req), deadline, &m_stop);
        control.reset();
        lock.lock();
        m_requestOrder.pop_front();
        m_controlCv.notify_all();

        if (!sent)
        {
            session::CloseNativeSocket(pending.socket);
            m_pendingReverseConns.erase(req.connId);
            return Result<NativeSocket>::Fail(
                sent.Error().code,
                "Failed sending bridge reverse-connect request for guest port " +
                    std::to_string(req.guestPort) + ": " + sent.Error().message,
                sent.Error().osError);
        }

        pending.cv.wait_until(lock, deadline, [&] { return pending.socket != kInvalidSocket || pending.cancelled; });
        const NativeSocket socket = pending.socket;
        const bool cancelled = pending.cancelled;
        m_pendingReverseConns.erase(req.connId);
        if (socket != kInvalidSocket)
        {
            return Result<NativeSocket>::Success(socket);
        }
        if (cancelled)
        {
            return cancelledError();
        }
        return Result<NativeSocket>::Fail(
            ErrorCode::Timeout,
            "Timed out waiting for guest reverse-connect on guest port " + std::to_string(req.guestPort));
    }

    void SpawnTrackedWorker(std::function<void()> fn)
    {
        // Only the accept thread touches this list until Stop() joins it.
        for (auto& worker : m_workers)
        {
            if (worker.finished->load(std::memory_order_acquire))
            {
                worker.thread.join();
            }
        }
        std::erase_if(m_workers, [](const WorkerSlot& worker) { return !worker.thread.joinable(); });

        auto finished = std::make_shared<std::atomic<bool>>(false);
        std::thread thread([task = std::move(fn), finished]() {
            task();
            finished->store(true, std::memory_order_release);
        });
        m_workers.push_back({std::move(thread), std::move(finished)});
    }

    void PumpOneWay(NativeSocket src, NativeSocket dst) noexcept
    {
        std::array<uint8_t, 16384> buf{};
        while (!m_stop.load(std::memory_order_acquire))
        {
            const PollStatus ps = PollSocketReady(src, /*forWrite=*/false, 100u);
            if (ps == PollStatus::Timeout)
            {
                continue;
            }
            if (ps == PollStatus::Error)
            {
                break;
            }
            const int64_t n = sockets::RecvChunk(src, buf.data(), buf.size());
            if (n <= 0)
            {
                // Clean EOF (n == 0) or peer reset: propagate half-close FIN downstream.
                break;
            }
            size_t sent = 0;
            const size_t total = static_cast<size_t>(n);
            bool sendFailed = false;
            while (sent < total && !m_stop.load(std::memory_order_acquire))
            {
                const PollStatus wps = PollSocketReady(dst, /*forWrite=*/true, 100u);
                if (wps == PollStatus::Timeout)
                {
                    continue;
                }
                if (wps == PollStatus::Error)
                {
                    sendFailed = true;
                    break;
                }
                const int64_t w = sockets::SendChunk(dst, buf.data() + sent, total - sent);
                if (w <= 0)
                {
                    sendFailed = true;
                    break;
                }
                sent += static_cast<size_t>(w);
            }
            if (sendFailed)
            {
                break;
            }
        }
        // Preserve TCP half-close semantics (piped stdin EOF & stdout drain).
        sockets::Shutdown(dst, sockets::kShutdownWrite);
    }

    void HandleClientSplice(NativeSocket clientSock, const BridgeConnectRequest& request) noexcept
    {
        auto guestRes = Connect(request, kBridgeClientConnectTimeoutMs);
        if (!guestRes)
        {
            session::CloseNativeSocket(clientSock);
            return;
        }
        NativeSocket guestSock = guestRes.Value();

        {
            std::lock_guard<std::mutex> lock(m_spliceSocketsMutex);
            m_activeSpliceSockets.insert(clientSock);
            m_activeSpliceSockets.insert(guestSock);
        }

        // Run both directions concurrently so full-duplex bulk transfers never deadlock
        // and each side's half-close FIN propagates cleanly while the reverse side drains.
        std::thread guestToClient([this, guestSock, clientSock]() {
            PumpOneWay(guestSock, clientSock);
        });
        PumpOneWay(clientSock, guestSock);
        guestToClient.join();

        {
            std::lock_guard<std::mutex> lock(m_spliceSocketsMutex);
            m_activeSpliceSockets.erase(clientSock);
            m_activeSpliceSockets.erase(guestSock);
        }

        session::CloseNativeSocket(clientSock);
        session::CloseNativeSocket(guestSock);
    }

    void DispatchAcceptedSocket(NativeSocket clientSock)
    {
        BridgeConnHeader hdr{};
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kBridgeHeaderReadTimeoutMs);
        auto rx = RecvExactWithDeadline(
            clientSock,
            reinterpret_cast<uint8_t*>(&hdr),
            sizeof(hdr),
            deadline,
            &m_stop);
        if (!rx || !ConstantTimeEqual64(hdr.token, m_token))
        {
            session::CloseNativeSocket(clientSock);
            return;
        }

        if (hdr.magic == kBridgeMagicGuest)
        {
            // Check kBridgeControlPort (0xFFFFFFFE) BEFORE kBridgeReverseConnBit (0x80000000)!
            if (hdr.targetPort == kBridgeControlPort)
            {
                // Keep the old descriptor alive through any in-flight control write.
                auto control = std::make_shared<ControlSocket>(clientSock);
                {
                    std::lock_guard lock(m_controlMutex);
                    m_control.swap(control);
                }
                if (control)
                {
                    sockets::Shutdown(control->socket);
                }
                m_controlCv.notify_all();
                return;
            }

            if ((hdr.targetPort & kBridgeReverseConnBit) != 0)
            {
                std::lock_guard lock(m_controlMutex);
                auto it = m_pendingReverseConns.find(hdr.targetPort);
                if (it == m_pendingReverseConns.end() || it->second.cancelled || it->second.socket != kInvalidSocket)
                {
                    session::CloseNativeSocket(clientSock);
                    return;
                }
                it->second.socket = clientSock;
                it->second.cv.notify_one();
                return;
            }

            if (hdr.targetPort == proto::kUtilityVmPlan9DrvFsPort ||
                hdr.targetPort == proto::kUtilityVmPlan9DrvFsAdminPort)
            {
                if (m_plan9Handler)
                {
                    SpawnTrackedWorker([handler = m_plan9Handler, clientSock]() {
                        handler(clientSock);
                    });
                }
                else
                {
                    session::CloseNativeSocket(clientSock);
                }
                return;
            }

            // Standard host-listening port (50000 or explicitly allowed via StartHvSocketListener).
            {
                std::lock_guard<std::mutex> lock(m_acceptMutex);
                const auto it = m_acceptQueues.find(hdr.targetPort);
                if (it == m_acceptQueues.end())
                {
                    session::CloseNativeSocket(clientSock);
                    return;
                }
                it->second.push_back(clientSock);
            }
            m_acceptCv.notify_all();
            return;
        }

        if (hdr.magic == kBridgeMagicClient && IsGuestPort(hdr.targetPort))
        {
            // The guest assigns stdin, stdout, stderr, terminal and control by connection order.
            // Reserve that order here, but never wait for the guest on the accept thread.
            SpawnTrackedWorker([this, clientSock, request = QueueRequest(hdr.targetPort)]() {
                HandleClientSplice(clientSock, request);
            });
            return;
        }

        session::CloseNativeSocket(clientSock);
    }

    void AcceptLoop() noexcept
    {
        while (!m_stop.load(std::memory_order_acquire))
        {
            if (PollSocketReady(m_listenSock, /*forWrite=*/false, 100u) != PollStatus::Ready)
            {
                continue;
            }

            NativeSocket clientSock = AcceptRawSocket(m_listenSock);
            if (clientSock == kInvalidSocket)
            {
                continue;
            }
            DispatchAcceptedSocket(clientSock);
        }
    }

    std::function<void(NativeSocket)> m_plan9Handler;

    std::atomic<bool> m_started{false};
    std::atomic<bool> m_stop{false};
    std::atomic<bool> m_vmExited{false};

    uint16_t m_port = 0;
    uint64_t m_token = 0;

    NativeSocket m_listenSock = kInvalidSocket;
    std::thread m_acceptThread;

    mutable std::mutex m_controlMutex;
    std::condition_variable m_controlCv;
    std::shared_ptr<ControlSocket> m_control;
    uint32_t m_nextConnId = kBridgeReverseConnBit + 1u;
    std::deque<uint32_t> m_requestOrder;
    std::unordered_map<uint32_t, PendingReverseConn> m_pendingReverseConns;

    std::mutex m_acceptMutex;
    std::condition_variable m_acceptCv;
    std::unordered_map<uint32_t, std::deque<NativeSocket>> m_acceptQueues;

    std::vector<WorkerSlot> m_workers;

    std::mutex m_spliceSocketsMutex;
    std::unordered_set<NativeSocket> m_activeSpliceSockets;
};

// ============================================================================
// QMP Client (Newline-Delimited JSON over Loopback TCP)
// ============================================================================

class QmpClient
{
public:
    QmpClient() = default;
    ~QmpClient()
    {
        Close();
    }

    QmpClient(const QmpClient&) = delete;
    QmpClient& operator=(const QmpClient&) = delete;

    void AttachSocket(NativeSocket sock)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        CloseLocked();
        m_sock = sock;
    }

    void Close() noexcept
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        CloseLocked();
    }

    bool IsConnected() const noexcept
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_sock != kInvalidSocket;
    }

    Result<void> Handshake(uint32_t timeoutMs, const std::atomic<bool>& stopFlag)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

        // 1. Read QMP greeting.
        for (;;)
        {
            std::string line;
            auto res = ReadLineLocked(line, deadline, stopFlag);
            if (!res)
            {
                return res;
            }
            auto parsed = qemu_internal::ParseQmpMessage(line);
            if (parsed && parsed->isGreeting)
            {
                break;
            }
        }

        // 2. Negotiate capabilities.
        return ExecuteCommandLocked(qemu_internal::BuildQmpCapabilitiesJson(), deadline, stopFlag);
    }

    Result<std::string> QueryEnabledAccelerator(uint32_t timeoutMs, const std::atomic<bool>& stopFlag)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

        nlohmann::json ret;
        auto res = ExecuteCommandLocked(
            qemu_internal::BuildQmpQueryAcceleratorsJson(), deadline, stopFlag, &ret);
        if (!res)
        {
            return Result<std::string>::Fail(res.Error());
        }
        if (ret.is_object() && ret.contains("enabled") && ret["enabled"].is_string())
        {
            return Result<std::string>::Success(ret["enabled"].get<std::string>());
        }
        return Result<std::string>::Fail(ErrorCode::ProtocolError, "query-accelerators missing 'enabled' field");
    }

    Result<void> AttachScsiVhdx(
        uint32_t lun,
        std::string_view vhdxPathUtf8,
        bool readOnly,
        const std::atomic<bool>& stopFlag)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_sock == kInvalidSocket)
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "QMP channel is not connected");
        }

        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kQmpCommandTimeoutMs);

        auto addBlockRes = ExecuteCommandLocked(
            qemu_internal::BuildQmpBlockdevAddJson(lun, vhdxPathUtf8, readOnly), deadline, stopFlag);
        if (!addBlockRes)
        {
            return Result<void>::Fail(
                ErrorCode::VmBootFailed,
                "QMP blockdev-add failed for LUN " + std::to_string(lun) + ": " + addBlockRes.Error().message);
        }

        auto addDevRes = ExecuteCommandLocked(
            qemu_internal::BuildQmpDeviceAddScsiJson(lun), deadline, stopFlag);
        if (!addDevRes)
        {
            // Roll back the blockdev so QEMU does not keep the VHDX handle locked.
            const auto rbDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3000u);
            (void)ExecuteCommandLocked(qemu_internal::BuildQmpBlockdevDelJson(lun), rbDeadline, stopFlag);
            return Result<void>::Fail(
                ErrorCode::VmBootFailed,
                "QMP device_add (scsi-hd) failed for LUN " + std::to_string(lun) + ": " +
                    addDevRes.Error().message);
        }

        return Result<void>::Success();
    }

    Result<void> DetachScsiVhdx(uint32_t lun, const std::atomic<bool>& stopFlag)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_sock == kInvalidSocket)
        {
            return Result<void>::Success();
        }

        // Only this device_del can be pending while we hold the QMP lock. Its
        // DEVICE_DELETED event can arrive either before or after the command reply.
        std::string pendingDevice = "wsl-scsi-" + std::to_string(lun);
        const auto cmdDeadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kQmpCommandTimeoutMs);
        auto delDevRes = ExecuteCommandLocked(
            qemu_internal::BuildQmpDeviceDelScsiJson(lun), cmdDeadline, stopFlag, nullptr, &pendingDevice);

        if (delDevRes && !pendingDevice.empty())
        {
            const auto evDeadline =
                std::chrono::steady_clock::now() + std::chrono::milliseconds(kDeviceDeletedTimeoutMs);
            std::string line;
            while (ReadLineLocked(line, evDeadline, stopFlag))
            {
                auto parsed = qemu_internal::ParseQmpMessage(line);
                if (parsed && parsed->eventName == "DEVICE_DELETED" && parsed->eventDeviceId == pendingDevice)
                {
                    break;
                }
            }
        }

        // Release the VHDX file handle cleanly.
        const auto blkDeadline =
            std::chrono::steady_clock::now() + std::chrono::milliseconds(kQmpCommandTimeoutMs);
        auto delBlkRes = ExecuteCommandLocked(
            qemu_internal::BuildQmpBlockdevDelJson(lun), blkDeadline, stopFlag);

        if (!delDevRes)
        {
            return delDevRes;
        }
        return delBlkRes;
    }

    void SendQuitBestEffort(uint32_t timeoutMs) noexcept
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_sock == kInvalidSocket)
        {
            return;
        }
        const std::string cmd = qemu_internal::BuildQmpQuitJson() + "\n";
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        (void)SendAllWithDeadline(
            m_sock,
            reinterpret_cast<const uint8_t*>(cmd.data()),
            cmd.size(),
            deadline,
            nullptr);
    }

private:
    void CloseLocked() noexcept
    {
        sockets::Shutdown(m_sock);
        session::CloseNativeSocket(m_sock);
        m_readBuf.clear();
    }

    Result<void> ReadLineLocked(
        std::string& lineOut,
        std::chrono::steady_clock::time_point deadline,
        const std::atomic<bool>& stopFlag)
    {
        lineOut.clear();
        for (;;)
        {
            const size_t nl = m_readBuf.find('\n');
            if (nl != std::string::npos)
            {
                lineOut.assign(m_readBuf, 0, nl);
                if (!lineOut.empty() && lineOut.back() == '\r')
                {
                    lineOut.pop_back();
                }
                m_readBuf.erase(0, nl + 1);
                if (lineOut.empty())
                {
                    continue;
                }
                return Result<void>::Success();
            }

            if (m_sock == kInvalidSocket)
            {
                return Result<void>::Fail(ErrorCode::NotRunning, "QMP socket closed");
            }
            if (stopFlag.load(std::memory_order_acquire))
            {
                return Result<void>::Fail(ErrorCode::Cancelled, "QMP read cancelled (VM exited)");
            }
            const uint32_t rem = RemainingBudgetMs(deadline);
            if (rem == 0)
            {
                return Result<void>::Fail(ErrorCode::Timeout, "Timed out waiting for QMP response");
            }

            const PollStatus ps = PollSocketReady(m_sock, /*forWrite=*/false, std::min<uint32_t>(rem, 50u));
            if (ps == PollStatus::Timeout)
            {
                continue;
            }
            if (ps == PollStatus::Error)
            {
                return Result<void>::Fail(ErrorCode::IoError, "QMP socket poll error");
            }

            std::array<uint8_t, 4096> tmp{};
            const int64_t n = sockets::RecvChunk(m_sock, tmp.data(), tmp.size());
            if (n == 0)
            {
                return Result<void>::Fail(ErrorCode::NotRunning, "QMP connection closed by QEMU");
            }
            if (n < 0)
            {
                const int err = sockets::LastError();
                return Result<void>::Fail(
                    ErrorCode::IoError,
                    "QMP recv() failed (err " + std::to_string(err) + ")",
                    static_cast<uint32_t>(err));
            }
            m_readBuf.append(reinterpret_cast<const char*>(tmp.data()), static_cast<size_t>(n));
            if (m_readBuf.size() > 1024u * 1024u)
            {
                return Result<void>::Fail(ErrorCode::ProtocolError, "QMP response exceeded 1 MiB safety cap");
            }
        }
    }

    Result<void> ExecuteCommandLocked(
        std::string payload,
        std::chrono::steady_clock::time_point deadline,
        const std::atomic<bool>& stopFlag,
        nlohmann::json* returnOut = nullptr,
        std::string* pendingDevice = nullptr)
    {
        if (m_sock == kInvalidSocket)
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "QMP socket is not connected");
        }

        payload.push_back('\n');

        auto sendRes = SendAllWithDeadline(
            m_sock,
            reinterpret_cast<const uint8_t*>(payload.data()),
            payload.size(),
            deadline,
            &stopFlag);
        if (!sendRes)
        {
            return sendRes;
        }

        for (;;)
        {
            std::string line;
            auto readRes = ReadLineLocked(line, deadline, stopFlag);
            if (!readRes)
            {
                return readRes;
            }

            try
            {
                const auto j = nlohmann::json::parse(line);
                if (!j.is_object())
                {
                    continue;
                }
                if (j.contains("event") && j["event"].is_string())
                {
                    if (pendingDevice && j["event"] == "DEVICE_DELETED" && j.contains("data") &&
                        j["data"].contains("device") && j["data"]["device"] == *pendingDevice)
                    {
                        pendingDevice->clear();
                    }
                    continue;
                }
                if (j.contains("return"))
                {
                    if (returnOut)
                    {
                        *returnOut = j["return"];
                    }
                    return Result<void>::Success();
                }
                if (j.contains("error") && j["error"].is_object())
                {
                    std::string errClass = j["error"].value("class", std::string("GenericError"));
                    std::string errDesc = j["error"].value("desc", std::string("Unknown QMP error"));
                    return Result<void>::Fail(
                        ErrorCode::VmBootFailed, errClass + ": " + errDesc);
                }
            }
            catch (...)
            {
                return Result<void>::Fail(
                    ErrorCode::ProtocolError, "Malformed JSON line from QMP: " + line);
            }
        }
    }

    mutable std::mutex m_mutex;
    NativeSocket m_sock = kInvalidSocket;
    std::string m_readBuf;
};

// ============================================================================
// QemuPortableVm Implementation
// ============================================================================

class QemuPortableVm final : public IPortableVm
{
public:
    QemuPortableVm() = default;
    ~QemuPortableVm() override
    {
        (void)Shutdown(true);
    }

    QemuPortableVm(const QemuPortableVm&) = delete;
    QemuPortableVm& operator=(const QemuPortableVm&) = delete;

    Result<void> Start(const VmConfig& config) override
    {
        std::lock_guard<std::mutex> lock(m_lifecycleMutex);
        if (m_running.load(std::memory_order_acquire))
        {
            return Result<void>::Fail(ErrorCode::AlreadyExists, "QEMU portable VM is already running");
        }

        if (auto sockInit = sockets::Initialize(); !sockInit)
        {
            return sockInit;
        }

        // Resolve runtime assets (kernel, portable initrd, QEMU binary, firmware directory).
        const std::filesystem::path kernelPath = detail::ToAbsolutePath(config.kernelPath);
        std::filesystem::path initrdPath = !config.portableInitrdPath.empty()
                                               ? detail::ToAbsolutePath(utf8::ToPath(config.portableInitrdPath))
                                               : detail::ToAbsolutePath(config.initrdPath);
        std::string qemuExeStr = config.qemuExePath;
        std::string firmwareDirStr = config.qemuFirmwareDir;

        if (qemuExeStr.empty() || initrdPath.empty())
        {
            PathResolveOptions pathOpts{};
            if (!config.dataDir.empty())
            {
                pathOpts.dataDirOverride = config.dataDir;
            }
            const PortablePaths paths = ResolvePortablePaths(pathOpts);
            std::string foundExe;
            std::string foundFw;
            std::string foundInitrd;
            if (HasQemuRuntime(paths, foundExe, foundFw, foundInitrd))
            {
                if (qemuExeStr.empty())
                {
                    qemuExeStr = std::move(foundExe);
                }
                if (firmwareDirStr.empty())
                {
                    firmwareDirStr = std::move(foundFw);
                }
                if (initrdPath.empty())
                {
                    initrdPath = detail::ToAbsolutePath(utf8::ToPath(foundInitrd));
                }
            }
        }

        std::error_code ec;
        if (!std::filesystem::is_regular_file(kernelPath, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound, "Linux kernel image not found: " + utf8::FromPath(kernelPath));
        }
        if (!std::filesystem::is_regular_file(initrdPath, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound, "Portable initrd image not found: " + utf8::FromPath(initrdPath));
        }
        if (qemuExeStr.empty())
        {
            return Result<void>::Fail(
                ErrorCode::FeatureUnavailable,
                "QEMU runtime binary (qemu-system-x86_64) was not found");
        }

        const std::filesystem::path qemuExePath = detail::ToAbsolutePath(utf8::ToPath(qemuExeStr));
        if (!std::filesystem::is_regular_file(qemuExePath, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound, "QEMU binary not found: " + utf8::FromPath(qemuExePath));
        }

        if (firmwareDirStr.empty())
        {
            const auto siblingBios = qemuExePath.parent_path() / "bios-256k.bin";
            if (std::filesystem::is_regular_file(siblingBios, ec))
            {
                firmwareDirStr = utf8::FromPath(qemuExePath.parent_path());
            }
        }
        else
        {
            firmwareDirStr = utf8::FromPath(detail::ToAbsolutePath(utf8::ToPath(firmwareDirStr)));
        }

        // Prepare VM metadata & networking config.
        {
            std::lock_guard<std::mutex> stateLock(m_stateMutex);
            m_vmGuid = GenerateRandomGuid();
            m_backendName = "qemu-tcg";
            m_networkConfig = NetworkConfig{};
            m_networkConfig.mode = config.networkingMode;
            if (config.networkingMode == PortableNetworkingMode::Nat)
            {
                m_networkConfig.ipAddress = "10.0.2.15";
                m_networkConfig.prefixLength = 24;
                m_networkConfig.gatewayAddress = kBridgeSlirpNatHostIp;
                m_networkConfig.dnsServers = {"10.0.2.3"};
            }
            m_debugConsole.store(config.debugConsole, std::memory_order_release);
        }

        // Start Plan9Server (when DrvFs enabled) and loopback TCP bridge BEFORE launching QEMU.
        std::shared_ptr<Plan9Server> plan9Server;
        std::function<void(NativeSocket)> plan9Dispatch;
        if (config.drvfs)
        {
            plan9Server = std::make_shared<Plan9Server>(config.posixPlan9Root);
            plan9Dispatch = [plan9Server](NativeSocket sock) {
                plan9Server->HandleConnection(sock);
            };
        }

        auto bridge = std::make_shared<LoopbackBridge>(std::move(plan9Dispatch));
        if (auto bridgeRes = bridge->Start(); !bridgeRes)
        {
            TeardownAllLocked(/*force=*/true);
            return bridgeRes;
        }
        {
            std::lock_guard<std::mutex> stateLock(m_stateMutex);
            m_plan9Server = std::move(plan9Server);
            m_bridge = bridge;
        }

        qemu_internal::QemuLaunchSpec spec{};
        spec.config = config;
        spec.config.kernelPath = kernelPath;
        spec.qemuExe = utf8::FromPath(qemuExePath);
        spec.firmwareDir = firmwareDirStr;
        spec.initrdPath = utf8::FromPath(initrdPath);
        spec.bridgePort = bridge->Port();
        spec.bridgeToken = bridge->Token();

        // Try hardware-assisted accel first on Windows (WHPX -> TCG) and Linux (KVM -> TCG),
        // with automatic TCG-only retry if QEMU exits immediately before QMP connects.
#if defined(_WIN32) || defined(__linux__)
        const int maxAttempts = 2;
#else
        const int maxAttempts = 1;
#endif
        std::string lastError;
        uint32_t lastOsError = 0;

        for (int attempt = 0; attempt < maxAttempts; ++attempt)
        {
            spec.forceTcg = (attempt > 0);
            auto launchRes = LaunchAndHandshakeQmpLocked(spec, qemuExePath);
            if (launchRes.Ok())
            {
                m_running.store(true, std::memory_order_release);
                return Result<void>::Success();
            }

            lastError = launchRes.Error().message;
            lastOsError = launchRes.Error().osError;
            CleanupProcessAndQmpLocked(/*force=*/true);
        }

        TeardownAllLocked(/*force=*/true);
        return Result<void>::Fail(ErrorCode::VmBootFailed, lastError, lastOsError);
    }

    bool IsRunning() const noexcept override
    {
        return m_running.load(std::memory_order_acquire) && !m_vmExited.load(std::memory_order_acquire);
    }

    proto::Guid GetVmId() const noexcept override
    {
        std::lock_guard<std::mutex> lock(m_stateMutex);
        return m_vmGuid;
    }

    NetworkConfig GetNetworkConfig() const override
    {
        std::lock_guard<std::mutex> lock(m_stateMutex);
        return m_networkConfig;
    }

    std::string BackendName() const override
    {
        std::lock_guard<std::mutex> lock(m_stateMutex);
        return m_backendName;
    }

    ClientTransportInfo GetClientTransportInfo() const override
    {
        ClientTransportInfo info{};
        info.mode = "tcp-bridge";
        if (const auto bridge = CurrentBridge())
        {
            info.bridgePort = bridge->Port();
            info.bridgeToken = bridge->Token();
        }
        return info;
    }

    Result<void> StartHvSocketListener(uint32_t hostPort) override
    {
        const auto bridge = CurrentBridge();
        if (!bridge)
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "QEMU bridge is not started");
        }
        if (hostPort != proto::kUtilityVmPlan9DrvFsPort && hostPort != proto::kUtilityVmPlan9DrvFsAdminPort)
        {
            bridge->AllowHostPort(hostPort);
        }
        return Result<void>::Success();
    }

    Result<NativeSocket> AcceptHvSocket(uint32_t hostPort, uint32_t timeoutMs) override
    {
        const auto bridge = CurrentBridge();
        if (!bridge)
        {
            return Result<NativeSocket>::Fail(ErrorCode::NotRunning, "QEMU bridge is not running");
        }
        auto res = bridge->AcceptHostPort(hostPort, timeoutMs);
        if (!res)
        {
            const std::string diag = FormatDiagSuffix();
            if (!diag.empty())
            {
                return Result<NativeSocket>::Fail(
                    res.Error().code, res.Error().message + diag, res.Error().osError);
            }
        }
        return res;
    }

    Result<NativeSocket> ConnectHvSocket(uint32_t guestPort, uint32_t timeoutMs) override
    {
        const auto bridge = CurrentBridge();
        if (!bridge || !IsRunning())
        {
            return Result<NativeSocket>::Fail(ErrorCode::NotRunning, "QEMU portable VM is not running");
        }
        return bridge->ConnectGuestPort(guestPort, timeoutMs);
    }

    Result<void> AttachScsiVhdx(
        uint32_t lun,
        const std::filesystem::path& vhdxPath,
        bool readOnly) override
    {
        if (!IsRunning())
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "QEMU portable VM is not running");
        }
        if (lun >= 64u)
        {
            return Result<void>::Fail(ErrorCode::InvalidArgument, "SCSI LUN out of range (0..63)");
        }

        const std::filesystem::path absVhdx = detail::ToAbsolutePath(vhdxPath);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(absVhdx, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound, "VHDX file not found: " + utf8::FromPath(absVhdx));
        }

        return m_qmp.AttachScsiVhdx(lun, utf8::FromPath(absVhdx), readOnly, m_vmExited);
    }

    Result<void> DetachScsiVhdx(uint32_t lun) override
    {
        if (!m_qmp.IsConnected() || m_vmExited.load(std::memory_order_acquire))
        {
            return Result<void>::Success();
        }
        return m_qmp.DetachScsiVhdx(lun, m_vmExited);
    }

    Result<void> Shutdown(bool force) override
    {
        std::lock_guard<std::mutex> lock(m_lifecycleMutex);
        TeardownAllLocked(force);
        return Result<void>::Success();
    }

private:
    std::shared_ptr<LoopbackBridge> CurrentBridge() const
    {
        std::lock_guard<std::mutex> lock(m_stateMutex);
        return m_bridge;
    }

    void AppendDiagLog(std::string_view chunk)
    {
        if (chunk.empty())
        {
            return;
        }
        if (m_debugConsole.load(std::memory_order_acquire))
        {
            (void)std::fwrite(chunk.data(), 1, chunk.size(), stderr);
            (void)std::fflush(stderr);
        }
        std::lock_guard<std::mutex> lock(m_logMutex);
        if (chunk.size() >= kMaxDiagBufferBytes)
        {
            m_diagTail.assign(chunk.substr(chunk.size() - kMaxDiagBufferBytes));
            return;
        }
        if (m_diagTail.size() + chunk.size() > kMaxDiagBufferBytes)
        {
            const size_t excess = (m_diagTail.size() + chunk.size()) - kMaxDiagBufferBytes;
            m_diagTail.erase(0, excess);
        }
        m_diagTail.append(chunk.data(), chunk.size());
    }

    std::string SnapshotDiagLog() const
    {
        std::lock_guard<std::mutex> lock(m_logMutex);
        return m_diagTail;
    }

    std::string FormatDiagSuffix() const
    {
        std::string tail = SnapshotDiagLog();
        while (!tail.empty() && (tail.back() == '\r' || tail.back() == '\n' || tail.back() == ' '))
        {
            tail.pop_back();
        }
        if (tail.empty())
        {
            return {};
        }
        constexpr size_t kMaxExcerpt = 1024u;
        if (tail.size() > kMaxExcerpt)
        {
            tail = "..." + tail.substr(tail.size() - kMaxExcerpt);
        }
        return " | QEMU output: " + tail;
    }

    Result<void> LaunchAndHandshakeQmpLocked(
        qemu_internal::QemuLaunchSpec& spec,
        const std::filesystem::path& qemuExePath)
    {
        // Clear previous attempt diagnostics & exit flags.
        {
            std::lock_guard<std::mutex> lock(m_logMutex);
            m_diagTail.clear();
        }
        m_vmExited.store(false, std::memory_order_release);
        m_exitCode.store(-1, std::memory_order_release);
        if (const auto bridge = CurrentBridge())
        {
            bridge->ResetVmExited();
        }

        // Bind a fresh loopback QMP listener on 127.0.0.1:0.
        auto qmpBind = BindLoopbackListener(4);
        if (!qmpBind)
        {
            return Result<void>::Fail(qmpBind.Error());
        }
        m_qmpListenSock = qmpBind.Value().first;
        spec.qmpPort = qmpBind.Value().second;

        if (auto spawnRes = SpawnQemuProcessLocked(qemu_internal::BuildQemuArgv(spec), qemuExePath); !spawnRes)
        {
            session::CloseNativeSocket(m_qmpListenSock);
            return spawnRes;
        }

        // Wait for QEMU to connect to our QMP listener (abort immediately if QEMU crashes!).
        const uint32_t qmpTimeoutMs = std::min<uint32_t>(
            std::max<uint32_t>(spec.config.bootTimeoutMs, 5000u), 15000u);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(qmpTimeoutMs);

        NativeSocket qmpConn = kInvalidSocket;
        while (qmpConn == kInvalidSocket)
        {
            if (m_vmExited.load(std::memory_order_acquire))
            {
                if (m_logThread.joinable())
                {
                    m_logThread.join();
                }
                return Result<void>::Fail(
                    ErrorCode::VmBootFailed,
                    "QEMU exited prematurely (code " + std::to_string(m_exitCode.load()) +
                        ") before QMP connected" + FormatDiagSuffix());
            }

            const uint32_t rem = RemainingBudgetMs(deadline);
            if (rem == 0)
            {
                return Result<void>::Fail(
                    ErrorCode::Timeout,
                    "Timed out waiting for QEMU QMP connection" + FormatDiagSuffix());
            }

            const PollStatus ps = PollSocketReady(
                m_qmpListenSock, /*forWrite=*/false, std::min<uint32_t>(rem, 50u));
            if (ps == PollStatus::Timeout)
            {
                continue;
            }
            if (ps == PollStatus::Error)
            {
                return Result<void>::Fail(
                    ErrorCode::IoError, "QMP listener poll failed" + FormatDiagSuffix());
            }

            qmpConn = AcceptRawSocket(m_qmpListenSock);
        }

        session::CloseNativeSocket(m_qmpListenSock);

        m_qmp.AttachSocket(qmpConn);
        if (auto hs = m_qmp.Handshake(5000u, m_vmExited); !hs)
        {
            return Result<void>::Fail(
                ErrorCode::VmBootFailed,
                "QMP handshake failed: " + hs.Error().message + FormatDiagSuffix(),
                hs.Error().osError);
        }

        // Detect active accelerator for BackendName() ("qemu-whpx" / "qemu-tcg" / "qemu-kvm").
        std::string detectedBackend = "qemu-tcg";
        if (!spec.forceTcg)
        {
            auto accelRes = m_qmp.QueryEnabledAccelerator(2000u, m_vmExited);
            if (accelRes && (accelRes.Value() == "whpx" || accelRes.Value() == "kvm"))
            {
                detectedBackend = "qemu-" + accelRes.Value();
            }
            else if (!accelRes && spec.windowsHost && !qemu_internal::DetectWhpxFallbackFromLogs(SnapshotDiagLog()))
            {
                detectedBackend = "qemu-whpx";
            }
        }
        {
            std::lock_guard<std::mutex> stateLock(m_stateMutex);
            m_backendName = std::move(detectedBackend);
        }

        return Result<void>::Success();
    }

    Result<void> SpawnQemuProcessLocked(
        std::vector<std::string> argv,
        const std::filesystem::path& qemuExePath)
    {
#if defined(_WIN32)
        // Build Win32 command line with proper CommandLineToArgvW quoting.
        std::string cmdUtf8;
        for (size_t i = 0; i < argv.size(); ++i)
        {
            if (i > 0)
            {
                cmdUtf8.push_back(' ');
            }
            cmdUtf8 += qemu_internal::QuoteWindowsArg(argv[i]);
        }
        std::wstring cmdWide = utf8::ToWide(cmdUtf8);
        if (cmdWide.empty())
        {
            return Result<void>::Fail(ErrorCode::InvalidArgument, "Empty QEMU command line");
        }
        cmdWide.push_back(L'\0');

        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;

        HANDLE outRead = nullptr;
        HANDLE outWrite = nullptr;
        if (!CreatePipe(&outRead, &outWrite, &sa, 0))
        {
            const DWORD err = GetLastError();
            return Result<void>::Fail(
                ErrorCode::InternalError,
                "CreatePipe failed for QEMU output",
                static_cast<uint32_t>(err));
        }
        SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

        HANDLE inRead = nullptr;
        HANDLE inWrite = nullptr;
        if (!CreatePipe(&inRead, &inWrite, &sa, 0))
        {
            const DWORD err = GetLastError();
            CloseHandle(outRead);
            CloseHandle(outWrite);
            return Result<void>::Fail(
                ErrorCode::InternalError,
                "CreatePipe failed for QEMU stdin",
                static_cast<uint32_t>(err));
        }
        SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);

        // Create Job Object with KILL_ON_JOB_CLOSE so a crashed host never orphans QEMU / locks ext4.vhdx.
        HANDLE job = CreateJobObjectW(nullptr, nullptr);
        if (job != nullptr)
        {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
            jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli)))
            {
                CloseHandle(job);
                job = nullptr;
            }
        }

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = inRead;
        si.hStdOutput = outWrite;
        si.hStdError = outWrite;

        PROCESS_INFORMATION pi{};
        const std::wstring exeWide = qemuExePath.wstring();
        const std::wstring workDirWide = qemuExePath.parent_path().wstring();

        const BOOL ok = CreateProcessW(
            exeWide.c_str(),
            cmdWide.data(),
            nullptr,
            nullptr,
            TRUE,
            CREATE_NO_WINDOW | CREATE_SUSPENDED,
            nullptr,
            workDirWide.empty() ? nullptr : workDirWide.c_str(),
            &si,
            &pi);

        // Parent closes child-side pipe ends immediately.
        CloseHandle(inRead);
        CloseHandle(outWrite);

        if (!ok)
        {
            const DWORD err = GetLastError();
            CloseHandle(outRead);
            CloseHandle(inWrite);
            if (job != nullptr)
            {
                CloseHandle(job);
            }
            return Result<void>::Fail(
                ErrorCode::VmBootFailed,
                "CreateProcessW failed launching QEMU '" + utf8::FromPath(qemuExePath) +
                    "' (Win32 error " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        if (job != nullptr)
        {
            if (!AssignProcessToJobObject(job, pi.hProcess))
            {
                // Best-effort: continue cleanly if caller runs under a legacy non-nestable job.
                CloseHandle(job);
                job = nullptr;
            }
        }

        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);

        m_jobHandle = job;
        m_processHandle = pi.hProcess;
        m_stdinWriteHandle = inWrite;
        m_outputReadHandle = outRead;

        m_logThread = std::thread([this, outRead]() {
            std::array<char, 4096> buf{};
            DWORD bytesRead = 0;
            while (ReadFile(outRead, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) &&
                   bytesRead > 0)
            {
                AppendDiagLog(std::string_view(buf.data(), static_cast<size_t>(bytesRead)));
            }
        });

#else
        (void)qemuExePath;
        int stdinPipe[2] = {-1, -1};
        int outPipe[2] = {-1, -1};
        if (::pipe(stdinPipe) != 0)
        {
            const int err = errno;
            return Result<void>::Fail(
                ErrorCode::InternalError,
                "pipe() failed for QEMU stdin (errno " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }
        if (::pipe(outPipe) != 0)
        {
            const int err = errno;
            ::close(stdinPipe[0]);
            ::close(stdinPipe[1]);
            return Result<void>::Fail(
                ErrorCode::InternalError,
                "pipe() failed for QEMU output (errno " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        // Prevent child from inheriting parent ends of pipes.
        (void)::fcntl(stdinPipe[1], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(outPipe[0], F_SETFD, FD_CLOEXEC);

        // Prepare execv argv array BEFORE fork() for async-signal safety.
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (auto& s : argv)
        {
            cargv.push_back(s.data());
        }
        cargv.push_back(nullptr);

        const pid_t pid = ::fork();
        if (pid < 0)
        {
            const int err = errno;
            ::close(stdinPipe[0]);
            ::close(stdinPipe[1]);
            ::close(outPipe[0]);
            ::close(outPipe[1]);
            return Result<void>::Fail(
                ErrorCode::VmBootFailed,
                "fork() failed launching QEMU (errno " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        if (pid == 0)
        {
            (void)::dup2(stdinPipe[0], STDIN_FILENO);
            (void)::dup2(outPipe[1], STDOUT_FILENO);
            (void)::dup2(outPipe[1], STDERR_FILENO);
            ::close(stdinPipe[0]);
            ::close(stdinPipe[1]);
            ::close(outPipe[0]);
            ::close(outPipe[1]);
            ::execv(cargv[0], cargv.data());
            ::_exit(127);
        }

        // Parent closes child ends immediately.
        ::close(stdinPipe[0]);
        ::close(outPipe[1]);

        m_childPid = pid;
        m_stdinWriteFd = stdinPipe[1];
        m_outputReadFd = outPipe[0];

        const int readFd = outPipe[0];
        m_logThread = std::thread([this, readFd]() {
            std::array<char, 4096> buf{};
            for (;;)
            {
                const ssize_t n = ::read(readFd, buf.data(), buf.size());
                if (n < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    break;
                }
                if (n == 0)
                {
                    break;
                }
                AppendDiagLog(std::string_view(buf.data(), static_cast<size_t>(n)));
            }
        });

#endif

        // The child handle stays valid until CleanupProcessAndQmpLocked joins this thread.
        m_waitThread = std::thread([this, waitBridge = CurrentBridge()]() {
#if defined(_WIN32)
            WaitForSingleObject(m_processHandle, INFINITE);
            DWORD code = 0;
            if (GetExitCodeProcess(m_processHandle, &code))
            {
                m_exitCode.store(static_cast<int>(code), std::memory_order_release);
            }
#else
            int status = 0;
            for (;;)
            {
                const pid_t rc = ::waitpid(m_childPid, &status, 0);
                if (rc < 0 && errno == EINTR)
                {
                    continue;
                }
                break;
            }
            if (WIFEXITED(status))
            {
                m_exitCode.store(WEXITSTATUS(status), std::memory_order_release);
            }
            else if (WIFSIGNALED(status))
            {
                m_exitCode.store(128 + WTERMSIG(status), std::memory_order_release);
            }
#endif
            m_running.store(false, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lock(m_exitMutex);
                m_vmExited.store(true, std::memory_order_release);
            }
            m_exitCv.notify_all();
            if (waitBridge != nullptr)
            {
                waitBridge->NotifyVmExited();
            }
        });

        return Result<void>::Success();
    }

    bool WaitForProcessExitLocked(uint32_t timeoutMs) noexcept
    {
        std::unique_lock<std::mutex> lock(m_exitMutex);
        return m_exitCv.wait_for(
            lock, std::chrono::milliseconds(timeoutMs), [this]() {
                return m_vmExited.load(std::memory_order_acquire);
            });
    }

    void CleanupProcessAndQmpLocked(bool force) noexcept
    {
        m_running.store(false, std::memory_order_release);

        sockets::Shutdown(m_qmpListenSock);
        session::CloseNativeSocket(m_qmpListenSock);

        const bool hasProcess =
#if defined(_WIN32)
            (m_processHandle != nullptr);
#else
            (m_childPid > 0);
#endif

        if (hasProcess)
        {
            bool exited = m_vmExited.load(std::memory_order_acquire);

            // Graceful shutdown: allow mini_init reboot(RB_POWER_OFF) up to 8 seconds
            // while bridge & Plan9Server remain alive to finish unmounting cleanly.
            if (!exited && !force)
            {
                exited = WaitForProcessExitLocked(kGracefulShutdownWaitMs);
            }

            // Escalate to QMP 'quit' so QEMU flushes block devices cleanly before exit.
            if (!exited && m_qmp.IsConnected())
            {
                m_qmp.SendQuitBestEffort(1500u);
                exited = WaitForProcessExitLocked(2000u);
            }

            // Final escalation: hard kill.
            if (!exited)
            {
#if defined(_WIN32)
                TerminateProcess(m_processHandle, 1);
#else
                (void)::kill(m_childPid, SIGKILL);
#endif
                (void)WaitForProcessExitLocked(3000u);
            }
        }

        m_qmp.Close();

        // Close stdin pipe to QEMU.
#if defined(_WIN32)
        if (m_stdinWriteHandle != nullptr)
        {
            CloseHandle(m_stdinWriteHandle);
            m_stdinWriteHandle = nullptr;
        }
#else
        if (m_stdinWriteFd >= 0)
        {
            ::close(m_stdinWriteFd);
            m_stdinWriteFd = -1;
        }
#endif

        if (m_waitThread.joinable())
        {
            m_waitThread.join();
        }
        if (m_logThread.joinable())
        {
            m_logThread.join();
        }

#if defined(_WIN32)
        if (m_outputReadHandle != nullptr)
        {
            CloseHandle(m_outputReadHandle);
            m_outputReadHandle = nullptr;
        }
        if (m_processHandle != nullptr)
        {
            CloseHandle(m_processHandle);
            m_processHandle = nullptr;
        }
        if (m_jobHandle != nullptr)
        {
            CloseHandle(m_jobHandle);
            m_jobHandle = nullptr;
        }
#else
        if (m_outputReadFd >= 0)
        {
            ::close(m_outputReadFd);
            m_outputReadFd = -1;
        }
        m_childPid = -1;
#endif
    }

    void TeardownAllLocked(bool force) noexcept
    {
        // Stop QEMU BEFORE stopping the bridge/Plan9Server so graceful unmount finishes cleanly.
        CleanupProcessAndQmpLocked(force);

        std::shared_ptr<Plan9Server> plan9;
        std::shared_ptr<LoopbackBridge> bridge;
        {
            std::lock_guard<std::mutex> lock(m_stateMutex);
            plan9 = std::move(m_plan9Server);
            bridge = std::move(m_bridge);
        }

        if (plan9 != nullptr)
        {
            plan9->Stop();
        }
        if (bridge != nullptr)
        {
            bridge->Stop();
        }
    }

    std::mutex m_lifecycleMutex;
    mutable std::mutex m_stateMutex;
    mutable std::mutex m_logMutex;
    std::mutex m_exitMutex;
    std::condition_variable m_exitCv;

    std::atomic<bool> m_running{false};
    std::atomic<bool> m_vmExited{false};
    std::atomic<int> m_exitCode{-1};
    std::atomic<bool> m_debugConsole{false};

    proto::Guid m_vmGuid{};
    std::string m_backendName = "qemu-tcg";
    NetworkConfig m_networkConfig{};
    std::string m_diagTail;

    std::shared_ptr<Plan9Server> m_plan9Server;
    std::shared_ptr<LoopbackBridge> m_bridge;

    NativeSocket m_qmpListenSock = kInvalidSocket;
    QmpClient m_qmp;

    std::thread m_logThread;
    std::thread m_waitThread;

#if defined(_WIN32)
    HANDLE m_jobHandle = nullptr;
    HANDLE m_processHandle = nullptr;
    HANDLE m_stdinWriteHandle = nullptr;
    HANDLE m_outputReadHandle = nullptr;
#else
    pid_t m_childPid = -1;
    int m_stdinWriteFd = -1;
    int m_outputReadFd = -1;
#endif
};

} // namespace

// ============================================================================
// Pure Testable Helpers Implementation (qemu_internal)
// ============================================================================

namespace qemu_internal {

std::string FormatTokenHex64(uint64_t token)
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out(16, '0');
    for (int i = 15; i >= 0; --i)
    {
        out[static_cast<size_t>(i)] = kHex[token & 0xFu];
        token >>= 4;
    }
    return out;
}

std::string QuoteWindowsArg(std::string_view arg)
{
    if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string_view::npos)
    {
        return std::string(arg);
    }

    std::string out;
    out.reserve(arg.size() + 4);
    AppendQuotedWindowsArg(out, arg);
    return out;
}

std::vector<std::string> BuildQemuArgv(const QemuLaunchSpec& spec)
{
    std::vector<std::string> argv;
    argv.reserve(32);

    argv.push_back(spec.qemuExe);
    argv.push_back("-M");
    argv.push_back("q35");
    argv.push_back("-nodefaults");
    argv.push_back("-nographic");
    argv.push_back("-no-reboot");

    if (!spec.firmwareDir.empty())
    {
        argv.push_back("-L");
        argv.push_back(spec.firmwareDir);
    }

    if (!spec.forceTcg && (spec.windowsHost || spec.linuxHost))
    {
        argv.push_back("-accel");
        argv.push_back(spec.windowsHost ? "whpx" : "kvm");
    }
    argv.push_back("-accel");
    argv.push_back("tcg,thread=multi");
    argv.push_back("-cpu");
    argv.push_back(spec.forceTcg ? "qemu64" : "max");

    const uint64_t memMb = std::max<uint64_t>(256ull, spec.config.memoryBytes / (1024ull * 1024ull));
    const uint32_t cpus = std::max<uint32_t>(1u, spec.config.processors);

    argv.push_back("-m");
    argv.push_back(std::to_string(memMb) + "M");
    argv.push_back("-smp");
    argv.push_back(std::to_string(cpus));

    argv.push_back("-kernel");
    argv.push_back(utf8::FromPath(spec.config.kernelPath));
    argv.push_back("-initrd");
    argv.push_back(spec.initrdPath);

    // Construct kernel -append command line.
    std::string append = spec.config.kernelCommandLine;
    auto addToken = [&](std::string_view token) {
        if (!append.empty() && append.back() != ' ')
        {
            append.push_back(' ');
        }
        append.append(token.data(), token.size());
    };

    if (append.find("console=") == std::string::npos)
    {
        addToken("console=ttyS0,115200");
    }
    if (append.find("panic=") == std::string::npos)
    {
        addToken("panic=-1");
    }
    if (!spec.config.debugConsole && append.find("quiet") == std::string::npos &&
        append.find("debug") == std::string::npos)
    {
        addToken("quiet");
    }

    const bool natMode = (spec.config.networkingMode == PortableNetworkingMode::Nat);
    addToken(std::string("wsl_host_ip=") + kBridgeSlirpNatHostIp);
    addToken("wsl_host_port=" + std::to_string(spec.bridgePort));
    addToken("wsl_token=" + FormatTokenHex64(spec.bridgeToken));
    addToken(natMode ? "wsl_net=nat" : "wsl_net=none");

    argv.push_back("-append");
    argv.push_back(std::move(append));

    argv.push_back("-serial");
    argv.push_back("stdio");

    argv.push_back("-device");
    argv.push_back("virtio-scsi-pci,id=scsi0");

    // SLIRP networking:
    //   Nat  => standard user-mode NAT (10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3).
    //   None => user-mode netdev with ipv6=off + wsl_net=none (guest adds no default route or DNS,
    //           staying offline while allowing concurrent bridge TCP streams to 10.0.2.2:<bridgePort>).
    argv.push_back("-netdev");
    argv.push_back(natMode ? "user,id=net0" : "user,id=net0,ipv6=off");
    argv.push_back("-device");
    argv.push_back("virtio-net-pci,netdev=net0,romfile=");

    argv.push_back("-chardev");
    argv.push_back("socket,id=qmp0,host=127.0.0.1,port=" + std::to_string(spec.qmpPort) + ",server=off");
    argv.push_back("-mon");
    argv.push_back("chardev=qmp0,mode=control");

    return argv;
}

std::string BuildQmpCapabilitiesJson()
{
    nlohmann::json j = {{"execute", "qmp_capabilities"}};
    return j.dump();
}

std::string BuildQmpQueryAcceleratorsJson()
{
    nlohmann::json j = {{"execute", "query-accelerators"}};
    return j.dump();
}

std::string BuildQmpBlockdevAddJson(uint32_t lun, std::string_view vhdxPath, bool readOnly)
{
    nlohmann::json j = {
        {"execute", "blockdev-add"},
        {
            "arguments",
            {
                {"driver", "vhdx"},
                {"node-name", "wsl-lun-" + std::to_string(lun)},
                {"read-only", readOnly},
                {
                    "file",
                    {
                        {"driver", "file"},
                        {"filename", std::string(vhdxPath)},
                    },
                },
            },
        },
    };
    return j.dump();
}

std::string BuildQmpDeviceAddScsiJson(uint32_t lun)
{
    nlohmann::json j = {
        {"execute", "device_add"},
        {
            "arguments",
            {
                {"driver", "scsi-hd"},
                {"id", "wsl-scsi-" + std::to_string(lun)},
                {"bus", "scsi0.0"},
                {"channel", 0},
                {"scsi-id", 0},
                {"lun", lun},
                {"drive", "wsl-lun-" + std::to_string(lun)},
            },
        },
    };
    return j.dump();
}

std::string BuildQmpDeviceDelScsiJson(uint32_t lun)
{
    nlohmann::json j = {
        {"execute", "device_del"},
        {
            "arguments",
            {
                {"id", "wsl-scsi-" + std::to_string(lun)},
            },
        },
    };
    return j.dump();
}

std::string BuildQmpBlockdevDelJson(uint32_t lun)
{
    nlohmann::json j = {
        {"execute", "blockdev-del"},
        {
            "arguments",
            {
                {"node-name", "wsl-lun-" + std::to_string(lun)},
            },
        },
    };
    return j.dump();
}

std::string BuildQmpQuitJson()
{
    nlohmann::json j = {{"execute", "quit"}};
    return j.dump();
}

std::optional<QmpMessage> ParseQmpMessage(std::string_view line)
{
    try
    {
        const auto j = nlohmann::json::parse(line.begin(), line.end());
        if (!j.is_object())
        {
            return std::nullopt;
        }
        QmpMessage msg{};
        if (j.contains("QMP") && j["QMP"].is_object())
        {
            msg.isGreeting = true;
            return msg;
        }
        if (j.contains("return"))
        {
            msg.isReturn = true;
            if (j["return"].is_object() && j["return"].contains("enabled") &&
                j["return"]["enabled"].is_string())
            {
                msg.enabledAccel = j["return"]["enabled"].get<std::string>();
            }
            return msg;
        }
        if (j.contains("error") && j["error"].is_object())
        {
            msg.isError = true;
            msg.errorClass = j["error"].value("class", std::string("GenericError"));
            msg.errorDesc = j["error"].value("desc", std::string());
            return msg;
        }
        if (j.contains("event") && j["event"].is_string())
        {
            msg.isEvent = true;
            msg.eventName = j["event"].get<std::string>();
            if (j.contains("data") && j["data"].is_object() &&
                j["data"].contains("device") && j["data"]["device"].is_string())
            {
                msg.eventDeviceId = j["data"]["device"].get<std::string>();
            }
            return msg;
        }
        return std::nullopt;
    }
    catch (...)
    {
        return std::nullopt;
    }
}

bool DetectWhpxFallbackFromLogs(std::string_view logs)
{
    const std::string lower = ToLowerAscii(logs);
    return lower.find("falling back to tcg") != std::string::npos ||
           lower.find("whpx: no accelerator found") != std::string::npos ||
           lower.find("failed to initialize whpx") != std::string::npos ||
           lower.find("whpx initialization failed") != std::string::npos;
}

std::unique_ptr<ILoopbackBridge> CreateLoopbackBridgeForTest(
    std::function<void(NativeSocket)> plan9Handler)
{
    return std::make_unique<LoopbackBridge>(std::move(plan9Handler));
}

} // namespace qemu_internal

// ============================================================================
// Public Factory & Secondary-Client Bridge Connect Helper
// ============================================================================

std::unique_ptr<wsl::portable::IPortableVm> CreateQemuPortableVm()
{
    return std::make_unique<QemuPortableVm>();
}

Result<NativeSocket> BridgeTcpConnect(
    uint16_t bridgePort,
    uint64_t token,
    uint32_t guestPort,
    uint32_t timeoutMs)
{
    if (bridgePort == 0 || guestPort == 0)
    {
        return Result<NativeSocket>::Fail(
            ErrorCode::InvalidArgument, "BridgeTcpConnect requires nonzero bridgePort and guestPort");
    }

    if (auto init = sockets::Initialize(); !init)
    {
        return Result<NativeSocket>::Fail(init.Error());
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    NativeSocket sock = CreateTcpSocket();
    if (sock == kInvalidSocket)
    {
        const auto osErr = static_cast<uint32_t>(sockets::LastError());
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "Failed to create bridge TCP client socket (err " + std::to_string(osErr) + ")",
            osErr);
    }

    if (!SetNonBlocking(sock, true))
    {
        const int err = sockets::LastError();
        session::CloseNativeSocket(sock);
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "Failed setting non-blocking mode for BridgeTcpConnect (err " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(bridgePort);

    const auto fd = static_cast<sockets::Handle>(sock);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
    {
        const int connectErr = sockets::LastError();
        if (connectErr != sockets::kConnectInProgress)
        {
            session::CloseNativeSocket(sock);
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "Failed connecting to loopback bridge 127.0.0.1:" + std::to_string(bridgePort) +
                    " (err " + std::to_string(connectErr) + ")",
                static_cast<uint32_t>(connectErr));
        }

        const uint32_t rem = RemainingBudgetMs(deadline);
        const PollStatus ps = rem == 0 ? PollStatus::Timeout : PollSocketReady(sock, /*forWrite=*/true, rem);
        if (ps == PollStatus::Timeout)
        {
            session::CloseNativeSocket(sock);
            return Result<NativeSocket>::Fail(
                ErrorCode::Timeout,
                "Timed out connecting to loopback bridge 127.0.0.1:" + std::to_string(bridgePort));
        }
        if (ps == PollStatus::Error)
        {
            const int err = sockets::LastError();
            session::CloseNativeSocket(sock);
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "Poll failed during BridgeTcpConnect (err " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        int soErr = 0;
        sockets::Length soErrLen = sizeof(soErr);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soErr), &soErrLen) != 0 || soErr != 0)
        {
            const int finalErr = soErr != 0 ? soErr : sockets::LastError();
            session::CloseNativeSocket(sock);
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "BridgeTcpConnect failed on 127.0.0.1:" + std::to_string(bridgePort) +
                    " (" + sockets::kErrorLabel + std::to_string(finalErr) + ")",
                static_cast<uint32_t>(finalErr));
        }
    }

    // Restore blocking mode so Channel / ConsoleTerminal / NtInterop receive a standard blocking socket.
    if (!SetNonBlocking(sock, false))
    {
        const int err = sockets::LastError();
        session::CloseNativeSocket(sock);
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "Failed restoring blocking mode in BridgeTcpConnect (err " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    const BridgeConnHeader hdr{kBridgeMagicClient, guestPort, token};
    auto sendRes = SendAllWithDeadline(
        sock, reinterpret_cast<const uint8_t*>(&hdr), sizeof(hdr), deadline);
    if (!sendRes)
    {
        session::CloseNativeSocket(sock);
        return Result<NativeSocket>::Fail(sendRes.Error());
    }

    return Result<NativeSocket>::Success(sock);
}

} // namespace wsl::portable::vm
