// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.
//
// Zero-admin Linux guest init (`portable_init`) for wsl-portable.exe's QEMU
// user-mode backend. Compiled statically against musl libc (x86_64-linux-musl)
// and packed as `/init` (mode 0755) inside `initrd-portable.img`.
//
// Multi-call modes:
//   1. getpid() == 1: Root mini_init (mounts, eth0/lo SLIRP config, TCP bridge
//      control dispatcher, GNS DNS handler, localhost TCP port tracker/relay,
//      multi-distro SCSI LUN launcher & clean unmount/poweroff).
//   2. argv[1] == "--portable-distro-init": Distro PID-1 inside isolated
//      PID/mount/UTS/IPC namespaces chrooted into ext4.vhdx (wsl.conf, DrvFs
//      9P2000.L mounts via trans=fd, interop, sessions, 5-socket PTY/pipe
//      process execution with exit-status echo ACK, WSL_INTEROP broker).
//   3. All other invocations (binfmt_misc `:WSLInterop:M::MZ::/init:FP`):
//      Connects to $WSL_INTEROP, sends LX_INIT_CREATE_NT_PROCESS_UTILITY_VM
//      + stdio fds via SCM_RIGHTS, relays SIGWINCH, and exits with NT exit code.

#define WSL_PORTABLE_GUEST_INIT
#include "../common/WslProtocolTypes.h"
#include "../vm/BridgeProtocol.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/random.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pty.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace proto = wsl::portable::proto;
namespace vm = wsl::portable::vm;

namespace {

// ============================================================================
// Constants & Logging
// ============================================================================

constexpr short kReadEvents = POLLIN | POLLHUP | POLLERR;
constexpr const char* kDistroInitFlag = "--portable-distro-init";
constexpr std::string_view kBinfmtRegisterStr = ":WSLInterop:M::MZ::/init:FP\n";
constexpr const char* kBinfmtRegisterPath = "/proc/sys/fs/binfmt_misc/register";
constexpr const char* kBinfmtStatusPath = "/proc/sys/fs/binfmt_misc/WSLInterop";
constexpr const char* kSharedResolvConfPath = "/mnt/wsl/resolv.conf";
constexpr const char* kWslInteropDir = "/run/WSL";
constexpr const char* kDistroInteropSockPath = "/run/WSL/distro_interop";

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

bool g_debugLog = false; // Set once per /init process before starting any threads.

void LogMsg(bool error, const char* fmt, ...) noexcept
{
    if (!error && !g_debugLog)
    {
        return;
    }
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0)
    {
        return;
    }
    char line[600];
    const int ln = std::snprintf(
        line,
        sizeof(line),
        "[portable_init:%d] %s: %s\n",
        static_cast<int>(getpid()),
        error ? "ERR" : "DBG",
        buf);
    if (ln <= 0)
    {
        return;
    }
    const size_t len = std::min<size_t>(static_cast<size_t>(ln), sizeof(line) - 1);
    const int kmsg = ::open("/dev/kmsg", O_WRONLY | O_CLOEXEC | O_NONBLOCK);
    if (kmsg >= 0)
    {
        (void)::write(kmsg, line, len);
        ::close(kmsg);
    }
    else
    {
        (void)::write(STDERR_FILENO, line, len);
    }
}

// ============================================================================
// RAII File Descriptor & Low-Level I/O Utilities
// ============================================================================

class UniqueFd
{
public:
    UniqueFd() noexcept = default;
    explicit UniqueFd(int fd) noexcept : m_fd(fd) {}
    ~UniqueFd() noexcept { Reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : m_fd(other.Release()) {}
    UniqueFd& operator=(UniqueFd&& other) noexcept
    {
        if (this != &other)
        {
            Reset(other.Release());
        }
        return *this;
    }

    int Get() const noexcept { return m_fd; }
    explicit operator bool() const noexcept { return m_fd >= 0; }

    int Release() noexcept { return std::exchange(m_fd, -1); }

    void Reset(int newFd = -1) noexcept
    {
        if (m_fd >= 0)
        {
            ::close(m_fd);
        }
        m_fd = newFd;
    }

private:
    int m_fd = -1;
};

UniqueFd OpenSignalFd(int signal) noexcept
{
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, signal);
    (void)::sigprocmask(SIG_BLOCK, &mask, nullptr);
    return UniqueFd(::signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC));
}

void DrainSignalFd(int fd) noexcept
{
    struct signalfd_siginfo si{};
    while (::read(fd, &si, sizeof(si)) == sizeof(si)) {}
}

void SetTcpNoDelay(int fd) noexcept
{
    const int one = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

using Clock = std::chrono::steady_clock;

Clock::time_point IoDeadline(int timeoutMs) noexcept
{
    return timeoutMs < 0 ? Clock::time_point{} : Clock::now() + std::chrono::milliseconds(timeoutMs);
}

int RemainingMs(Clock::time_point deadline) noexcept
{
    const auto remaining = deadline - Clock::now();
    return remaining > Clock::duration::zero()
               ? static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count())
               : 0;
}

bool PollFd(int fd, short events, int timeoutMs) noexcept
{
    const auto deadline = IoDeadline(timeoutMs);
    struct pollfd pfd{fd, events, 0};
    int rc;
    do
    {
        rc = ::poll(&pfd, 1, timeoutMs < 0 ? -1 : RemainingMs(deadline));
    } while (rc < 0 && errno == EINTR);
    if (rc == 0)
    {
        errno = ETIMEDOUT;
    }
    return rc > 0;
}

bool WriteAll(int fd, const void* data, size_t len, int timeoutMs = -1) noexcept
{
    const auto* ptr = static_cast<const uint8_t*>(data);
    size_t off = 0;
    const auto deadline = IoDeadline(timeoutMs);
    while (off < len)
    {
        if (timeoutMs >= 0 && !PollFd(fd, POLLOUT, RemainingMs(deadline)))
        {
            return false;
        }
        const ssize_t n = ::write(fd, ptr + off, len - off);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }
        if (n == 0)
        {
            return false;
        }
        off += static_cast<size_t>(n);
    }
    return true;
}

// Returns: 1 = full buffer read, 0 = clean EOF at byte 0, -1 = error/timeout/truncated EOF.
int ReadExact(int fd, void* data, size_t len, int timeoutMs = -1) noexcept
{
    auto* ptr = static_cast<uint8_t*>(data);
    size_t off = 0;
    const auto deadline = IoDeadline(timeoutMs);
    while (off < len)
    {
        if (timeoutMs >= 0 && !PollFd(fd, POLLIN, RemainingMs(deadline)))
        {
            return -1;
        }
        const ssize_t n = ::read(fd, ptr + off, len - off);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if ((errno == ECONNRESET || errno == EPIPE) && off == 0)
            {
                return 0;
            }
            return -1;
        }
        if (n == 0)
        {
            return (off == 0) ? 0 : -1;
        }
        off += static_cast<size_t>(n);
    }
    return 1;
}

template <typename T>
bool SendMsgWithFds(int unixFd, const T& payload, std::span<const int> fds = {}) noexcept
{
    static_assert(std::is_trivially_copyable_v<T>);
    struct msghdr msg{};
    struct iovec iov{const_cast<T*>(&payload), sizeof(payload)};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 4)]{};
    if (!fds.empty())
    {
        if (fds.size() > 4)
        {
            return false;
        }
        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(fds.size_bytes());
        struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(fds.size_bytes());
        std::memcpy(CMSG_DATA(cmsg), fds.data(), fds.size_bytes());
    }

    ssize_t rc;
    do
    {
        rc = ::sendmsg(unixFd, &msg, MSG_NOSIGNAL);
    } while (rc < 0 && errno == EINTR);
    return rc == static_cast<ssize_t>(sizeof(payload));
}

// Returns bytes read (>0), 0 on EOF, -1 on error/timeout.
template <typename T>
ssize_t RecvMsgWithFds(int unixFd, T& payload, std::span<UniqueFd> fds, int timeoutMs = -1) noexcept
{
    static_assert(std::is_trivially_copyable_v<T>);
    for (auto& fd : fds)
    {
        fd.Reset();
    }
    if (timeoutMs >= 0 && !PollFd(unixFd, POLLIN, timeoutMs))
    {
        return -1;
    }

    struct msghdr msg{};
    struct iovec iov{&payload, sizeof(payload)};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 4)]{};
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t rc;
    do
    {
        rc = ::recvmsg(unixFd, &msg, MSG_CMSG_CLOEXEC);
    } while (rc < 0 && errno == EINTR);
    if (rc <= 0)
    {
        return rc;
    }

    auto nextCmsg = [](struct msghdr* m, struct cmsghdr* c) noexcept -> struct cmsghdr* {
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wsign-compare"
#endif
        return CMSG_NXTHDR(m, c);
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
    };
    size_t fdCount = 0;
    for (struct cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr; cmsg = nextCmsg(&msg, cmsg))
    {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
        {
            const size_t dataLen = cmsg->cmsg_len - CMSG_LEN(0);
            const size_t nFds = dataLen / sizeof(int);
            const auto* received = reinterpret_cast<const int*>(CMSG_DATA(cmsg));
            for (size_t i = 0; i < nFds; ++i)
            {
                if (fdCount < fds.size())
                {
                    fds[fdCount++].Reset(received[i]);
                }
                else
                {
                    ::close(received[i]);
                }
            }
        }
    }
    return rc;
}

std::string_view TakeField(std::string_view& text, char separator) noexcept
{
    const auto end = text.find(separator);
    const auto field = text.substr(0, end);
    text.remove_prefix(end == std::string_view::npos ? text.size() : end + 1);
    return field;
}

bool MkdirP(std::string_view path, mode_t mode = 0755) noexcept
{
    if (path.empty())
    {
        return false;
    }
    std::string cur = path.front() == '/' ? "/" : "";
    cur.reserve(path.size());
    while (!path.empty())
    {
        const auto part = TakeField(path, '/');
        if (part.empty())
        {
            continue;
        }
        if (!cur.empty() && cur.back() != '/')
        {
            cur.push_back('/');
        }
        cur += part;
        if (::mkdir(cur.c_str(), mode) < 0 && errno != EEXIST)
        {
            return false;
        }
    }
    return true;
}

bool WriteFileAtomic(const std::string& path, std::string_view content) noexcept
{
    constexpr mode_t mode = 0644;
    const std::string tmp = path + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0)
    {
        return false;
    }
    const bool ok = WriteAll(fd, content.data(), content.size());
    (void)::fchmod(fd, mode);
    ::close(fd);
    if (!ok || ::rename(tmp.c_str(), path.c_str()) < 0)
    {
        ::unlink(tmp.c_str());
        return false;
    }
    return true;
}

void RegisterBinfmtInterop() noexcept
{
    UniqueFd fd(::open(kBinfmtRegisterPath, O_WRONLY | O_CLOEXEC));
    if (fd)
    {
        (void)WriteAll(fd.Get(), kBinfmtRegisterStr.data(), kBinfmtRegisterStr.size());
    }
}

std::string ReadSmallFile(const std::string& path, size_t maxBytes = 65536)
{
    UniqueFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (!fd)
    {
        return {};
    }
    std::string out;
    char buf[4096];
    while (out.size() < maxBytes)
    {
        const ssize_t n = ::read(fd.Get(), buf, std::min(sizeof(buf), maxBytes - out.size()));
        if (n <= 0)
        {
            break;
        }
        out.append(buf, static_cast<size_t>(n));
    }
    return out;
}

std::string TrimWhitespace(std::string_view sv)
{
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())))
    {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())))
    {
        sv.remove_suffix(1);
    }
    return std::string(sv);
}

std::string ToLowerAscii(std::string_view sv)
{
    std::string out(sv);
    for (char& c : out)
    {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

// ============================================================================
// WSL Wire Protocol Channel (Exact Match to src/portable/session/Channel.cpp)
// ============================================================================

class GuestChannel
{
public:
    explicit GuestChannel(int fd) noexcept : m_fd(fd) {}
    ~GuestChannel() noexcept { Close(); }

    GuestChannel(const GuestChannel&) = delete;
    GuestChannel& operator=(const GuestChannel&) = delete;

    int Fd() const noexcept { return m_fd.load(std::memory_order_acquire); }

    void Close() noexcept
    {
        std::lock_guard<std::mutex> lock(m_sendMutex);
        const int fd = m_fd.exchange(-1, std::memory_order_acq_rel);
        if (fd >= 0)
        {
            ::shutdown(fd, SHUT_RDWR);
            ::close(fd);
        }
    }

    bool SendNonTx(std::span<const uint8_t> bytes, int timeoutMs = 30000)
    {
        return SendPacket(bytes, proto::TRANSACTION_STEP::NONE, 0, timeoutMs);
    }

    template <typename T>
    bool SendNonTxStruct(T msg, int timeoutMs = 30000)
    {
        msg.Header.MessageType = T::Type;
        return SendNonTx({reinterpret_cast<const uint8_t*>(&msg), sizeof(msg)}, timeoutMs);
    }

    bool SendTxStart(std::span<const uint8_t> bytes)
    {
        return SendPacket(bytes, proto::TRANSACTION_STEP::REQUEST, 0, 30000);
    }

    bool SendTxReply(uint32_t txId, std::span<const uint8_t> bytes)
    {
        return SendPacket(bytes, proto::TRANSACTION_STEP::FIRST_REPLY, txId, 30000);
    }

    template <typename T>
    bool SendTxReplyStruct(uint32_t txId, T msg)
    {
        msg.Header.MessageType = T::Type;
        return SendTxReply(txId, {reinterpret_cast<const uint8_t*>(&msg), sizeof(msg)});
    }

    template <typename TResult>
    bool SendTxReplyResult(uint32_t txId, TResult value)
    {
        proto::RESULT_MESSAGE<TResult> msg{};
        msg.Result = value;
        return SendTxReplyStruct(txId, msg);
    }

    // Reads one raw packet. Returns: 1 = ok, 0 = clean EOF, -1 = error/timeout.
    int ReadPacket(std::vector<uint8_t>& outBuf, int timeoutMs = -1)
    {
        outBuf.clear();
        const int fd = Fd();
        if (fd < 0)
        {
            return 0;
        }
        proto::MESSAGE_HEADER hdr{};
        const int rc = ReadExact(fd, &hdr, sizeof(hdr), timeoutMs);
        if (rc <= 0)
        {
            return rc;
        }
        if (hdr.MessageSize < sizeof(proto::MESSAGE_HEADER) || hdr.MessageSize > proto::kMaxMessageSize)
        {
            return -1;
        }
        outBuf.resize(hdr.MessageSize);
        std::memcpy(outBuf.data(), &hdr, sizeof(hdr));
        const size_t body = hdr.MessageSize - sizeof(hdr);
        if (body > 0 && ReadExact(fd, outBuf.data() + sizeof(hdr), body, timeoutMs) != 1)
        {
            outBuf.clear();
            return -1;
        }
        return 1;
    }

    // Receives a non-transaction message (Step=0). Returns 1=ok, 0=EOF, -1=error.
    int RecvNonTx(std::vector<uint8_t>& outBuf, int timeoutMs = -1)
    {
        const int rc = ReadPacket(outBuf, timeoutMs);
        if (rc != 1)
        {
            return rc;
        }
        const auto* hdr = proto::MessageReader(outBuf).Header();
        ++m_recvSeq;
        if (hdr->TransactionStep != static_cast<uint32_t>(proto::TRANSACTION_STEP::NONE) ||
            hdr->TransactionId != m_recvSeq)
        {
            return -1;
        }
        return 1;
    }

    // Skip non-requests. A successful ReadPacket always includes a complete header.
    int RecvTxRequest(std::vector<uint8_t>& outBuf, int timeoutMs = -1)
    {
        for (;;)
        {
            const int rc = ReadPacket(outBuf, timeoutMs);
            if (rc != 1)
            {
                return rc;
            }
            const auto* hdr = proto::MessageReader(outBuf).Header();
            if (hdr->TransactionStep == static_cast<uint32_t>(proto::TRANSACTION_STEP::REQUEST))
            {
                return 1;
            }
        }
    }

private:
    bool SendPacket(std::span<const uint8_t> bytes, proto::TRANSACTION_STEP step, uint32_t txId, int timeoutMs)
    {
        if (bytes.size() < sizeof(proto::MESSAGE_HEADER))
        {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_sendMutex);
        const int fd = Fd();
        if (fd < 0)
        {
            return false;
        }

        std::vector<uint8_t> wire(bytes.begin(), bytes.end());
        proto::MESSAGE_HEADER hdr{};
        std::memcpy(&hdr, wire.data(), sizeof(hdr));
        hdr.MessageSize = static_cast<uint32_t>(wire.size());
        hdr.TransactionStep = static_cast<uint32_t>(step);
        // Non-transactions are one-based, requests are zero-based, and replies echo the request ID.
        if (step == proto::TRANSACTION_STEP::NONE)
        {
            txId = ++m_sendSeq;
        }
        else if (step == proto::TRANSACTION_STEP::REQUEST)
        {
            txId = m_nextTxId++;
        }
        hdr.TransactionId = txId;
        std::memcpy(wire.data(), &hdr, sizeof(hdr));
        return WriteAll(fd, wire.data(), wire.size(), timeoutMs);
    }

    std::atomic<int> m_fd;
    std::mutex m_sendMutex;
    uint32_t m_sendSeq = 0;
    uint32_t m_recvSeq = 0;
    uint32_t m_nextTxId = 0;
};

// GNS treats missing, malformed and empty string fields the same.
std::string ExtractJsonStringField(std::string_view json, std::string_view key)
{
    const std::string needle = "\"" + std::string(key) + "\"";
    size_t pos = 0;
    auto skipWhitespace = [&]() {
        while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos])))
        {
            ++pos;
        }
    };
    while ((pos = json.find(needle, pos)) != std::string_view::npos)
    {
        pos += needle.size();
        skipWhitespace();
        if (pos == json.size() || json[pos] != ':')
        {
            continue;
        }
        ++pos;
        skipWhitespace();
        if (pos == json.size() || json[pos++] != '"')
        {
            return {};
        }

        std::string result;
        while (pos < json.size())
        {
            char c = json[pos++];
            if (c == '"')
            {
                return result;
            }
            if (c == '\\' && pos < json.size())
            {
                c = json[pos++];
                switch (c)
                {
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'b': c = '\b'; break;
                case 'f': c = '\f'; break;
                }
            }
            result.push_back(c);
        }
    }
    return {};
}

// ============================================================================
// Kernel Command Line Parsing & Network Configuration
// ============================================================================

struct BootConfig
{
    std::string hostIp = vm::kBridgeSlirpNatHostIp;
    uint16_t hostPort = 0;
    uint64_t token = 0;
    bool natEnabled = true;
    bool debug = false;
};

BootConfig ParseKernelCmdline()
{
    BootConfig cfg{};
    const std::string cmdline = ReadSmallFile("/proc/cmdline", 16384);
    std::istringstream iss(cmdline);
    std::string tok;
    while (iss >> tok)
    {
        const size_t eq = tok.find('=');
        if (eq == std::string::npos)
        {
            continue;
        }
        const std::string_view k(tok.data(), eq);
        const std::string v = tok.substr(eq + 1);
        if (k == "wsl_host_ip" && !v.empty())
        {
            cfg.hostIp = v;
        }
        else if (k == "wsl_host_port" && !v.empty())
        {
            const unsigned long p = std::strtoul(v.c_str(), nullptr, 10);
            if (p > 0 && p <= 65535)
            {
                cfg.hostPort = static_cast<uint16_t>(p);
            }
        }
        else if (k == "wsl_token" && !v.empty())
        {
            cfg.token = std::strtoull(v.c_str(), nullptr, 16);
        }
        else if (k == "wsl_net")
        {
            cfg.natEnabled = (v != "none");
        }
        else if (k == "wsl_debug")
        {
            cfg.debug = (v == "1" || v == "true");
        }
    }
    return cfg;
}

bool ConfigureIpv4Interface(const char* ifname, const char* ipStr, const char* maskStr, const char* gatewayStr) noexcept
{
    UniqueFd sock(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!sock)
    {
        return false;
    }

    struct ifreq ifr{};
    std::strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    // Bring interface UP.
    if (::ioctl(sock.Get(), SIOCGIFFLAGS, &ifr) < 0)
    {
        return false;
    }
    ifr.ifr_flags |= (IFF_UP | IFF_RUNNING);
    if (::ioctl(sock.Get(), SIOCSIFFLAGS, &ifr) < 0)
    {
        return false;
    }

    auto setAddress = [&](int request, const char* text) {
        auto* address = reinterpret_cast<sockaddr_in*>(&ifr.ifr_addr);
        *address = {};
        address->sin_family = AF_INET;
        return ::inet_pton(AF_INET, text, &address->sin_addr) == 1 && ::ioctl(sock.Get(), request, &ifr) >= 0;
    };
    if (!setAddress(SIOCSIFADDR, ipStr) || !setAddress(SIOCSIFNETMASK, maskStr))
    {
        return false;
    }

    // Optional default IPv4 gateway route.
    if (gatewayStr != nullptr && gatewayStr[0] != '\0')
    {
        struct rtentry rt{};
        auto* dst = reinterpret_cast<struct sockaddr_in*>(&rt.rt_dst);
        auto* mask = reinterpret_cast<struct sockaddr_in*>(&rt.rt_genmask);
        auto* gw = reinterpret_cast<struct sockaddr_in*>(&rt.rt_gateway);
        dst->sin_family = AF_INET;
        dst->sin_addr.s_addr = INADDR_ANY;
        mask->sin_family = AF_INET;
        mask->sin_addr.s_addr = INADDR_ANY;
        gw->sin_family = AF_INET;
        if (::inet_pton(AF_INET, gatewayStr, &gw->sin_addr) != 1)
        {
            return false;
        }
        rt.rt_flags = RTF_UP | RTF_GATEWAY;
        char devBuf[IFNAMSIZ]{};
        std::strncpy(devBuf, ifname, IFNAMSIZ - 1);
        rt.rt_dev = devBuf;
        if (::ioctl(sock.Get(), SIOCADDRT, &rt) < 0 && errno != EEXIST)
        {
            return false;
        }
    }

    return true;
}

void WriteResolvConf(std::string_view header, std::string_view serverListCsv, std::string_view searchCsv, bool natFallback)
{
    std::string body(header.empty() ? proto::kResolvConfFullHeader : header);
    if (body.back() != '\n')
    {
        body.push_back('\n');
    }

    bool wroteServer = false;
    while (!serverListCsv.empty())
    {
        const std::string server = TrimWhitespace(TakeField(serverListCsv, ','));
        if (!server.empty())
        {
            body += "nameserver " + server + "\n";
            wroteServer = true;
        }
    }
    if (!wroteServer && natFallback)
    {
        body += "nameserver 10.0.2.3\n";
    }

    bool wroteSearch = false;
    while (!searchCsv.empty())
    {
        const std::string domain = TrimWhitespace(TakeField(searchCsv, ','));
        if (!domain.empty())
        {
            body += wroteSearch ? " " : "search ";
            body += domain;
            wroteSearch = true;
        }
    }
    if (wroteSearch)
    {
        body.push_back('\n');
    }

    (void)WriteFileAtomic(kSharedResolvConfPath, body);
}

// ============================================================================
// PID 1 <-> Distro Init Bridge Broker Protocol (AF_UNIX SOCK_SEQPACKET)
// ============================================================================

enum BrokerOp : uint32_t
{
    kBrokerConnectHost = 1,
    kBrokerRegisterListener = 2,
    kBrokerUnregisterListener = 3,
};

struct BrokerReq
{
    uint32_t op = 0;
    uint32_t arg = 0;
};

struct BrokerResp
{
    int32_t err = 0;
    uint32_t port = 0;
};

// Private pipe between two invocations of this same /init binary. The header is
// followed by four NUL-terminated strings (fs type, mount options, distro name, device).
struct DistroLaunchHeader
{
    uint64_t rootPid;
    uint32_t lun;
    uint32_t flags;
    uint32_t debug;
    uint32_t stringBytes;
    Clock::time_point deviceDeadline{}; // Same monotonic clock in both /init processes.
};
static_assert(std::is_trivially_copyable_v<DistroLaunchHeader>);

// Keep the original 1 MiB launch budget including the VM ID. The old envelope
// used 34 fixed bytes and five length prefixes, excluding the string contents.
constexpr size_t kMaxLaunchText = 1024 * 1024 - 34 - 5 * sizeof(uint32_t);

bool SendInstanceResult(
    GuestChannel& channel,
    uint64_t pid,
    int32_t result = 0,
    proto::LX_MINI_CREATE_INSTANCE_STEP step = proto::LxInitCreateInstanceStepNone)
{
    proto::LX_MINI_INIT_CREATE_INSTANCE_RESULT reply{};
    reply.Result = result > 0 ? -result : result;
    reply.FailureStep = step;
    reply.Pid = pid;
    return channel.SendNonTxStruct(reply);
}

// ============================================================================
// PID 1 BridgeHub: TCP Bridge + Control Dispatcher + Local/Remote Listeners
// ============================================================================

class BridgeHub
{
public:
    explicit BridgeHub(BootConfig cfg) : m_cfg(std::move(cfg)) {}

    ~BridgeHub()
    {
        Stop();
    }

    int ConnectHost(uint32_t targetPort, int timeoutMs = 5000) const noexcept
    {
        UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!fd)
        {
            return -1;
        }
        SetTcpNoDelay(fd.Get());

        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(m_cfg.hostPort);
        if (::inet_pton(AF_INET, m_cfg.hostIp.c_str(), &addr.sin_addr) != 1)
        {
            return -1;
        }

        const int flags = ::fcntl(fd.Get(), F_GETFL, 0);
        if (flags >= 0)
        {
            (void)::fcntl(fd.Get(), F_SETFL, flags | O_NONBLOCK);
        }

        int rc = ::connect(fd.Get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
        if (rc < 0)
        {
            if (errno != EINPROGRESS)
            {
                return -1;
            }
            if (!PollFd(fd.Get(), POLLOUT, timeoutMs))
            {
                return -1;
            }
            int soErr = 0;
            socklen_t soLen = sizeof(soErr);
            if (::getsockopt(fd.Get(), SOL_SOCKET, SO_ERROR, &soErr, &soLen) < 0 || soErr != 0)
            {
                errno = soErr ? soErr : ECONNREFUSED;
                return -1;
            }
        }

        if (flags >= 0)
        {
            (void)::fcntl(fd.Get(), F_SETFL, flags);
        }

        vm::BridgeConnHeader hdr{};
        hdr.magic = vm::kBridgeMagicGuest;
        hdr.targetPort = targetPort;
        hdr.token = m_cfg.token;
        if (!WriteAll(fd.Get(), &hdr, sizeof(hdr), timeoutMs))
        {
            return -1;
        }
        return fd.Release();
    }

    bool StartControlChannel()
    {
        int ctrlFd = -1;
        for (int attempt = 0; attempt < 100; ++attempt)
        {
            ctrlFd = ConnectHost(vm::kBridgeControlPort, 2000);
            if (ctrlFd >= 0)
            {
                break;
            }
            ::usleep(50 * 1000);
        }
        if (ctrlFd < 0)
        {
            LogMsg(true, "Failed to connect bridge control channel to %s:%u", m_cfg.hostIp.c_str(), m_cfg.hostPort);
            return false;
        }
        m_ctrlFd.store(ctrlFd, std::memory_order_release);
        m_stop.store(false, std::memory_order_release);
        m_dispatchThread = std::thread([this]() { ControlDispatchLoop(); });
        return true;
    }

    void Stop()
    {
        m_stop.store(true, std::memory_order_release);
        const int cfd = m_ctrlFd.exchange(-1, std::memory_order_acq_rel);
        if (cfd >= 0)
        {
            ::shutdown(cfd, SHUT_RDWR);
            ::close(cfd);
        }
        if (m_dispatchThread.joinable())
        {
            m_dispatchThread.join();
        }
        std::lock_guard<std::mutex> lock(m_listenersMutex);
        for (auto& [port, listener] : m_listeners)
        {
            listener->Close();
        }
        m_listeners.clear();
    }

    // Localhost workers consume an in-process queue. Distro workers receive fds over SOCK_SEQPACKET.
    uint32_t RegisterListener(UniqueFd deliverFd = {}, uint64_t ownerId = 0)
    {
        auto entry = std::make_shared<Listener>();
        entry->isLocal = !deliverFd;
        if (deliverFd)
        {
            struct timeval tv{5, 0};
            (void)::setsockopt(deliverFd.Get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
            entry->deliverFd = std::move(deliverFd);
            entry->ownerId = ownerId;
        }

        std::lock_guard<std::mutex> lock(m_listenersMutex);
        // Scan at most one cycle, skipping well-known WSL ports and live listeners.
        const uint32_t start = m_nextPort;
        do
        {
            const uint32_t port = m_nextPort++;
            if (m_nextPort == 50000)
            {
                m_nextPort = 50011;
            }
            else if (m_nextPort == 60000)
            {
                m_nextPort = 10000;
            }
            if (m_listeners.try_emplace(port, std::move(entry)).second)
            {
                return port;
            }
        } while (m_nextPort != start);
        return 0;
    }

    void UnregisterListener(uint32_t port)
    {
        std::shared_ptr<Listener> removed;
        {
            std::lock_guard<std::mutex> lock(m_listenersMutex);
            auto it = m_listeners.find(port);
            if (it == m_listeners.end())
            {
                return;
            }
            removed = std::move(it->second);
            m_listeners.erase(it);
        }
        removed->Close();
    }

    void UnregisterOwnerListeners(uint64_t ownerId)
    {
        std::vector<std::shared_ptr<Listener>> toClose;
        {
            std::lock_guard<std::mutex> lock(m_listenersMutex);
            for (auto it = m_listeners.begin(); it != m_listeners.end();)
            {
                if (!it->second->isLocal && it->second->ownerId == ownerId)
                {
                    toClose.push_back(std::move(it->second));
                    it = m_listeners.erase(it);
                }
                else
                {
                    ++it;
                }
            }
        }
        for (auto& l : toClose)
        {
            l->Close();
        }
    }

    // Accepts the next reverse-connected TCP fd for a local listener.
    int AcceptLocal(uint32_t port, int timeoutMs)
    {
        auto entry = FindListener(port);
        if (!entry || !entry->isLocal)
        {
            return -1;
        }
        std::unique_lock<std::mutex> lock(entry->mutex);
        entry->cv.wait_for(lock, std::chrono::milliseconds(timeoutMs), [&]() {
            return !entry->queue.empty() || entry->closed || m_stop.load(std::memory_order_acquire);
        });
        if (entry->queue.empty())
        {
            return -1;
        }
        const int fd = entry->queue.front().Release();
        entry->queue.pop_front();
        return fd;
    }

    void RunBrokerLoop(int brokerFd, uint64_t ownerId)
    {
        UniqueFd ownedBroker(brokerFd);
        while (!m_stop.load(std::memory_order_acquire))
        {
            BrokerReq req{};
            UniqueFd received;
            if (RecvMsgWithFds(ownedBroker.Get(), req, {&received, 1}) != sizeof(req))
            {
                break;
            }

            // Only a registration transfers ownership of a listener descriptor.
            if (req.op != kBrokerRegisterListener)
            {
                received.Reset();
            }

            BrokerResp resp{};
            switch (req.op)
            {
            case kBrokerConnectHost:
            {
                const int hostFd = ConnectHost(req.arg, 10000);
                if (hostFd >= 0)
                {
                    (void)SendMsgWithFds(ownedBroker.Get(), resp, {&hostFd, 1});
                    ::close(hostFd);
                    continue;
                }
                resp.err = errno ? errno : ECONNREFUSED;
                break;
            }
            case kBrokerRegisterListener:
                if (received)
                {
                    resp.port = RegisterListener(std::move(received), ownerId);
                    if (resp.port == 0)
                    {
                        resp.err = EADDRINUSE;
                    }
                }
                else
                {
                    resp.err = EINVAL;
                }
                break;
            case kBrokerUnregisterListener:
                UnregisterListener(req.arg);
                break;
            default:
                resp.err = ENOSYS;
                break;
            }
            (void)SendMsgWithFds(ownedBroker.Get(), resp);
        }
        UnregisterOwnerListeners(ownerId);
    }

private:
    struct Listener
    {
        bool isLocal = false;
        UniqueFd deliverFd;
        uint64_t ownerId = 0;
        bool closed = false;
        std::mutex mutex;
        std::condition_variable cv;
        std::deque<UniqueFd> queue;

        void Close() noexcept
        {
            std::lock_guard<std::mutex> lock(mutex);
            closed = true;
            deliverFd.Reset();
            queue.clear();
            cv.notify_all();
        }
    };

    std::shared_ptr<Listener> FindListener(uint32_t port)
    {
        std::lock_guard<std::mutex> lock(m_listenersMutex);
        const auto it = m_listeners.find(port);
        return it == m_listeners.end() ? nullptr : it->second;
    }

    void ControlDispatchLoop()
    {
        while (!m_stop.load(std::memory_order_acquire))
        {
            const int cfd = m_ctrlFd.load(std::memory_order_acquire);
            if (cfd < 0)
            {
                break;
            }
            vm::BridgeConnectRequest req{};
            const int rc = ReadExact(cfd, &req, sizeof(req), -1);
            if (rc <= 0)
            {
                break;
            }

            auto entry = FindListener(req.guestPort);
            if (!entry)
            {
                LogMsg(false, "BridgeConnectRequest for unknown guestPort=%u connId=0x%x", req.guestPort, req.connId);
                continue;
            }

            // Connect synchronously here to preserve strict FIFO ordering for 5-socket process / 4-socket binfmt connects.
            const int fd = ConnectHost(req.connId, 5000);
            if (fd < 0)
            {
                LogMsg(true, "Reverse connect failed for connId=0x%x guestPort=%u (errno=%d)", req.connId, req.guestPort, errno);
                continue;
            }

            UniqueFd connection(fd);
            std::lock_guard<std::mutex> lock(entry->mutex);
            if (entry->closed)
            {
                continue;
            }
            if (entry->isLocal)
            {
                entry->queue.push_back(std::move(connection));
                entry->cv.notify_one();
            }
            else if (!SendMsgWithFds(entry->deliverFd.Get(), req.connId, {&fd, 1}))
            {
                entry->deliverFd.Reset();
                entry->closed = true;
            }
            // SCM_RIGHTS holds its own reference after a successful remote delivery.
        }
    }

    BootConfig m_cfg;
    std::atomic<int> m_ctrlFd{-1};
    std::atomic<bool> m_stop{false};
    std::thread m_dispatchThread;
    std::mutex m_listenersMutex;
    uint32_t m_nextPort = 10000;
    std::unordered_map<uint32_t, std::shared_ptr<Listener>> m_listeners;
};

// ============================================================================
// Distro-Side BrokerClient (Thread-Safe Virtual AF_VSOCK Drop-In)
// ============================================================================

struct VirtualListener
{
    uint32_t port = proto::kUtilityVmInvalidPort;
    int acceptFd = -1;
};

class BrokerClient
{
public:
    explicit BrokerClient(int brokerFd) noexcept : m_brokerFd(brokerFd) {}

    int ConnectHost(uint32_t targetPort)
    {
        auto reply = Request({kBrokerConnectHost, targetPort}, 15000);
        if (reply.fd)
        {
            SetTcpNoDelay(reply.fd.Get());
        }
        return reply.fd.Release();
    }

    VirtualListener Listen()
    {
        int pair[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) < 0)
        {
            return {};
        }

        const uint32_t port = Request({kBrokerRegisterListener, 0}, 10000, UniqueFd(pair[0])).port;
        if (port == 0)
        {
            ::close(pair[1]);
            return {};
        }
        return VirtualListener{port, pair[1]};
    }

    int Accept(int acceptFd, int timeoutMs) const noexcept
    {
        uint32_t tag = 0;
        UniqueFd fd;
        if (acceptFd < 0 || RecvMsgWithFds(acceptFd, tag, {&fd, 1}, timeoutMs) <= 0 || !fd)
        {
            return -1;
        }
        SetTcpNoDelay(fd.Get());
        return fd.Release();
    }

    void CloseListener(VirtualListener& l)
    {
        if (l.acceptFd >= 0)
        {
            ::close(l.acceptFd);
            l.acceptFd = -1;
        }
        if (l.port != proto::kUtilityVmInvalidPort && l.port != 0)
        {
            (void)Request({kBrokerUnregisterListener, l.port}, 2000);
            l.port = proto::kUtilityVmInvalidPort;
        }
    }

private:
    struct Reply
    {
        uint32_t port = 0;
        UniqueFd fd;
    };

    Reply Request(BrokerReq req, int timeoutMs, UniqueFd sendFd = {})
    {
        // A request and its reply must stay paired across concurrent sessions.
        std::lock_guard<std::mutex> lock(m_mutex);
        const int fd = sendFd.Get();
        const bool sent = SendMsgWithFds(m_brokerFd, req, {&fd, sendFd ? 1u : 0u});
        sendFd.Reset();

        BrokerResp resp{};
        UniqueFd received;
        if (!sent || RecvMsgWithFds(m_brokerFd, resp, {&received, 1}, timeoutMs) != sizeof(resp) || resp.err != 0)
        {
            return {};
        }
        return {resp.port, std::move(received)};
    }

    int m_brokerFd = -1;
    std::mutex m_mutex;
};

// ============================================================================
// PID 1: GNS Server Thread (Accept #3)
// ============================================================================

void RunGnsThread(int gnsFd, bool natEnabled)
{
    GuestChannel ch(gnsFd);
    std::vector<uint8_t> buf;
    while (ch.RecvTxRequest(buf) == 1)
    {
        proto::MessageReader reader(buf);
        const auto* hdr = reader.Header();
        if (hdr->MessageType == proto::LxGnsMessageNotification)
        {
            const auto json = reader.ReadTailString(offsetof(proto::LX_GNS_NOTIFICATION, Content)).value_or("");
            if (ExtractJsonStringField(json, "ResourceType") == "DNS")
            {
                WriteResolvConf(
                    ExtractJsonStringField(json, "Options"),
                    ExtractJsonStringField(json, "ServerList"),
                    ExtractJsonStringField(json, "Search"),
                    natEnabled);
            }
        }
        // Acknowledge all GNS transactions, including unhandled notifications.
        if (!ch.SendTxReplyStruct(hdr->TransactionId, proto::LX_GNS_RESULT{}))
        {
            break;
        }
    }
}

// ============================================================================
// PID 1: Localhost TCP Port Tracker & Bidirectional Relay (Accept #4)
// ============================================================================

struct ListenEndpoint
{
    uint16_t family = 0; // Linux AF_INET (2) or AF_INET6 (10)
    uint16_t port = 0;   // Host byte order

    bool operator<(const ListenEndpoint& o) const noexcept
    {
        return (family != o.family) ? (family < o.family) : (port < o.port);
    }
};

void ScanProcNetTcp(const char* path, bool isIpv6, std::set<ListenEndpoint>& out)
{
    std::ifstream ifs(path);
    std::string line;
    std::getline(ifs, line); // Skip header line.
    while (std::getline(ifs, line))
    {
        std::istringstream iss(line);
        std::string sl, localAddr, remAddr, st;
        if (!(iss >> sl >> localAddr >> remAddr >> st))
        {
            continue;
        }
        if (st != "0A" && st != "0a") // TCP_LISTEN == 0x0A
        {
            continue;
        }
        const size_t colon = localAddr.find(':');
        if (colon == std::string::npos)
        {
            continue;
        }
        const std::string ipHex = localAddr.substr(0, colon);
        const auto parsedPort = std::strtoul(localAddr.c_str() + colon + 1, nullptr, 16);
        if (parsedPort == 0 || parsedPort > 65535)
        {
            continue;
        }
        const auto port = static_cast<uint16_t>(parsedPort);

        // /proc/net/tcp{,6} prints addresses as native-order 32-bit words.
        if (!isIpv6 && ipHex.size() == 8)
        {
            const auto address = static_cast<uint32_t>(std::strtoul(ipHex.c_str(), nullptr, 16));
            if (address == INADDR_ANY || address == htonl(INADDR_LOOPBACK))
            {
                out.insert({AF_INET, port});
            }
        }
        else if (isIpv6 && ipHex.size() == 32)
        {
            in6_addr address{};
            for (size_t i = 0; i < 4; ++i)
            {
                address.s6_addr32[i] = static_cast<uint32_t>(std::strtoul(ipHex.substr(i * 8, 8).c_str(), nullptr, 16));
            }
            const bool wildcard = IN6_IS_ADDR_UNSPECIFIED(&address);
            if (wildcard || IN6_IS_ADDR_LOOPBACK(&address))
            {
                out.insert({AF_INET6, port});
            }
            // A dual-stack wildcard also accepts IPv4 loopback connections.
            if (wildcard && TrimWhitespace(ReadSmallFile("/proc/sys/net/ipv6/bindv6only", 16)) != "1")
            {
                out.insert({AF_INET, port});
            }
        }
    }
}

void SpliceTwoSockets(int fdA, int fdB) noexcept
{
    std::vector<uint8_t> buf(proto::kRelayBufferSize);
    struct pollfd pfds[] = {{fdA, POLLIN, 0}, {fdB, POLLIN, 0}};
    while (pfds[0].fd >= 0 || pfds[1].fd >= 0)
    {
        if (::poll(pfds, std::size(pfds), -1) < 0)
        {
            if (errno == EINTR) continue;
            break;
        }

        for (int i : {0, 1})
        {
            if (!(pfds[i].revents & kReadEvents))
            {
                continue;
            }
            // Keep the reverse direction open after one side reaches EOF.
            const int peer = i == 0 ? fdB : fdA;
            const ssize_t n = ::recv(pfds[i].fd, buf.data(), buf.size(), 0);
            if (n <= 0)
            {
                pfds[i].fd = -1;
                ::shutdown(peer, SHUT_WR);
            }
            else if (!WriteAll(peer, buf.data(), static_cast<size_t>(n)))
            {
                return;
            }
        }
    }
}

int ConnectLocalLoopback(uint16_t linuxFamily, uint16_t port) noexcept
{
    auto tryConnect = [&](int af) -> int {
        UniqueFd s(::socket(af, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!s)
        {
            return -1;
        }
        SetTcpNoDelay(s.Get());
        if (af == AF_INET)
        {
            struct sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(port);
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            if (::connect(s.Get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0)
            {
                return s.Release();
            }
        }
        else if (af == AF_INET6)
        {
            struct sockaddr_in6 addr6{};
            addr6.sin6_family = AF_INET6;
            addr6.sin6_port = htons(port);
            addr6.sin6_addr = in6addr_loopback;
            if (::connect(s.Get(), reinterpret_cast<struct sockaddr*>(&addr6), sizeof(addr6)) == 0)
            {
                return s.Release();
            }
        }
        return -1;
    };

    int fd = tryConnect(static_cast<int>(linuxFamily));
    if (fd < 0)
    {
        fd = tryConnect(linuxFamily == AF_INET ? AF_INET6 : AF_INET);
    }
    return fd;
}

void HandleLocalhostDataConnection(int hostFd)
{
    UniqueFd ownedHost(hostFd);
    SetTcpNoDelay(ownedHost.Get());

    proto::LX_INIT_START_SOCKET_RELAY startMsg{};
    if (ReadExact(ownedHost.Get(), &startMsg, sizeof(startMsg), 10000) != 1 ||
        startMsg.Header.MessageType != proto::LxInitMessageStartSocketRelay)
    {
        return;
    }

    UniqueFd localFd(ConnectLocalLoopback(startMsg.Family, startMsg.Port));
    if (!localFd)
    {
        return;
    }

    SpliceTwoSockets(ownedHost.Get(), localFd.Get());
}

void RunLocalhostRelayService(int localhostCtrlFd, BridgeHub& hub, std::atomic<bool>& stopFlag)
{
    GuestChannel ch(localhostCtrlFd);
    const uint32_t relayPort = hub.RegisterListener();
    if (relayPort == 0)
    {
        return;
    }

    // Send non-tx LX_GNS_SET_PORT_LISTENER (Id=1, Step=0).
    proto::LX_GNS_SET_PORT_LISTENER setPort{};
    setPort.HvSocketPort = static_cast<int32_t>(relayPort);
    if (!ch.SendNonTxStruct(setPort))
    {
        hub.UnregisterListener(relayPort);
        return;
    }

    std::thread acceptThread([&hub, relayPort, &stopFlag]() {
        while (!stopFlag.load(std::memory_order_acquire))
        {
            const int connFd = hub.AcceptLocal(relayPort, 500);
            if (connFd < 0)
            {
                continue;
            }
            std::thread(HandleLocalhostDataConnection, connFd).detach();
        }
    });

    auto sendChanges = [&](const auto& endpoints, const auto& previous, proto::LX_MESSAGE_TYPE type) {
        for (const auto& ep : endpoints)
        {
            if (previous.contains(ep))
            {
                continue;
            }
            proto::LX_GNS_PORT_LISTENER_RELAY msg{};
            msg.Header.MessageType = type;
            msg.Family = ep.family;
            msg.Port = ep.port;
            if (!ch.SendTxStart({reinterpret_cast<const uint8_t*>(&msg), sizeof(msg)}))
            {
                return false;
            }
        }
        return true;
    };

    std::set<ListenEndpoint> active;
    while (!stopFlag.load(std::memory_order_acquire))
    {
        // Check if host closed localhostChannel.
        struct pollfd pfd{ch.Fd(), POLLIN, 0};
        if (::poll(&pfd, 1, 250) > 0 && (pfd.revents & kReadEvents))
        {
            char peekByte = 0;
            if (::recv(ch.Fd(), &peekByte, 1, MSG_PEEK | MSG_DONTWAIT) == 0)
            {
                break;
            }
        }

        std::set<ListenEndpoint> current;
        ScanProcNetTcp("/proc/net/tcp", false, current);
        ScanProcNetTcp("/proc/net/tcp6", true, current);

        if (!sendChanges(current, active, proto::LxGnsMessagePortListenerRelayStart) ||
            !sendChanges(active, current, proto::LxGnsMessagePortListenerRelayStop))
        {
            break;
        }
        active = std::move(current);
    }

    // The control socket can close before VM shutdown. Stop accepting before unregistering.
    stopFlag.store(true, std::memory_order_release);
    hub.UnregisterListener(relayPort);
    acceptThread.join();
}

// ============================================================================
// SCSI LUN / Block Device Discovery (Handles Q35 AHCI host0..5 + virtio-scsi)
// ============================================================================

std::string FindBlockDeviceName(uint32_t lun, bool virtioBlk = false)
{
    if (virtioBlk)
    {
        return lun < 26 ? std::string("vd") + static_cast<char>('a' + lun) : std::string{};
    }

    using Directory = std::unique_ptr<DIR, decltype(&::closedir)>;
    Directory devices(::opendir("/sys/bus/scsi/devices"), ::closedir);
    if (!devices)
    {
        return {};
    }

    while (auto* ent = ::readdir(devices.get()))
    {
        unsigned long host, channel, target, devLun;
        if (std::sscanf(ent->d_name, "%lu:%lu:%lu:%lu", &host, &channel, &target, &devLun) != 4 ||
            channel != 0 || target != 0 || devLun != lun)
        {
            continue;
        }

        const std::string path = std::string("/sys/bus/scsi/devices/") + ent->d_name + "/block";
        Directory blocks(::opendir(path.c_str()), ::closedir);
        if (!blocks)
        {
            continue;
        }
        while (auto* block = ::readdir(blocks.get()))
        {
            if (block->d_name[0] != '.')
            {
                return block->d_name;
            }
        }
    }
    return {};
}

std::string EnsureBlockDeviceNode(const std::string& name)
{
    if (name.empty())
    {
        return {};
    }
    const std::string path = "/dev/" + name;
    auto isBlockDevice = [&]() {
        struct stat st{};
        return ::stat(path.c_str(), &st) == 0 && S_ISBLK(st.st_mode);
    };
    if (isBlockDevice())
    {
        return path;
    }

    const std::string majMin = ReadSmallFile("/sys/block/" + name + "/dev", 64);
    unsigned int maj, min;
    if (std::sscanf(majMin.c_str(), "%u:%u", &maj, &min) != 2)
    {
        return {};
    }
    (void)::mknod(path.c_str(), S_IFBLK | 0600, makedev(maj, min));
    return isBlockDevice() ? path : std::string{};
}

bool WaitForDevicePoll(Clock::time_point deadline)
{
    std::this_thread::sleep_until(std::min(deadline, Clock::now() + std::chrono::milliseconds(25)));
    return Clock::now() < deadline;
}

std::string WaitForDistroBlockDevice(uint32_t lun, Clock::time_point deadline)
{
    const auto fallback = Clock::now() + std::chrono::milliseconds(200);
    do
    {
        if (auto path = EnsureBlockDeviceNode(FindBlockDeviceName(lun)); !path.empty())
        {
            return path;
        }

        // Prefer SCSI, then try the corresponding virtio-blk disk.
        if (lun < 26 && Clock::now() >= fallback)
        {
            if (auto path = EnsureBlockDeviceNode(FindBlockDeviceName(lun, true)); !path.empty())
            {
                return path;
            }
        }
    } while (WaitForDevicePoll(deadline));

    // Final immediate check for /dev/vda on LUN 0.
    return lun == 0 ? EnsureBlockDeviceNode("vda") : std::string{};
}

// ============================================================================
// Distro-Side Utilities: wsl.conf, Path Translation, WSLENV, /etc/os-release
// ============================================================================

struct WslConf
{
    bool automountEnabled = true;
    std::string automountRoot = "/mnt/";
    bool interopEnabled = true;
    bool appendWindowsPath = true;
    bool generateHosts = true;
    bool generateResolvConf = true;
    std::string networkHostname;
    std::string defaultUser;
};

bool ParseBoolStr(std::string_view sv, bool fallback) noexcept
{
    const std::string low = ToLowerAscii(TrimWhitespace(sv));
    if (low == "true" || low == "1" || low == "yes")
    {
        return true;
    }
    if (low == "false" || low == "0" || low == "no")
    {
        return false;
    }
    return fallback;
}

std::string ParseConfigValue(std::string_view text)
{
    auto value = TrimWhitespace(text);
    if (value.size() >= 2 && value.front() == value.back() && (value.front() == '"' || value.front() == '\''))
    {
        return value.substr(1, value.size() - 2);
    }
    return value;
}

WslConf ParseWslConf()
{
    WslConf cfg{};
    std::ifstream ifs("/etc/wsl.conf");
    std::string section;
    std::string line;
    while (std::getline(ifs, line))
    {
        const std::string trimmed = TrimWhitespace(std::string_view(line).substr(0, line.find_first_of("#;")));
        if (trimmed.empty())
        {
            continue;
        }
        if (trimmed.front() == '[' && trimmed.back() == ']')
        {
            section = ToLowerAscii(TrimWhitespace(trimmed.substr(1, trimmed.size() - 2)));
            continue;
        }
        const size_t eq = trimmed.find('=');
        if (eq == std::string::npos)
        {
            continue;
        }
        const std::string key = ToLowerAscii(TrimWhitespace(trimmed.substr(0, eq)));
        const std::string val = ParseConfigValue(std::string_view(trimmed).substr(eq + 1));

        if (section == "automount")
        {
            if (key == "enabled") cfg.automountEnabled = ParseBoolStr(val, cfg.automountEnabled);
            else if (key == "root" && !val.empty()) cfg.automountRoot = val;
        }
        else if (section == "interop")
        {
            if (key == "enabled") cfg.interopEnabled = ParseBoolStr(val, cfg.interopEnabled);
            else if (key == "appendwindowspath") cfg.appendWindowsPath = ParseBoolStr(val, cfg.appendWindowsPath);
        }
        else if (section == "network")
        {
            if (key == "hostname") cfg.networkHostname = val;
            else if (key == "generatehosts") cfg.generateHosts = ParseBoolStr(val, cfg.generateHosts);
            else if (key == "generateresolvconf") cfg.generateResolvConf = ParseBoolStr(val, cfg.generateResolvConf);
        }
        else if (section == "user")
        {
            if (key == "default") cfg.defaultUser = val;
        }
    }

    if (cfg.automountRoot.back() != '/')
    {
        cfg.automountRoot.push_back('/');
    }
    return cfg;
}

std::pair<std::string, std::string> ReadOsRelease()
{
    std::string flavor;
    std::string version;
    std::ifstream ifs("/etc/os-release");
    std::string line;
    while (std::getline(ifs, line))
    {
        const size_t eq = line.find('=');
        if (eq == std::string::npos)
        {
            continue;
        }
        const std::string k = TrimWhitespace(line.substr(0, eq));
        const std::string v = ParseConfigValue(std::string_view(line).substr(eq + 1));
        if (k == "ID") flavor = v;
        else if (k == "VERSION_ID") version = v;
    }
    return {flavor, version};
}

std::string TranslateWindowsPathToLinux(std::string_view winPath, std::string_view mountRoot = "/mnt/")
{
    if (winPath.starts_with("\\\\?\\"))
    {
        winPath.remove_prefix(4);
    }
    if (winPath.size() >= 2 && std::isalpha(static_cast<unsigned char>(winPath[0])) && winPath[1] == ':')
    {
        std::string out(mountRoot);
        if (out.empty() || out.back() != '/')
        {
            out.push_back('/');
        }
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(winPath[0]))));
        std::string_view rest = winPath.substr(2);
        while (!rest.empty() && (rest.front() == '\\' || rest.front() == '/'))
        {
            rest.remove_prefix(1);
        }
        if (!rest.empty())
        {
            out.push_back('/');
            for (char c : rest)
            {
                out.push_back(c == '\\' ? '/' : c);
            }
            while (out.size() > mountRoot.size() + 2 && out.back() == '/')
            {
                out.pop_back();
            }
        }
        return out;
    }
    return {};
}

std::string TranslateLinuxPathToWindows(std::string_view linuxPath, bool resolveSymlinks, std::string_view mountRoot = "/mnt/")
{
    std::string resolved(linuxPath);
    if (resolveSymlinks)
    {
        char realBuf[PATH_MAX]{};
        if (::realpath(resolved.c_str(), realBuf) != nullptr)
        {
            resolved = realBuf;
        }
    }
    std::string root(mountRoot);
    if (root.empty() || root.back() != '/')
    {
        root.push_back('/');
    }
    if (resolved.size() >= root.size() + 1 &&
        resolved.starts_with(root) &&
        std::isalpha(static_cast<unsigned char>(resolved[root.size()])) &&
        (resolved.size() == root.size() + 1 || resolved[root.size() + 1] == '/'))
    {
        std::string out;
        out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(resolved[root.size()]))));
        out.push_back(':');
        out.push_back('\\');
        if (resolved.size() > root.size() + 2)
        {
            for (size_t i = root.size() + 2; i < resolved.size(); ++i)
            {
                out.push_back(resolved[i] == '/' ? '\\' : resolved[i]);
            }
        }
        return out;
    }
    return {};
}

enum class EnvTarget { Linux, Windows };

std::string TranslatePathList(std::string_view list, std::string_view mountRoot, EnvTarget target)
{
    const bool toLinux = target == EnvTarget::Linux;
    std::string out;
    while (!list.empty())
    {
        const auto path = TakeField(list, toLinux ? ';' : ':');
        const auto translated = toLinux ? TranslateWindowsPathToLinux(path, mountRoot)
                                        : TranslateLinuxPathToWindows(path, false, mountRoot);
        if (translated.empty())
        {
            continue;
        }
        if (!out.empty())
        {
            out.push_back(toLinux ? ':' : ';');
        }
        out += translated;
    }
    return out;
}

struct WslEnvEntry
{
    std::string name;
    std::string_view flags;
    EnvTarget target;

    std::string Translate(std::string_view value, std::string_view mountRoot) const
    {
        if (flags.find('l') != std::string_view::npos)
        {
            return TranslatePathList(value, mountRoot, target);
        }
        if (flags.find('p') != std::string_view::npos)
        {
            auto path = target == EnvTarget::Linux ? TranslateWindowsPathToLinux(value, mountRoot)
                                                   : TranslateLinuxPathToWindows(value, false, mountRoot);
            if (!path.empty())
            {
                return path;
            }
        }
        return std::string(value);
    }
};

std::optional<WslEnvEntry> NextWslEnvEntry(std::string_view& spec, EnvTarget target)
{
    while (!spec.empty())
    {
        auto flags = TakeField(spec, ':');
        const auto name = TakeField(flags, '/');
        const bool windows = flags.find('w') != std::string_view::npos;
        const bool linux = flags.find('u') != std::string_view::npos;
        // Neither or both direction flags means the variable travels both ways.
        if (name.empty() || (target == EnvTarget::Linux ? windows && !linux : linux && !windows))
        {
            continue;
        }
        return WslEnvEntry{std::string(name), flags, target};
    }
    return std::nullopt;
}

struct UserRecord
{
    std::string name = "root";
    uid_t uid = 0;
    gid_t gid = 0;
    std::string home = "/root";
    std::string shell = "/bin/sh";
};

UserRecord LookupUser(const std::string& username, uint32_t defaultUid)
{
    UserRecord rec{};
    struct passwd* pw = nullptr;
    if (!username.empty())
    {
        pw = ::getpwnam(username.c_str());
    }
    if (pw == nullptr)
    {
        pw = ::getpwuid(static_cast<uid_t>(defaultUid));
    }
    if (pw != nullptr)
    {
        if (pw->pw_name && pw->pw_name[0] != '\0') rec.name = pw->pw_name;
        rec.uid = pw->pw_uid;
        rec.gid = pw->pw_gid;
        if (pw->pw_dir && pw->pw_dir[0] != '\0') rec.home = pw->pw_dir;
        if (pw->pw_shell && pw->pw_shell[0] != '\0') rec.shell = pw->pw_shell;
    }
    else
    {
        rec.uid = static_cast<uid_t>(defaultUid);
        rec.gid = static_cast<gid_t>(defaultUid);
    }
    return rec;
}

// ============================================================================
// Binfmt Interop Relay Handler (Inside Distro Init & Process Relay)
// ============================================================================

sockaddr_un InteropAddress(const char* path) noexcept
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    std::strncpy(address.sun_path, path, sizeof(address.sun_path) - 1);
    return address;
}

UniqueFd ListenForInterop(const char* path)
{
    ::unlink(path);
    UniqueFd listener(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    auto address = InteropAddress(path);
    if (!listener || ::bind(listener.Get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0 ||
        ::listen(listener.Get(), 16) < 0)
    {
        return {};
    }
    (void)::chmod(path, 0666);
    return listener;
}

void HandleBinfmtUnixConnection(int unixFd, BrokerClient& broker, std::shared_ptr<GuestChannel> channel)
{
    UniqueFd client(unixFd);

    uint32_t msgLen = 0;
    UniqueFd stdioFds[3];
    if (RecvMsgWithFds(client.Get(), msgLen, stdioFds, 5000) != sizeof(msgLen) ||
        msgLen < offsetof(proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common) +
                     offsetof(proto::LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer) ||
        msgLen > proto::kMaxMessageSize || !stdioFds[0] || !stdioFds[1] || !stdioFds[2])
    {
        return;
    }

    std::vector<uint8_t> msgBuf(msgLen);
    if (ReadExact(client.Get(), msgBuf.data(), msgBuf.size(), 5000) != 1)
    {
        return;
    }

    auto sendExit = [&](int32_t code) {
        (void)WriteAll(client.Get(), &code, sizeof(code), 2000);
    };

    VirtualListener listener = broker.Listen();
    if (listener.acceptFd < 0)
    {
        sendExit(1);
        return;
    }

    // Patch the allocated virtual port into LX_INIT_CREATE_NT_PROCESS_UTILITY_VM.Port.
    auto* ntMsg = reinterpret_cast<proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(msgBuf.data());
    ntMsg->Port = listener.port;

    if (!channel->SendNonTx(msgBuf, 10000))
    {
        broker.CloseListener(listener);
        sendExit(1);
        return;
    }

    // Accept 4 sockets in exact order: [0]StdIn, [1]StdOut, [2]StdErr, [3]Control.
    UniqueFd socks[proto::kCreateNtProcessSocketCount];
    for (auto& sock : socks)
    {
        sock.Reset(broker.Accept(listener.acceptFd, 10000));
        if (!sock)
        {
            broker.CloseListener(listener);
            sendExit(1);
            return;
        }
    }
    broker.CloseListener(listener);

    // Receive raw LX_INIT_CREATE_PROCESS_RESPONSE (40 bytes) on Sockets[3].
    proto::LX_INIT_CREATE_PROCESS_RESPONSE createResp{};
    if (ReadExact(socks[3].Get(), &createResp, sizeof(createResp), 15000) != 1 ||
        createResp.Header.MessageType != proto::LxInitMessageCreateProcessResponse ||
        createResp.Result != 0)
    {
        sendExit(1);
        return;
    }

    // Relay stdin/stdout/stderr, resize events from binfmt client, and wait for raw ExitStatus on Sockets[3].
    std::vector<uint8_t> ioBuf(proto::kRelayBufferSize);
    struct pollfd pfds[] = {
        {stdioFds[0].Get(), POLLIN, 0},
        {socks[1].Get(), POLLIN, 0},
        {socks[2].Get(), POLLIN, 0},
        {socks[3].Get(), POLLIN, 0},
        {client.Get(), POLLIN, 0},
    };
    int32_t exitCode = 0;
    // A negative poll fd disables that stream without closing its descriptor.
    while (pfds[3].fd >= 0 || pfds[1].fd >= 0 || pfds[2].fd >= 0)
    {
        if (::poll(pfds, std::size(pfds), -1) < 0)
        {
            if (errno == EINTR) continue;
            break;
        }

        if (pfds[0].revents & kReadEvents)
        {
            const ssize_t n = ::read(pfds[0].fd, ioBuf.data(), ioBuf.size());
            if (n <= 0)
            {
                pfds[0].fd = -1;
                ::shutdown(socks[0].Get(), SHUT_WR);
            }
            else if (!WriteAll(socks[0].Get(), ioBuf.data(), static_cast<size_t>(n)))
            {
                pfds[0].fd = -1;
            }
        }
        for (int i : {1, 2}) // Stdout and stderr can keep draining after ExitStatus.
        {
            if (!(pfds[i].revents & kReadEvents))
            {
                continue;
            }
            const ssize_t n = ::recv(pfds[i].fd, ioBuf.data(), ioBuf.size(), 0);
            if (n <= 0)
            {
                pfds[i].fd = -1;
            }
            else
            {
                (void)WriteAll(stdioFds[i].Get(), ioBuf.data(), static_cast<size_t>(n));
            }
        }
        if (pfds[4].revents & kReadEvents)
        {
            uint16_t dims[2]{};
            if (ReadExact(client.Get(), dims, sizeof(dims), 0) != 1)
            {
                break; // Binfmt client disappeared.
            }
            proto::LX_INIT_WINDOW_SIZE_CHANGED resize{};
            resize.Header.MessageType = proto::LxInitMessageWindowSizeChanged;
            resize.Header.MessageSize = sizeof(resize);
            resize.Rows = dims[0];
            resize.Columns = dims[1];
            (void)WriteAll(socks[3].Get(), &resize, sizeof(resize), 2000);
        }
        if (pfds[3].revents & kReadEvents)
        {
            proto::LX_INIT_PROCESS_EXIT_STATUS exitMsg{};
            if (ReadExact(socks[3].Get(), &exitMsg, sizeof(exitMsg), 2000) == 1 &&
                exitMsg.Header.MessageType == proto::LxInitMessageExitStatus)
            {
                exitCode = exitMsg.ExitCode;
            }
            pfds[0].fd = pfds[3].fd = pfds[4].fd = -1;
        }
    }

    sendExit(exitCode);
}

void AcceptInteropClient(int listenFd, BrokerClient& broker, const std::shared_ptr<GuestChannel>& channel)
{
    const int fd = ::accept4(listenFd, nullptr, nullptr, SOCK_CLOEXEC);
    if (fd >= 0)
    {
        std::thread(HandleBinfmtUnixConnection, fd, std::ref(broker), channel).detach();
    }
}

// ============================================================================
// Distro Init: Runtime State & Per-Process 5-Socket Relay
// ============================================================================

struct DistroRuntime
{
    BrokerClient& broker;
    const WslConf wslConf;
    std::string distroName;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> nextInteropId{1};

    std::mutex childrenMutex{};
    std::unordered_set<pid_t> trackedChildren{};
};

struct ParsedProcessRequest
{
    std::string filename;
    std::string cwd;
    std::vector<std::string> args;
    std::vector<std::string> env;
    std::vector<std::string> ntEnv;
    std::string ntPath;
    std::string username;
    uint32_t shellOptions = 0;
    uint32_t defaultUid = 0;
    int32_t flags = 0;
    uint16_t rows = 30;
    uint16_t cols = 120;
};

std::map<std::string, std::string> ParseEnvironment(const std::vector<std::string>& entries)
{
    std::map<std::string, std::string> variables;
    for (const auto& entry : entries)
    {
        const auto eq = entry.find('=');
        if (eq != std::string::npos && eq > 0)
        {
            variables[entry.substr(0, eq)] = entry.substr(eq + 1);
        }
    }
    return variables;
}

void ApplyWslEnvFromWindows(
    std::map<std::string, std::string>& envMap,
    const std::vector<std::string>& ntEnv,
    std::string_view mountRoot)
{
    const auto ntMap = ParseEnvironment(ntEnv);
    const auto specIt = ntMap.find("WSLENV");
    if (specIt == ntMap.end() || specIt->second.empty())
    {
        // Without WSLENV, forward every explicitly provided NT variable.
        for (const auto& [name, value] : ntMap)
        {
            envMap[name] = value;
        }
        return;
    }

    std::string_view spec = specIt->second;
    envMap["WSLENV"] = spec;
    while (auto entry = NextWslEnvEntry(spec, EnvTarget::Linux))
    {
        if (const auto it = ntMap.find(entry->name); it != ntMap.end())
        {
            envMap[entry->name] = entry->Translate(it->second, mountRoot);
        }
    }
}

void DrainFdToSocketNonBlock(int srcFd, int dstSock, std::vector<uint8_t>& buf) noexcept
{
    if (srcFd < 0 || dstSock < 0)
    {
        return;
    }
    const int origFlags = ::fcntl(srcFd, F_GETFL, 0);
    if (origFlags >= 0)
    {
        (void)::fcntl(srcFd, F_SETFL, origFlags | O_NONBLOCK);
    }
    for (int iter = 0; iter < 64; ++iter)
    {
        const ssize_t n = ::read(srcFd, buf.data(), buf.size());
        if (n <= 0)
        {
            break;
        }
        if (!WriteAll(dstSock, buf.data(), static_cast<size_t>(n), 2000))
        {
            break;
        }
    }
    if (origFlags >= 0)
    {
        (void)::fcntl(srcFd, F_SETFL, origFlags);
    }
}

void RunProcessRelay(DistroRuntime& rt, VirtualListener procListener, ParsedProcessRequest req)
{
    // Accept 5 sockets in exact order: [0]StdIn, [1]StdOut, [2]StdErr, [3]TermCtrl, [4]Control.
    UniqueFd sockets[proto::kUtilityVmCreateProcessSocketCount];
    for (auto& sock : sockets)
    {
        sock.Reset(rt.broker.Accept(procListener.acceptFd, 30000));
        if (!sock)
        {
            for (auto& accepted : sockets)
            {
                accepted.Reset();
            }
            rt.broker.CloseListener(procListener);
            return;
        }
    }
    rt.broker.CloseListener(procListener);

    auto& [sockIn, sockOut, sockErr, termCtrl, control] = sockets;
    GuestChannel termCtrlCh(termCtrl.Release());
    auto ctrlCh = std::make_shared<GuestChannel>(control.Release());

    const UserRecord user = LookupUser(req.username, req.defaultUid);

    const bool stdinCon = (req.flags & proto::LxInitCreateProcessFlagsStdInConsole) != 0;
    const bool stdoutCon = (req.flags & proto::LxInitCreateProcessFlagsStdOutConsole) != 0;
    const bool stderrCon = (req.flags & proto::LxInitCreateProcessFlagsStdErrConsole) != 0;
    const bool usePty = stdinCon || stdoutCon || stderrCon;
    const bool interopEnabled =
        rt.wslConf.interopEnabled && ((req.flags & proto::LxInitCreateProcessFlagsInteropEnabled) != 0);

    UniqueFd ptyMaster;
    UniqueFd ptySlave;
    if (usePty)
    {
        struct winsize ws{};
        ws.ws_row = req.rows > 0 ? req.rows : 30;
        ws.ws_col = req.cols > 0 ? req.cols : 120;
        int m = -1, s = -1;
        if (::openpty(&m, &s, nullptr, nullptr, &ws) == 0)
        {
            (void)::fcntl(m, F_SETFD, FD_CLOEXEC);
            (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
            ptyMaster.Reset(m);
            ptySlave.Reset(s);
        }
    }

    UniqueFd stdinPipeRead, stdinPipeWrite;
    UniqueFd stdoutPipeRead, stdoutPipeWrite;
    UniqueFd stderrPipeRead, stderrPipeWrite;

    auto makePipe = [](UniqueFd& r, UniqueFd& w) -> bool {
        int fds[2] = {-1, -1};
        if (::pipe2(fds, O_CLOEXEC) < 0)
        {
            return false;
        }
        r.Reset(fds[0]);
        w.Reset(fds[1]);
        return true;
    };

    const bool childUsesPtyIn = stdinCon && ptySlave;
    const bool childUsesPtyOut = stdoutCon && ptySlave;
    const bool childUsesPtyErr = stderrCon && ptySlave;

    if (!childUsesPtyIn && !makePipe(stdinPipeRead, stdinPipeWrite)) return;
    if (!childUsesPtyOut && !makePipe(stdoutPipeRead, stdoutPipeWrite)) return;
    if (!childUsesPtyErr && !makePipe(stderrPipeRead, stderrPipeWrite)) return;

    // Create per-process WSL_INTEROP Unix socket if interop is enabled.
    UniqueFd interopListenFd;
    std::string interopSockPath;
    if (interopEnabled)
    {
        (void)MkdirP(kWslInteropDir);
        const uint64_t id = rt.nextInteropId.fetch_add(1, std::memory_order_relaxed);
        interopSockPath = std::string(kWslInteropDir) + "/" + std::to_string(id) + "_interop";
        interopListenFd = ListenForInterop(interopSockPath.c_str());
    }

    // Build environment map before fork().
    auto envMap = ParseEnvironment(req.env);
    envMap.try_emplace("TERM", "xterm-256color");
    auto& pathVar = envMap.try_emplace("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin").first->second;
    if (interopEnabled && rt.wslConf.appendWindowsPath && !req.ntPath.empty())
    {
        const std::string extraPath = TranslatePathList(req.ntPath, rt.wslConf.automountRoot, EnvTarget::Linux);
        if (!extraPath.empty())
        {
            pathVar.push_back(':');
            pathVar += extraPath;
        }
    }
    envMap["USER"] = user.name;
    envMap["LOGNAME"] = user.name;
    envMap["HOME"] = user.home;
    envMap["SHELL"] = user.shell;
    if (!rt.distroName.empty())
    {
        envMap["WSL_DISTRO_NAME"] = rt.distroName;
    }
    if (interopListenFd)
    {
        envMap["WSL_INTEROP"] = interopSockPath;
    }
    ApplyWslEnvFromWindows(envMap, req.ntEnv, rt.wslConf.automountRoot);

    std::vector<std::string> envStrings;
    envStrings.reserve(envMap.size());
    for (const auto& [k, v] : envMap)
    {
        envStrings.push_back(k + "=" + v);
    }

    // Shell launches prepend argv[0]. Direct launches already supply it unless argv is empty.
    const bool useShell = req.filename.empty();
    const std::string& execFile = useShell ? user.shell : req.filename;
    if (useShell || req.args.empty())
    {
        std::string argv0 = execFile;
        if (useShell && (req.shellOptions & proto::ShellOptionsLogin))
        {
            if (const auto slash = argv0.rfind('/'); slash != std::string::npos)
            {
                argv0.erase(0, slash + 1);
            }
            argv0.insert(argv0.begin(), '-');
        }
        req.args.insert(req.args.begin(), std::move(argv0));
    }

    auto execArray = [](std::vector<std::string>& values) {
        std::vector<char*> pointers;
        pointers.reserve(values.size() + 1);
        for (auto& value : values)
        {
            pointers.push_back(value.data());
        }
        pointers.push_back(nullptr);
        return pointers;
    };
    const auto cEnvp = execArray(envStrings);
    const auto cArgv = execArray(req.args);

    // Precompute candidate executable paths before fork() so child uses only async-signal-safe execve().
    std::vector<std::string> execCandidates;
    if (execFile.find('/') != std::string::npos)
    {
        execCandidates.push_back(execFile);
    }
    else
    {
        size_t pos = 0;
        while (pos <= pathVar.size())
        {
            const size_t colon = pathVar.find(':', pos);
            std::string dir = pathVar.substr(pos, colon == std::string::npos ? std::string::npos : colon - pos);
            if (dir.empty())
            {
                dir = "."; // Empty PATH entries include the current directory.
            }
            if (dir.back() != '/')
            {
                dir.push_back('/');
            }
            execCandidates.push_back(dir + execFile);
            if (colon == std::string::npos)
            {
                break;
            }
            pos = colon + 1;
        }
    }
    std::vector<const char*> cExecCandidates;
    cExecCandidates.reserve(execCandidates.size());
    for (const auto& c : execCandidates)
    {
        cExecCandidates.push_back(c.c_str());
    }

    // Resolve desired working directory before fork().
    std::string targetCwd;
    if (req.cwd.empty() || req.cwd == "~")
    {
        targetCwd = user.home;
    }
    else if (req.cwd.starts_with("~/"))
    {
        targetCwd = user.home + req.cwd.substr(1);
    }
    else
    {
        targetCwd = req.cwd;
    }

    // Pre-resolve supplementary groups before fork() (getgrouplist is not async-signal-safe).
    std::vector<gid_t> suppGroups;
    if (user.uid != 0)
    {
        int ngroups = 32;
        suppGroups.resize(static_cast<size_t>(ngroups));
        if (::getgrouplist(user.name.c_str(), user.gid, suppGroups.data(), &ngroups) >= 0)
        {
            suppGroups.resize(static_cast<size_t>(ngroups));
        }
        else
        {
            suppGroups.assign(1, user.gid);
        }
    }

    // Sync pipe guarantees parent registers childPid in trackedChildren & opens pidfd before child execs/exits.
    UniqueFd syncRead, syncWrite;
    if (!makePipe(syncRead, syncWrite))
    {
        if (!interopSockPath.empty()) ::unlink(interopSockPath.c_str());
        return;
    }

    const int childInFd = childUsesPtyIn ? ptySlave.Get() : stdinPipeRead.Get();
    const int childOutFd = childUsesPtyOut ? ptySlave.Get() : stdoutPipeWrite.Get();
    const int childErrFd = childUsesPtyErr ? ptySlave.Get() : stderrPipeWrite.Get();
    const int childPtySlave = ptySlave.Get();
    const int childSyncRd = syncRead.Get();
    const char* cTargetCwd = targetCwd.c_str();
    const char* cHomeDir = user.home.c_str();
    const char* cExecFile = execFile.c_str();

    const pid_t childPid = ::fork();
    if (childPid < 0)
    {
        if (!interopSockPath.empty()) ::unlink(interopSockPath.c_str());
        return;
    }

    if (childPid == 0)
    {
        // Child process: strictly async-signal-safe syscalls only!
        ::close(syncWrite.Get());
        char go = 0;
        (void)::read(childSyncRd, &go, 1);
        ::close(childSyncRd);

        // Restore default signals and unmask all signals.
        sigset_t emptyMask;
        sigemptyset(&emptyMask);
        ::sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
        const int resetSigs[] = {SIGPIPE, SIGINT, SIGQUIT, SIGTERM, SIGCHLD, SIGHUP, SIGTSTP, SIGTTIN, SIGTTOU};
        for (int sig : resetSigs)
        {
            ::signal(sig, SIG_DFL);
        }

        if (childPtySlave >= 0)
        {
            (void)::setsid();
            (void)::ioctl(childPtySlave, TIOCSCTTY, 0);
        }

        (void)::dup2(childInFd, STDIN_FILENO);
        (void)::dup2(childOutFd, STDOUT_FILENO);
        (void)::dup2(childErrFd, STDERR_FILENO);

        // Close inherited fds above 2 (all others have O_CLOEXEC, so execve closes them too).
        if (childInFd > 2) ::close(childInFd);
        if (childOutFd > 2 && childOutFd != childInFd) ::close(childOutFd);
        if (childErrFd > 2 && childErrFd != childInFd && childErrFd != childOutFd) ::close(childErrFd);

        if (user.uid != 0)
        {
            if (!suppGroups.empty())
            {
                (void)::setgroups(suppGroups.size(), suppGroups.data());
            }
            (void)::setgid(user.gid);
            (void)::setuid(user.uid);
        }

        if (::chdir(cTargetCwd) < 0 && ::chdir(cHomeDir) < 0)
        {
            (void)::chdir("/");
        }

        int lastErr = ENOENT;
        for (const char* cand : cExecCandidates)
        {
            ::execve(cand, cArgv.data(), cEnvp.data());
            if (errno == ENOEXEC)
            {
                // POSIX fallback: execute script via /bin/sh (stack array only, async-signal-safe).
                char shPath[] = "/bin/sh";
                char* fallback[64]{};
                fallback[0] = shPath;
                fallback[1] = const_cast<char*>(cand);
                size_t dst = 2;
                for (size_t i = 1; i < cArgv.size() && dst < 63; ++i)
                {
                    fallback[dst++] = cArgv[i];
                }
                fallback[dst] = nullptr;
                ::execve(shPath, fallback, cEnvp.data());
            }
            if (errno != ENOENT && errno != ENOTDIR)
            {
                lastErr = errno;
            }
        }

        const char* prefix = "wsl-portable: failed to execute '";
        const char* suffix = "'\n";
        (void)::write(STDERR_FILENO, prefix, std::strlen(prefix));
        (void)::write(STDERR_FILENO, cExecFile, std::strlen(cExecFile));
        (void)::write(STDERR_FILENO, suffix, std::strlen(suffix));
        ::_exit(lastErr == ENOENT ? 127 : 126);
    }

    // Parent process: close child-side pipe/pty fds.
    syncRead.Reset();
    ptySlave.Reset();
    stdinPipeRead.Reset();
    stdoutPipeWrite.Reset();
    stderrPipeWrite.Reset();

    {
        std::lock_guard<std::mutex> lock(rt.childrenMutex);
        rt.trackedChildren.insert(childPid);
    }
    UniqueFd pidFd(static_cast<int>(::syscall(SYS_pidfd_open, childPid, 0)));
    // Release child to exec().
    syncWrite.Reset();

    std::vector<uint8_t> ioBuf(proto::kRelayBufferSize);
    const int ptyTarget = childUsesPtyOut ? sockOut.Get() : sockErr.Get();
    struct pollfd pfds[] = {
        {sockIn.Get(), POLLIN, 0},
        {stdoutPipeRead.Get(), POLLIN, 0},
        {stderrPipeRead.Get(), POLLIN, 0},
        {ptyMaster.Get(), POLLIN, 0},
        {termCtrlCh.Fd(), POLLIN, 0},
        {interopListenFd.Get(), POLLIN, 0},
        {pidFd.Get(), POLLIN, 0},
    };

    auto pumpOutput = [&](pollfd& pollEntry, UniqueFd& pipe, int socket) {
        if (!(pollEntry.revents & kReadEvents))
        {
            return;
        }
        const ssize_t n = ::read(pipe.Get(), ioBuf.data(), ioBuf.size());
        if (n <= 0 || !WriteAll(socket, ioBuf.data(), static_cast<size_t>(n), 10000))
        {
            pollEntry.fd = -1;
            pipe.Reset();
            if (n <= 0)
            {
                ::shutdown(socket, SHUT_WR);
            }
        }
    };

    int32_t exitCode = 0;
    for (;;)
    {
        if (::poll(pfds, std::size(pfds), pidFd ? 500 : 25) < 0)
        {
            if (errno == EINTR) continue;
            break;
        }

        pumpOutput(pfds[1], stdoutPipeRead, sockOut.Get());
        pumpOutput(pfds[2], stderrPipeRead, sockErr.Get());

        // Combined PTY streams stay open until the master closes.
        if (pfds[3].revents & kReadEvents)
        {
            const ssize_t n = ::read(ptyMaster.Get(), ioBuf.data(), ioBuf.size());
            if (n == 0 || (n < 0 && errno == EIO))
            {
                pfds[3].fd = -1;
                if (childUsesPtyOut) ::shutdown(sockOut.Get(), SHUT_WR);
                if (childUsesPtyErr) ::shutdown(sockErr.Get(), SHUT_WR);
            }
            else if (n > 0 && !WriteAll(ptyTarget, ioBuf.data(), static_cast<size_t>(n), 10000))
            {
                pfds[3].fd = -1;
            }
        }

        if (pfds[0].revents & kReadEvents)
        {
            const ssize_t n = ::recv(sockIn.Get(), ioBuf.data(), ioBuf.size(), 0);
            const int dst = childUsesPtyIn ? ptyMaster.Get() : stdinPipeWrite.Get();
            if (n <= 0 || dst < 0 || !WriteAll(dst, ioBuf.data(), static_cast<size_t>(n), 5000))
            {
                pfds[0].fd = -1;
                stdinPipeWrite.Reset(); // Propagate piped stdin EOF to the child.
            }
        }

        // TerminalControl resize messages ignore sequence numbers.
        if (pfds[4].revents & kReadEvents)
        {
            std::vector<uint8_t> ctrlBuf;
            if (termCtrlCh.ReadPacket(ctrlBuf, 1000) <= 0)
            {
                pfds[4].fd = -1;
            }
            else
            {
                proto::MessageReader reader(ctrlBuf);
                const auto* resize = reader.As<proto::LX_INIT_WINDOW_SIZE_CHANGED>();
                if (resize && resize->Header.MessageType == proto::LxInitMessageWindowSizeChanged &&
                    ptyMaster && resize->Rows > 0 && resize->Columns > 0)
                {
                    struct winsize ws{};
                    ws.ws_row = resize->Rows;
                    ws.ws_col = resize->Columns;
                    (void)::ioctl(ptyMaster.Get(), TIOCSWINSZ, &ws);
                }
            }
        }

        if (pfds[5].revents & POLLIN)
        {
            AcceptInteropClient(interopListenFd.Get(), rt.broker, ctrlCh);
        }

        // A missing pidfd falls back to periodic non-blocking waitpid.
        if (pidFd && !(pfds[6].revents & POLLIN) && !rt.stop.load(std::memory_order_acquire))
        {
            continue;
        }
        int status = 0;
        if (::waitpid(childPid, &status, WNOHANG) == childPid)
        {
            exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : status;
        }
        else if (rt.stop.load(std::memory_order_acquire))
        {
            ::kill(childPid, SIGKILL);
            (void)::waitpid(childPid, &status, 0);
            exitCode = 1;
        }
        else
        {
            continue;
        }
        std::lock_guard<std::mutex> lock(rt.childrenMutex);
        rt.trackedChildren.erase(childPid);
        break;
    }

    // Drain all remaining child output before sending ExitStatus.
    DrainFdToSocketNonBlock(stdoutPipeRead.Get(), sockOut.Get(), ioBuf);
    DrainFdToSocketNonBlock(stderrPipeRead.Get(), sockErr.Get(), ioBuf);
    DrainFdToSocketNonBlock(pfds[3].fd, ptyTarget, ioBuf);

    // Send LX_INIT_PROCESS_EXIT_STATUS (Non-Tx, Step=0) on Sockets[4] and wait for MANDATORY host echo ACK!
    proto::LX_INIT_PROCESS_EXIT_STATUS exitMsg{};
    exitMsg.ExitCode = exitCode;
    if (ctrlCh->SendNonTxStruct(exitMsg, 10000))
    {
        std::vector<uint8_t> ackBuf;
        (void)ctrlCh->RecvNonTx(ackBuf, 10000);
    }
    ctrlCh->Close();

    // Final drain after ACK, then close stdout/stderr write halves cleanly.
    DrainFdToSocketNonBlock(stdoutPipeRead.Get(), sockOut.Get(), ioBuf);
    stdoutPipeRead.Reset();
    DrainFdToSocketNonBlock(stderrPipeRead.Get(), sockErr.Get(), ioBuf);
    stderrPipeRead.Reset();
    DrainFdToSocketNonBlock(pfds[3].fd, ptyTarget, ioBuf);

    ::shutdown(sockIn.Get(), SHUT_RD);
    ::shutdown(sockOut.Get(), SHUT_WR);
    ::shutdown(sockErr.Get(), SHUT_WR);

    if (!interopSockPath.empty())
    {
        ::unlink(interopSockPath.c_str());
    }
}

// ============================================================================
// Distro Init: Session Loop, DrvFs Mounting & Distro Lifecycle
// ============================================================================

void RunSessionLoop(DistroRuntime& rt, int sessionFd)
{
    GuestChannel sessionCh(sessionFd);
    std::vector<uint8_t> buf;
    while (!rt.stop.load(std::memory_order_acquire))
    {
        const int rc = sessionCh.RecvTxRequest(buf, 1000);
        if (rc < 0 && errno == ETIMEDOUT)
        {
            continue;
        }
        if (rc <= 0)
        {
            break;
        }

        proto::MessageReader reader(buf);
        const auto* hdr = reader.Header();
        const uint32_t txId = hdr->TransactionId;

        if (hdr->MessageType == proto::LxInitMessageCreateProcessUtilityVm)
        {
            const auto* msg = reader.As<proto::LX_INIT_CREATE_PROCESS_UTILITY_VM>();
            if (msg == nullptr)
            {
                (void)sessionCh.SendTxReplyResult<uint32_t>(txId, proto::kUtilityVmInvalidPort);
                continue;
            }

            ParsedProcessRequest req{};
            req.filename = reader.ReadString(msg->FilenameOffset).value_or("");
            req.cwd = reader.ReadString(msg->CurrentWorkingDirectoryOffset).value_or("");
            req.args = reader.ReadStringArray(msg->CommandLineOffset).value_or(std::vector<std::string>{});
            req.env = reader.ReadStringArray(msg->EnvironmentOffset).value_or(std::vector<std::string>{});
            req.ntEnv = reader.ReadStringArray(msg->NtEnvironmentOffset).value_or(std::vector<std::string>{});
            req.ntPath = reader.ReadString(msg->NtPathOffset).value_or("");
            req.username = reader.ReadString(msg->UsernameOffset).value_or("");
            req.shellOptions = msg->ShellOptions;
            req.defaultUid = msg->DefaultUid;
            req.flags = msg->Flags;
            req.rows = msg->Rows;
            req.cols = msg->Columns;

            VirtualListener procListener = rt.broker.Listen();
            if (procListener.acceptFd < 0)
            {
                (void)sessionCh.SendTxReplyResult<uint32_t>(txId, proto::kUtilityVmInvalidPort);
                continue;
            }

            if (!sessionCh.SendTxReplyResult<uint32_t>(txId, procListener.port))
            {
                rt.broker.CloseListener(procListener);
                break;
            }

            std::thread(RunProcessRelay, std::ref(rt), procListener, std::move(req)).detach();
        }
        else
        {
            (void)sessionCh.SendTxReplyResult<int32_t>(txId, -ENOSYS);
        }
    }
}

void MountDrvFsDrives(const DistroRuntime& rt, std::vector<std::string>& mounts, uint32_t volumesBitmap, uint32_t defaultOwnerUid)
{
    if (!rt.wslConf.automountEnabled || volumesBitmap == 0)
    {
        return;
    }

    const UserRecord owner = LookupUser("", defaultOwnerUid);
    for (uint32_t i = 0; i < 26; ++i)
    {
        if ((volumesBitmap & (1u << i)) == 0)
        {
            continue;
        }
        const char upper = static_cast<char>('A' + i);
        const char lower = static_cast<char>('a' + i);
        const std::string target = rt.wslConf.automountRoot + lower;
        if (!MkdirP(target) || std::find(mounts.begin(), mounts.end(), target) != mounts.end())
        {
            continue;
        }

        // Under QEMU zero-admin backend, in-process Plan9Server always serves on port 50002.
        UniqueFd p9Fd(rt.broker.ConnectHost(proto::kUtilityVmPlan9DrvFsPort));
        if (!p9Fd)
        {
            LogMsg(false, "DrvFs connect to port 50002 failed for %c:", upper);
            continue;
        }

        const std::string source = std::string(1, upper) + ":\\";
        std::string opts = "trans=fd,rfdno=" + std::to_string(p9Fd.Get()) +
                           ",wfdno=" + std::to_string(p9Fd.Get()) +
                           ",version=9p2000.L,msize=65536,cache=mmap,aname=drvfs;path=" + source +
                           ";uid=" + std::to_string(owner.uid) +
                           ";gid=" + std::to_string(owner.gid) +
                           ";symlinkroot=" + rt.wslConf.automountRoot;

        if (::mount(source.c_str(), target.c_str(), "9p", MS_NOATIME, opts.c_str()) == 0)
        {
            // The 9P client keeps its own file reference after p9Fd goes out of scope.
            mounts.push_back(target);
            LogMsg(false, "Mounted DrvFs %s -> %s", source.c_str(), target.c_str());
        }
        else
        {
            LogMsg(true, "mount 9p %s -> %s failed (errno=%d)", source.c_str(), target.c_str(), errno);
        }
    }
}

void ApplyTimezone(std::string_view timezone)
{
    if (timezone.empty())
    {
        return;
    }
    const std::string path = "/usr/share/zoneinfo/" + std::string(timezone);
    if (::access(path.c_str(), R_OK) == 0)
    {
        ::unlink("/etc/localtime");
        (void)::symlink(path.c_str(), "/etc/localtime");
    }
}

void WriteEtcHosts(const std::string& hostname, std::string_view windowsHosts)
{
    std::string content =
        "# This file was automatically generated by WSL. To stop automatic generation of this file, add the following entry to /etc/wsl.conf:\n"
        "# [network]\n"
        "# generateHosts = false\n"
        "127.0.0.1\tlocalhost\n";
    if (!hostname.empty())
    {
        content += "127.0.1.1\t" + hostname + ".localdomain\t" + hostname + "\n";
    }
    if (!windowsHosts.empty())
    {
        content += "\n";
        content += windowsHosts;
        if (content.back() != '\n')
        {
            content.push_back('\n');
        }
    }
    content +=
        "\n# The following lines are desirable for IPv6 capable hosts\n"
        "::1\tip6-localhost ip6-loopback\n"
        "fe00::0\tip6-localnet\n"
        "ff00::0\tip6-mcastprefix\n"
        "ff02::1\tip6-allnodes\n"
        "ff02::2\tip6-allrouters\n";
    (void)WriteFileAtomic("/etc/hosts", content);
}

void RunDistroOrphanReaper(DistroRuntime& rt)
{
    while (!rt.stop.load(std::memory_order_acquire))
    {
        siginfo_t info{};
        if (::waitid(P_ALL, 0, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid > 0)
        {
            bool tracked;
            {
                std::lock_guard<std::mutex> lock(rt.childrenMutex);
                tracked = rt.trackedChildren.contains(info.si_pid);
            }
            if (!tracked)
            {
                (void)::waitpid(info.si_pid, nullptr, WNOHANG);
                continue;
            }
        }
        ::usleep(100 * 1000);
    }
}

int RunDistroInit(int brokerFd, int cfgFd)
{
    ::signal(SIGPIPE, SIG_IGN);
    ::umask(0);

    UniqueFd ownedCfg(cfgFd);
    DistroLaunchHeader spec{};
    std::array<const char*, 4> fields{};
    if (ReadExact(ownedCfg.Get(), &spec, sizeof(spec), 5000) != 1 || spec.stringBytes > kMaxLaunchText + fields.size())
    {
        return 1;
    }
    std::string strings(spec.stringBytes, '\0');
    if (ReadExact(ownedCfg.Get(), strings.data(), strings.size(), 5000) != 1)
    {
        return 1;
    }
    ownedCfg.Reset();

    size_t pos = 0;
    for (auto& field : fields)
    {
        const auto end = strings.find('\0', pos);
        if (end == std::string::npos)
        {
            return 1;
        }
        field = strings.c_str() + pos;
        pos = end + 1;
    }
    auto [fsType, mountOptions, launchName, initialPath] = fields;
    g_debugLog = spec.debug != 0;

    BrokerClient broker(brokerFd);

    auto reportBootFailure = [&](int32_t errCode, proto::LX_MINI_CREATE_INSTANCE_STEP step) -> int {
        const int initFd = broker.ConnectHost(proto::kUtilityVmInitPort);
        if (initFd >= 0)
        {
            GuestChannel ch(initFd);
            (void)SendInstanceResult(ch, spec.rootPid, errCode, step);
        }
        return 1;
    };

    // Isolate mount propagation before mounting distro ext4.
    (void)::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);

    const std::string rootDir = "/distro/" + std::to_string(spec.lun);
    if (!MkdirP(rootDir))
    {
        return reportBootFailure(errno, proto::LxInitCreateInstanceStepMountDisk);
    }

    if (*fsType == '\0')
    {
        fsType = "ext4";
    }
    const unsigned long roFlag = (spec.flags & proto::LxMiniInitMessageFlagMountReadOnly) ? MS_RDONLY : 0;
    const char* optsPtr = *mountOptions ? mountOptions : nullptr;
    std::string devPath = initialPath;
    const bool virtioBlk = devPath.starts_with("/dev/vd");
    auto tryMount = [&]() {
        if (::mount(devPath.c_str(), rootDir.c_str(), fsType, roFlag, optsPtr) == 0 ||
            ::mount(devPath.c_str(), rootDir.c_str(), fsType, roFlag, nullptr) == 0)
        {
            return 0;
        }
        return errno;
    };

    // A recently detached disk can still have a node while its replacement is probing.
    // Recheck the same LUN and bus within the original discovery deadline.
    int mountError = tryMount();
    while (mountError == ENXIO && WaitForDevicePoll(spec.deviceDeadline))
    {
        auto path = EnsureBlockDeviceNode(FindBlockDeviceName(spec.lun, virtioBlk));
        if (!path.empty())
        {
            devPath = std::move(path);
            mountError = tryMount();
        }
    }
    if (mountError != 0)
    {
        LogMsg(true, "mount(%s -> %s, %s) failed: errno=%d", devPath.c_str(), rootDir.c_str(), fsType, mountError);
        return reportBootFailure(mountError, proto::LxInitCreateInstanceStepMountDisk);
    }

    // Prepare mountpoints & bind mounts inside distro rootfs before chroot().
    (void)MkdirP(rootDir + "/dev");
    (void)MkdirP(rootDir + "/dev/pts");
    (void)MkdirP(rootDir + "/dev/shm", 01777);
    (void)MkdirP(rootDir + "/proc", 0555);
    (void)MkdirP(rootDir + "/sys", 0555);
    (void)MkdirP(rootDir + "/run");
    (void)MkdirP(rootDir + "/tmp", 01777);
    (void)MkdirP(rootDir + "/mnt");
    (void)MkdirP(rootDir + "/mnt/wsl");

    // Bind-mount /init read-only at <root>/init.
    {
        const std::string dstInit = rootDir + "/init";
        struct stat st{};
        if (::lstat(dstInit.c_str(), &st) == 0 && S_ISLNK(st.st_mode))
        {
            ::unlink(dstInit.c_str());
        }
        const int touchFd = ::open(dstInit.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0755);
        if (touchFd >= 0) ::close(touchFd);
        if (::mount("/init", dstInit.c_str(), nullptr, MS_BIND, nullptr) == 0)
        {
            (void)::mount(nullptr, dstInit.c_str(), nullptr, MS_BIND | MS_REMOUNT | MS_RDONLY, nullptr);
        }
    }

    // Bind-mount /dev, /dev/pts, /mnt/wsl, and mount fresh /dev/shm, /run, /sys.
    (void)::mount("/dev", (rootDir + "/dev").c_str(), nullptr, MS_BIND, nullptr);
    (void)::mount("/dev/pts", (rootDir + "/dev/pts").c_str(), nullptr, MS_BIND, nullptr);
    (void)::mount("tmpfs", (rootDir + "/dev/shm").c_str(), "tmpfs", 0, "mode=1777");
    (void)::mount("tmpfs", (rootDir + "/run").c_str(), "tmpfs", 0, "mode=0755");
    (void)::mount("sysfs", (rootDir + "/sys").c_str(), "sysfs", 0, nullptr);
    (void)::mount("/mnt/wsl", (rootDir + "/mnt/wsl").c_str(), nullptr, MS_BIND, nullptr);

    if (::chdir(rootDir.c_str()) < 0 || ::chroot(".") < 0 || ::chdir("/") < 0)
    {
        return reportBootFailure(errno, proto::LxInitCreateInstanceStepLaunchInit);
    }

    // Mount fresh /proc inside the distro PID namespace and binfmt_misc.
    (void)::mount("proc", "/proc", "proc", 0, nullptr);
    (void)::mount("binfmt_misc", "/proc/sys/fs/binfmt_misc", "binfmt_misc", MS_RELATIME, nullptr);
    if (::access(kBinfmtStatusPath, F_OK) != 0)
    {
        RegisterBinfmtInterop();
    }
    (void)MkdirP(kWslInteropDir);

    // Connect Accept #5 (distro initChannel) on port 50000 and send LX_MINI_INIT_CREATE_INSTANCE_RESULT.
    const int initFd = broker.ConnectHost(proto::kUtilityVmInitPort);
    if (initFd < 0)
    {
        return 1;
    }
    GuestChannel initCh(initFd);
    if (!SendInstanceResult(initCh, spec.rootPid))
    {
        return 1;
    }

    DistroRuntime rt{.broker = broker, .wslConf = ParseWslConf(), .distroName = launchName};

    // Wait for LX_INIT_CONFIGURATION_INFORMATION (Tx, Id=0, Step=1).
    std::vector<uint8_t> cfgBuf;
    if (initCh.RecvTxRequest(cfgBuf, 30000) != 1)
    {
        return 1;
    }
    proto::MessageReader cfgReader(cfgBuf);
    const auto* cfgMsg = cfgReader.As<proto::LX_INIT_CONFIGURATION_INFORMATION>();
    if (cfgMsg == nullptr || cfgMsg->Header.MessageType != proto::LxInitMessageInitialize)
    {
        return 1;
    }

    if (auto name = cfgReader.ReadString(cfgMsg->DistributionNameOffset); name && !name->empty())
    {
        rt.distroName = *name;
    }

    const std::string hostname = rt.wslConf.networkHostname.empty()
        ? std::string(cfgReader.ReadString(cfgMsg->HostnameOffset).value_or(""))
        : rt.wslConf.networkHostname;
    if (!hostname.empty())
    {
        (void)::sethostname(hostname.c_str(), hostname.size());
    }
    if (rt.wslConf.generateHosts)
    {
        WriteEtcHosts(hostname, cfgReader.ReadString(cfgMsg->WindowsHostsOffset).value_or(""));
    }
    if (rt.wslConf.generateResolvConf)
    {
        ::unlink("/etc/resolv.conf");
        (void)::symlink(kSharedResolvConfPath, "/etc/resolv.conf");
    }
    ApplyTimezone(cfgReader.ReadString(cfgMsg->TimezoneOffset).value_or(""));

    // Resolve effective default UID (honoring /etc/wsl.conf [user] default=).
    uint32_t defaultUid = cfgMsg->DrvFsDefaultOwner;
    if (!rt.wslConf.defaultUser.empty())
    {
        if (struct passwd* pw = ::getpwnam(rt.wslConf.defaultUser.c_str()))
        {
            defaultUid = static_cast<uint32_t>(pw->pw_uid);
        }
    }

    // Mount Windows DrvFs drives via 9P2000.L over port 50002.
    std::vector<std::string> drvfsMounts;
    if (cfgMsg->DrvfsMount != proto::LxInitDrvfsMountNone)
    {
        MountDrvFsDrives(rt, drvfsMounts, cfgMsg->DrvFsVolumesBitmap, defaultUid);
    }

    // Allocate distro-level InteropPort before replying.
    VirtualListener distroInteropListener;
    if (rt.wslConf.interopEnabled)
    {
        distroInteropListener = broker.Listen();
    }

    const auto [flavor, version] = ReadOsRelease();
    uint64_t pidNsIno = 0;
    {
        struct stat st{};
        if (::stat("/proc/self/ns/pid", &st) == 0)
        {
            pidNsIno = static_cast<uint64_t>(st.st_ino);
        }
    }

    {
        proto::MessageWriter<proto::LX_INIT_CONFIGURATION_INFORMATION_RESPONSE> resp;
        resp->Plan9Port = proto::kUtilityVmInvalidPort;
        resp->DefaultUid = defaultUid;
        resp->InteropPort = distroInteropListener.port;
        resp->SystemdEnabled = false;
        resp->PidNamespace = pidNsIno;
        resp.WriteString(resp->FlavorIndex, flavor);
        resp.WriteString(resp->VersionIndex, version);
        if (!initCh.SendTxReply(cfgMsg->Header.TransactionId, resp.Span()))
        {
            broker.CloseListener(distroInteropListener);
            return 1;
        }
    }

    // Immediately accept distro InteropPort (10s timeout matching upstream config.cpp:970-980).
    std::shared_ptr<GuestChannel> distroInteropCh;
    std::thread distroInteropServerThread;
    UniqueFd distroInteropUnixListen;
    if (distroInteropListener.acceptFd >= 0)
    {
        const int interopFd = broker.Accept(distroInteropListener.acceptFd, 10000);
        broker.CloseListener(distroInteropListener);
        if (interopFd >= 0)
        {
            distroInteropCh = std::make_shared<GuestChannel>(interopFd);
            distroInteropUnixListen = ListenForInterop(kDistroInteropSockPath);
            if (distroInteropUnixListen)
            {
                distroInteropServerThread = std::thread([&rt, distroInteropCh, listenFd = distroInteropUnixListen.Get()] {
                    while (!rt.stop.load(std::memory_order_acquire))
                    {
                        if (PollFd(listenFd, POLLIN, 500))
                        {
                            AcceptInteropClient(listenFd, rt.broker, distroInteropCh);
                        }
                    }
                });
            }
        }
    }

    std::thread reaperThread(RunDistroOrphanReaper, std::ref(rt));

    // Main distro init transaction loop on initChannel.
    std::vector<uint8_t> buf;
    while (initCh.RecvTxRequest(buf) == 1)
    {
        proto::MessageReader reader(buf);
        const auto* hdr = reader.Header();
        const uint32_t txId = hdr->TransactionId;

        if (hdr->MessageType == proto::LxInitMessageCreateSession)
        {
            VirtualListener sessListener = broker.Listen();
            if (sessListener.acceptFd < 0)
            {
                break;
            }
            proto::LX_INIT_CREATE_SESSION_RESPONSE resp{};
            resp.Port = sessListener.port;
            if (!initCh.SendTxReplyStruct(txId, resp))
            {
                broker.CloseListener(sessListener);
                break;
            }
            std::thread([&rt, sessListener]() mutable {
                const int sfd = rt.broker.Accept(sessListener.acceptFd, 30000);
                rt.broker.CloseListener(sessListener);
                if (sfd >= 0)
                {
                    RunSessionLoop(rt, sfd);
                }
            }).detach();
        }
        else if (hdr->MessageType == proto::LxInitMessageTimezoneInformation)
        {
            if (const auto* tzMsg = reader.As<proto::LX_INIT_TIMEZONE_INFORMATION>())
            {
                ApplyTimezone(reader.ReadString(tzMsg->TimezoneOffset).value_or(""));
            }
        }
        else if (hdr->MessageType == proto::LxInitMessageRemountDrvfs)
        {
            if (const auto* mnt = reader.As<proto::LX_INIT_MOUNT_DRVFS>())
            {
                const uint32_t uid = (mnt->DefaultOwnerUid >= 0) ? static_cast<uint32_t>(mnt->DefaultOwnerUid) : defaultUid;
                MountDrvFsDrives(rt, drvfsMounts, mnt->VolumesToMount, uid);
            }
            (void)initCh.SendTxReplyResult<int32_t>(txId, 0);
        }
        else if (hdr->MessageType == proto::LxInitMessageStopPlan9Server)
        {
            (void)initCh.SendTxReplyResult<int32_t>(txId, 0);
        }
        else if (hdr->MessageType == proto::LxInitMessageTerminateInstance)
        {
            (void)initCh.SendTxReplyResult<bool>(txId, true);
            break;
        }
        else
        {
            (void)initCh.SendTxReplyResult<int32_t>(txId, -ENOSYS);
        }
    }

    // Clean distro teardown: stop threads, terminate all processes in PID ns, unmount DrvFs, remount ext4 RO, sync.
    rt.stop.store(true, std::memory_order_release);
    if (distroInteropCh)
    {
        distroInteropCh->Close();
    }
    distroInteropUnixListen.Reset();
    if (distroInteropServerThread.joinable())
    {
        distroInteropServerThread.join();
    }
    reaperThread.join();

    (void)::kill(-1, SIGTERM);
    for (int i = 0; i < 10; ++i)
    {
        while (::waitpid(-1, nullptr, WNOHANG) > 0) {}
        ::usleep(50 * 1000);
    }
    (void)::kill(-1, SIGKILL);
    while (::waitpid(-1, nullptr, WNOHANG) > 0) {}

    for (const auto& mnt : drvfsMounts)
    {
        (void)::umount2(mnt.c_str(), MNT_DETACH);
    }

    ::sync();
    (void)::mount(nullptr, "/", nullptr, MS_REMOUNT | MS_RDONLY, nullptr);
    ::sync();
    ::_exit(0);
}

// ============================================================================
// PID 1 Root mini_init Mode
// ============================================================================

struct RunningDistroEntry
{
    uint32_t lun = 0;
    pid_t shimPid = -1;
    proto::Guid instanceId{};
    bool virtioBlk = false;
};

volatile sig_atomic_t g_shimChildPid = -1;

void ShimTermHandler(int) noexcept
{
    const pid_t c = static_cast<pid_t>(g_shimChildPid);
    if (c > 0)
    {
        ::kill(c, SIGKILL);
    }
}

void FlushBlockDevice(uint32_t lun, bool virtioBlk) noexcept
{
    // Never flush a cached sdX name that may have been reassigned to another LUN.
    const auto name = FindBlockDeviceName(lun, virtioBlk);
    if (name.empty())
    {
        return;
    }
    UniqueFd fd(::open(("/dev/" + name).c_str(), O_RDONLY | O_CLOEXEC));
    if (fd && FindBlockDeviceName(lun, virtioBlk) == name)
    {
        (void)::ioctl(fd.Get(), BLKFLSBUF, 0);
    }
}

int RunRootMiniInit()
{
    ::signal(SIGPIPE, SIG_IGN);
    ::umask(0);

    // Block SIGCHLD before any worker threads inherit the signal mask.
    UniqueFd chldSigFd = OpenSignalFd(SIGCHLD);

    // 1. Mount essential kernel & runtime filesystems.
    auto mountBestEffort = [](const char* type, const char* dst, unsigned long flags, const char* data) {
        (void)MkdirP(dst);
        (void)::mount(type, dst, type, flags, data);
    };
    mountBestEffort("devtmpfs", "/dev", MS_NOSUID, "mode=0755");
    mountBestEffort("proc", "/proc", 0, nullptr);
    mountBestEffort("sysfs", "/sys", 0, nullptr);
    mountBestEffort("tmpfs", "/run", MS_NOSUID | MS_NODEV, "mode=0755");
    mountBestEffort("devpts", "/dev/pts", 0, "gid=5,mode=620,ptmxmode=0666");
    mountBestEffort("tmpfs", "/dev/shm", MS_NOSUID | MS_NODEV, "mode=1777");
    mountBestEffort("tmpfs", "/tmp", 0, "mode=1777");
    mountBestEffort("tmpfs", "/mnt/wsl", 0, "mode=0755");
    mountBestEffort("cgroup2", "/sys/fs/cgroup", 0, nullptr);
    mountBestEffort("binfmt_misc", "/proc/sys/fs/binfmt_misc", MS_RELATIME, nullptr);
    RegisterBinfmtInterop();

    // 2. Parse /proc/cmdline.
    const BootConfig cfg = ParseKernelCmdline();
    g_debugLog = cfg.debug;
    BridgeHub hub(cfg);
    std::thread gnsThread;
    auto failBoot = [&]() {
        hub.Stop();
        if (gnsThread.joinable()) gnsThread.join();
        ::sync();
        ::reboot(RB_POWER_OFF);
        return 1;
    };
    if (cfg.hostPort == 0)
    {
        LogMsg(true, "Missing wsl_host_port on /proc/cmdline; powering off");
        return failBoot();
    }

    // 3. Configure lo + eth0 in <1ms via ioctl (no DHCP wait).
    (void)ConfigureIpv4Interface("lo", "127.0.0.1", "255.0.0.0", nullptr);
    for (int i = 0; i < 300; ++i)
    {
        if (::if_nametoindex("eth0") != 0)
        {
            break;
        }
        ::usleep(10 * 1000);
    }
    if (!ConfigureIpv4Interface("eth0", "10.0.2.15", "255.255.255.0", cfg.natEnabled ? "10.0.2.2" : nullptr))
    {
        LogMsg(true, "Failed to configure eth0 (errno=%d)", errno);
    }
    WriteResolvConf(proto::kResolvConfFullHeader, cfg.natEnabled ? "10.0.2.3" : "", "", cfg.natEnabled);

    // 4. Establish persistent Bridge Control channel & start dispatcher.
    if (!hub.StartControlChannel())
    {
        return failBoot();
    }

    // 5. Connect Accept #1 (miniInit) and Accept #2 (notify) on port 50000.
    const int miniFd = hub.ConnectHost(proto::kUtilityVmInitPort, 10000);
    const int notifyFd = hub.ConnectHost(proto::kUtilityVmInitPort, 10000);
    if (miniFd < 0 || notifyFd < 0)
    {
        LogMsg(true, "Failed connecting Accept #1/#2 on port 50000");
        if (miniFd >= 0) ::close(miniFd);
        if (notifyFd >= 0) ::close(notifyFd);
        return failBoot();
    }
    GuestChannel miniCh(miniFd);
    GuestChannel notifyCh(notifyFd);

    // Send LX_INIT_GUEST_CAPABILITIES (Non-Tx, Id=1, Step=0).
    {
        struct utsname u{};
        (void)::uname(&u);
        proto::MessageWriter<proto::LX_INIT_GUEST_CAPABILITIES> caps;
        caps->SeccompAvailable = true;
        caps->Ipv6Available = true;
        caps->HvPciSwiotlbBase = 0;
        caps->HvPciSwiotlbSize = 0;
        caps.WriteString(u.release);
        if (!miniCh.SendNonTx(caps.Span()))
        {
            return failBoot();
        }
    }

    // Receive LX_MINI_INIT_EARLY_CONFIG_MESSAGE (Tx, Id=0, Step=1, NO reply on miniCh!).
    {
        std::vector<uint8_t> earlyBuf;
        if (miniCh.RecvTxRequest(earlyBuf, 30000) != 1)
        {
            return failBoot();
        }
        proto::MessageReader reader(earlyBuf);
        if (const auto* early = reader.As<proto::LX_MINI_INIT_EARLY_CONFIG_MESSAGE>();
            early != nullptr && early->Header.MessageType == proto::LxMiniInitMessageEarlyConfig)
        {
            if (auto host = reader.ReadString(early->HostnameOffset); host && !host->empty())
            {
                (void)::sethostname(host->data(), host->size());
            }
        }
    }

    // ALWAYS connect Accept #3 (gnsChannel) on port 50000 immediately after EarlyConfig!
    const int gnsFd = hub.ConnectHost(proto::kUtilityVmInitPort, 10000);
    if (gnsFd >= 0)
    {
        gnsThread = std::thread(RunGnsThread, gnsFd, cfg.natEnabled);
    }

    // Receive LX_MINI_INIT_CONFIG_MESSAGE (Tx, Id=1, Step=1, NO reply on miniCh!).
    std::atomic<bool> stopLocalhost{false};
    std::thread localhostThread;
    {
        std::vector<uint8_t> initBuf;
        if (miniCh.RecvTxRequest(initBuf, 30000) != 1)
        {
            return failBoot();
        }
        proto::MessageReader reader(initBuf);
        if (const auto* initMsg = reader.As<proto::LX_MINI_INIT_CONFIG_MESSAGE>();
            initMsg != nullptr && initMsg->Header.MessageType == proto::LxMiniInitMessageInitialConfig)
        {
            // Inject boot entropy via RNDADDENTROPY (best-effort).
            if (initMsg->EntropySize > 0 && initMsg->EntropyOffset > 0 &&
                static_cast<size_t>(initMsg->EntropyOffset) + static_cast<size_t>(initMsg->EntropySize) <= initBuf.size())
            {
                UniqueFd urand(::open("/dev/urandom", O_WRONLY | O_CLOEXEC));
                if (urand)
                {
                    const size_t nBytes = static_cast<size_t>(initMsg->EntropySize);
                    std::vector<uint8_t> poolBuf(sizeof(struct rand_pool_info) + nBytes, 0);
                    auto* pool = reinterpret_cast<struct rand_pool_info*>(poolBuf.data());
                    pool->entropy_count = static_cast<int>(nBytes * 8);
                    pool->buf_size = static_cast<int>(nBytes);
                    std::memcpy(pool->buf, initBuf.data() + initMsg->EntropyOffset, nBytes);
                    if (::ioctl(urand.Get(), RNDADDENTROPY, pool) < 0)
                    {
                        (void)::write(urand.Get(), initBuf.data() + initMsg->EntropyOffset, nBytes);
                    }
                }
            }

            // Connect Accept #4 (localhostChannel) when PortTrackerType == Relay.
            if (initMsg->NetworkingConfiguration.PortTrackerType == proto::LxMiniInitPortTrackerTypeRelay)
            {
                const int lhFd = hub.ConnectHost(proto::kUtilityVmInitPort, 10000);
                if (lhFd >= 0)
                {
                    localhostThread = std::thread(RunLocalhostRelayService, lhFd, std::ref(hub), std::ref(stopLocalhost));
                }
            }
        }
    }

    // Track running distros & broker threads.
    std::vector<RunningDistroEntry> distros;
    uint64_t nextBrokerOwnerId = 1;

    auto reapExitedDistros = [&]() {
        if (chldSigFd)
        {
            DrainSignalFd(chldSigFd.Get());
        }
        pid_t exited;
        while ((exited = ::waitpid(-1, nullptr, WNOHANG)) > 0)
        {
            const auto it = std::ranges::find(distros, exited, &RunningDistroEntry::shimPid);
            if (it == distros.end())
            {
                continue;
            }

            // The notify socket carries raw messages with zero transaction ID and step.
            proto::LX_MINI_INIT_CHILD_EXIT_MESSAGE exitMsg{};
            exitMsg.Header.MessageType = proto::LxMiniInitMessageChildExit;
            exitMsg.Header.MessageSize = sizeof(exitMsg);
            exitMsg.ChildPid = static_cast<uint32_t>(exited);
            exitMsg.InstanceId = it->instanceId;
            (void)WriteAll(notifyCh.Fd(), &exitMsg, sizeof(exitMsg), 5000);
            distros.erase(it);
        }
    };

    // Main mini_init loop: poll miniCh and SIGCHLD signalfd until miniCh closes (EOF -> poweroff).
    std::vector<uint8_t> msgBuf;
    struct pollfd pfds[] = {{miniCh.Fd(), POLLIN, 0}, {chldSigFd.Get(), POLLIN, 0}};
    for (;;)
    {
        const int prc = ::poll(pfds, 2, 1000);
        if (prc < 0)
        {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN)
        {
            reapExitedDistros();
        }
        if (!(pfds[0].revents & kReadEvents))
        {
            continue;
        }

        if (miniCh.RecvTxRequest(msgBuf, 5000) <= 0)
        {
            // Host closed miniInitChannel -> graceful VM poweroff!
            break;
        }

        proto::MessageReader reader(msgBuf);
        const auto* hdr = reader.Header();
        const uint32_t txId = hdr->TransactionId;

        if (hdr->MessageType == proto::LxMiniInitMessageLaunchInit)
        {
            const auto* launch = reader.As<proto::LX_MINI_INIT_MESSAGE>();
            if (launch == nullptr)
            {
                continue;
            }
            const uint32_t lun = launch->DeviceId;
            const auto deviceDeadline = Clock::now() + std::chrono::seconds(5);
            const std::string devPath = WaitForDistroBlockDevice(lun, deviceDeadline);
            if (devPath.empty())
            {
                LogMsg(true, "Timed out waiting for SCSI/virtio block device for LUN %u", lun);
                const int errInitFd = hub.ConnectHost(proto::kUtilityVmInitPort, 5000);
                if (errInitFd >= 0)
                {
                    GuestChannel errCh(errInitFd);
                    (void)SendInstanceResult(errCh, 0, -ENODEV, proto::LxInitCreateInstanceStepMountDisk);
                }
                continue;
            }

            // Create broker Unix socketpair & launch-spec pipe for the isolated distro init process.
            int brokerPair[2] = {-1, -1};
            int specPipe[2] = {-1, -1};
            if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, brokerPair) < 0 ||
                ::pipe2(specPipe, O_CLOEXEC) < 0)
            {
                if (brokerPair[0] >= 0) { ::close(brokerPair[0]); ::close(brokerPair[1]); }
                continue;
            }

            // Format argv before fork. The shim and its child must use only async-signal-safe calls.
            std::string brokerArg = std::to_string(brokerPair[1]);
            std::string cfgArg = std::to_string(specPipe[0]);
            char arg0[] = "/init";
            char* argvExec[] = {arg0, const_cast<char*>(kDistroInitFlag), brokerArg.data(), cfgArg.data(), nullptr};
            char* envExec[] = {nullptr};

            const pid_t shimPid = ::fork();
            if (shimPid < 0)
            {
                ::close(brokerPair[0]); ::close(brokerPair[1]);
                ::close(specPipe[0]); ::close(specPipe[1]);
                continue;
            }

            if (shimPid == 0)
            {
                // Shim process: strictly async-signal-safe syscalls only!
                ::close(brokerPair[0]);
                ::close(specPipe[1]);

                sigset_t emptyMask;
                sigemptyset(&emptyMask);
                ::sigprocmask(SIG_SETMASK, &emptyMask, nullptr);
                (void)::prctl(PR_SET_PDEATHSIG, SIGKILL);

                if (::unshare(CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC) < 0)
                {
                    ::_exit(1);
                }

                const pid_t distroPid = ::fork();
                if (distroPid < 0)
                {
                    ::_exit(1);
                }
                if (distroPid == 0)
                {
                    // Distro PID 1: clear FD_CLOEXEC on brokerPair[1] and specPipe[0], exec /init --portable-distro-init.
                    (void)::fcntl(brokerPair[1], F_SETFD, 0);
                    (void)::fcntl(specPipe[0], F_SETFD, 0);

                    ::execve("/init", argvExec, envExec);
                    ::_exit(127);
                }

                // Shim parent: close distro fds, forward SIGTERM -> SIGKILL to distroPid, wait until distro exits.
                ::close(brokerPair[1]);
                ::close(specPipe[0]);
                g_shimChildPid = distroPid;
                ::signal(SIGTERM, ShimTermHandler);
                while (::waitpid(distroPid, nullptr, 0) < 0 && errno == EINTR) {}
                ::_exit(0);
            }

            // PID 1 parent: pass only the fields used by the isolated distro init.
            ::close(brokerPair[1]);
            ::close(specPipe[0]);

            const std::string_view fields[] = {
                reader.ReadString(launch->FsTypeOffset).value_or("ext4"),
                reader.ReadString(launch->MountOptionsOffset).value_or(""),
                reader.ReadString(launch->DistributionNameOffset).value_or(""),
                devPath,
            };
            std::string strings;
            for (auto field : fields)
            {
                strings.append(field);
                strings.push_back('\0');
            }
            const size_t vmIdBytes = reader.ReadString(launch->VmIdOffset).value_or("").size();
            if (strings.size() - std::size(fields) + vmIdBytes <= kMaxLaunchText)
            {
                const DistroLaunchHeader spec{
                    static_cast<uint64_t>(shimPid), lun, launch->Flags, cfg.debug,
                    static_cast<uint32_t>(strings.size()), deviceDeadline};
                (void)WriteAll(specPipe[1], &spec, sizeof(spec), 5000);
                (void)WriteAll(specPipe[1], strings.data(), strings.size(), 5000);
            }
            ::close(specPipe[1]);

            const uint64_t ownerId = nextBrokerOwnerId++;
            std::thread(&BridgeHub::RunBrokerLoop, &hub, brokerPair[0], ownerId).detach();

            distros.push_back(RunningDistroEntry{lun, shimPid, launch->InstanceId, devPath.starts_with("/dev/vd")});
        }
        else if (hdr->MessageType == proto::LxMiniInitMessageEjectVhd)
        {
            const auto* eject = reader.As<proto::EJECT_VHD_MESSAGE>();
            const uint32_t lun = eject ? eject->Lun : proto::kInvalidDeviceId;
            bool virtioBlk = false;

            reapExitedDistros();
            if (auto it = std::ranges::find(distros, lun, &RunningDistroEntry::lun); it != distros.end())
            {
                virtioBlk = it->virtioBlk;
                const pid_t pid = it->shimPid;
                ::kill(pid, SIGTERM);
                bool exited = false;
                for (int i = 0; i < 60; ++i)
                {
                    if (::waitpid(pid, nullptr, WNOHANG) == pid)
                    {
                        exited = true;
                        break;
                    }
                    ::usleep(50 * 1000);
                }
                if (!exited)
                {
                    ::kill(pid, SIGKILL);
                    (void)::waitpid(pid, nullptr, 0);
                }
                distros.erase(it);
            }
            ::sync();
            if (lun != proto::kInvalidDeviceId)
            {
                FlushBlockDevice(lun, virtioBlk);
            }
            ::sync();
            (void)miniCh.SendTxReplyResult<int32_t>(txId, 0);
        }
        else if (hdr->MessageType == proto::LxMiniInitMessageMount)
        {
            proto::LX_MINI_INIT_MOUNT_RESULT_MESSAGE res{};
            res.Result = -ENOSYS;
            res.FailureStep = proto::LxMiniInitMountStepNone;
            (void)miniCh.SendTxReplyStruct(txId, res);
        }
        else if (hdr->MessageType == proto::LxMiniInitMessageUnmount ||
                 hdr->MessageType == proto::LxMiniInitMessageDetach)
        {
            ::sync();
            (void)miniCh.SendTxReplyResult<int32_t>(txId, 0);
        }
        else if (hdr->MessageType == proto::LxInitMessageTerminateInstance)
        {
            (void)miniCh.SendTxReplyResult<bool>(txId, true);
            break;
        }
        else
        {
            (void)miniCh.SendTxReplyResult<int32_t>(txId, 0);
        }
    }

    // Clean VM shutdown sequence: stop all distros, flush filesystems, close bridge, power off.
    for (const auto& d : distros)
    {
        ::kill(d.shimPid, SIGTERM);
    }
    for (int i = 0; i < 40 && !distros.empty(); ++i)
    {
        reapExitedDistros();
        if (!distros.empty())
        {
            ::usleep(50 * 1000);
        }
    }
    for (const auto& d : distros)
    {
        ::kill(d.shimPid, SIGKILL);
        (void)::waitpid(d.shimPid, nullptr, 0);
        FlushBlockDevice(d.lun, d.virtioBlk);
    }
    distros.clear();

    stopLocalhost.store(true, std::memory_order_release);
    miniCh.Close();
    notifyCh.Close();
    hub.Stop();
    if (localhostThread.joinable()) localhostThread.join();
    if (gnsThread.joinable()) gnsThread.join();

    ::sync();
    ::sync();
    ::reboot(RB_POWER_OFF);
    return 0;
}

// ============================================================================
// Binfmt `/init` Child Mode (Invoked by binfmt_misc for Windows `.exe` files)
// ============================================================================

std::string BuildWslEnvBlockForWindows(std::string_view mountRoot)
{
    const char* wslEnvRaw = ::getenv("WSLENV");
    if (!wslEnvRaw)
    {
        return {};
    }

    std::string block;
    std::string_view spec(wslEnvRaw);
    while (auto entry = NextWslEnvEntry(spec, EnvTarget::Windows))
    {
        if (const char* value = ::getenv(entry->name.c_str()))
        {
            block += entry->name;
            block.push_back('=');
            block += entry->Translate(value, mountRoot);
            block.push_back('\0');
        }
    }
    if (!block.empty())
    {
        block.push_back('\0'); // Double-NUL terminated environment block.
    }
    return block;
}

int RunBinfmtClient(int argc, char** argv)
{
    if (argc < 1 || argv[0] == nullptr)
    {
        return 1;
    }

    const WslConf conf = ParseWslConf();
    const std::string filename = TranslateLinuxPathToWindows(argv[0], true, conf.automountRoot);
    if (filename.empty())
    {
        std::fprintf(stderr, "wsl-portable: cannot translate '%s' to a Windows DrvFs path\n", argv[0]);
        return 1;
    }

    char cwdBuf[PATH_MAX]{};
    std::string cwd;
    if (::getcwd(cwdBuf, sizeof(cwdBuf)) != nullptr)
    {
        cwd = TranslateLinuxPathToWindows(cwdBuf, false, conf.automountRoot);
    }

    const std::string envBlock = BuildWslEnvBlockForWindows(conf.automountRoot);

    // Configure raw console mode & query terminal dimensions when stdin is a TTY.
    bool createConPty = false;
    uint16_t rows = 0;
    uint16_t cols = 0;
    struct termios savedTermios{};
    if (::isatty(STDIN_FILENO))
    {
        struct winsize ws{};
        if (::tcgetattr(STDIN_FILENO, &savedTermios) == 0 &&
            ::ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0 &&
            ws.ws_row > 0 && ws.ws_col > 0)
        {
            rows = ws.ws_row;
            cols = ws.ws_col;
            struct termios raw = savedTermios;
            ::cfmakeraw(&raw);
            if (::tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0)
            {
                createConPty = true;
            }
        }
    }
    auto restoreTty = [&]() {
        if (createConPty)
        {
            (void)::tcsetattr(STDIN_FILENO, TCSANOW, &savedTermios);
        }
    };

    // Build exact LX_INIT_CREATE_NT_PROCESS_UTILITY_VM wire packet (PROTOCOL_SPEC.md Section 8).
    // Offsets inside Common are relative to byte 20 (&Common), starting at 25 (byte 45 of outer msg).
    constexpr size_t kCommonOff = offsetof(proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common);
    constexpr size_t kCommonBufOff = offsetof(proto::LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer);

    std::vector<uint8_t> pkt(kCommonOff + kCommonBufOff, 0);
    auto appendStr = [&](std::string_view s, bool addNul = true) -> uint32_t {
        const uint32_t rel = static_cast<uint32_t>(pkt.size() - kCommonOff);
        pkt.insert(pkt.end(), s.begin(), s.end());
        if (addNul)
        {
            pkt.push_back(0);
        }
        return rel;
    };

    const uint32_t fnOff = appendStr(filename);
    const uint32_t cwdOff = appendStr(cwd);
    const uint32_t envOff = envBlock.empty() ? 0u : appendStr(envBlock, false);
    const uint32_t cmdOff = static_cast<uint32_t>(pkt.size() - kCommonOff);
    for (int i = 1; i < argc; ++i)
    {
        std::string_view arg = argv[i] ? argv[i] : "";
        if (i == 1 && arg == argv[0])
        {
            const auto slash = arg.rfind('/');
            if (slash != std::string_view::npos)
            {
                arg.remove_prefix(slash + 1);
            }
        }
        (void)appendStr(arg);
    }
    if (pkt.size() < sizeof(proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM))
    {
        pkt.resize(sizeof(proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM), 0);
    }

    auto* msg = reinterpret_cast<proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(pkt.data());
    msg->Header.MessageType = proto::LxInitMessageCreateProcessUtilityVm;
    msg->Header.MessageSize = static_cast<uint32_t>(pkt.size());
    msg->Header.TransactionId = 0;
    msg->Header.TransactionStep = 0;
    msg->Port = 0; // Filled by relay host with allocated virtual port.
    msg->Common.FilenameOffset = fnOff;
    msg->Common.CurrentWorkingDirectoryOffset = cwdOff;
    msg->Common.EnvironmentOffset = envOff;
    msg->Common.CommandLineOffset = cmdOff;
    msg->Common.CommandLineCount = static_cast<uint16_t>(argc - 1);
    msg->Common.Rows = rows;
    msg->Common.Columns = cols;
    msg->Common.CreatePseudoconsole = createConPty;

    // Locate WSL_INTEROP Unix socket (per-process first, distro fallback second).
    const char* paths[] = {::getenv("WSL_INTEROP"), kDistroInteropSockPath};
    UniqueFd unixSock;
    for (const auto* path : paths)
    {
        if (!path || !*path) continue;
        UniqueFd s(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        if (!s) continue;
        auto address = InteropAddress(path);
        if (::connect(s.Get(), reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0)
        {
            unixSock = std::move(s);
            break;
        }
    }
    if (!unixSock)
    {
        restoreTty();
        std::fprintf(stderr, "wsl-portable: WSL_INTEROP socket unavailable (interop disabled?)\n");
        return 1;
    }

    const uint32_t pktLen = static_cast<uint32_t>(pkt.size());
    const int stdioFds[3] = {STDIN_FILENO, STDOUT_FILENO, STDERR_FILENO};
    if (!SendMsgWithFds(unixSock.Get(), pktLen, stdioFds) ||
        !WriteAll(unixSock.Get(), pkt.data(), pkt.size(), 5000))
    {
        restoreTty();
        return 1;
    }

    // Watch SIGWINCH while awaiting the Windows process exit code from the relay.
    UniqueFd winchFd = createConPty ? OpenSignalFd(SIGWINCH) : UniqueFd{};
    struct pollfd pfds[] = {{unixSock.Get(), POLLIN, 0}, {winchFd.Get(), POLLIN, 0}};
    int32_t exitCode = 1;
    for (;;)
    {
        const int rc = ::poll(pfds, 2, -1);
        if (rc < 0)
        {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN)
        {
            DrainSignalFd(winchFd.Get());
            struct winsize ws{};
            if (::ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 && ws.ws_col > 0)
            {
                uint16_t dims[2] = {ws.ws_row, ws.ws_col};
                (void)WriteAll(unixSock.Get(), dims, sizeof(dims), 1000);
            }
        }
        if (pfds[0].revents & kReadEvents)
        {
            int32_t code = 1;
            if (ReadExact(unixSock.Get(), &code, sizeof(code), 5000) == 1)
            {
                exitCode = code;
            }
            break;
        }
    }

    restoreTty();
    return static_cast<int>(exitCode);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc >= 4 && argv[1] != nullptr && std::strcmp(argv[1], kDistroInitFlag) == 0)
    {
        const int brokerFd = std::atoi(argv[2]);
        const int cfgFd = std::atoi(argv[3]);
        return RunDistroInit(brokerFd, cfgFd);
    }

    if (::getpid() == 1)
    {
        return RunRootMiniInit();
    }

    return RunBinfmtClient(argc - 1, argv + 1);
}
