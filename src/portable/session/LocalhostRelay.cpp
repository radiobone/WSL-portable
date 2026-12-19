// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "LocalhostRelay.h"

#include "../common/SocketUtils.h"

#include <cstring>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <poll.h>
#endif

namespace wsl::portable::session {

std::optional<uint16_t> LinuxAfToWindowsAf(uint16_t linuxAf) noexcept
{
    switch (linuxAf)
    {
    case kLinuxAfInet:
        return kWindowsAfInet;
    case kLinuxAfInet6:
        return kWindowsAfInet6;
    default:
        return std::nullopt;
    }
}

std::optional<uint16_t> WindowsAfToLinuxAf(uint16_t windowsAf) noexcept
{
    switch (windowsAf)
    {
    case kWindowsAfInet:
        return kLinuxAfInet;
    case kWindowsAfInet6:
        return kLinuxAfInet6;
    default:
        return std::nullopt;
    }
}

bool IsLocalhostOrAnyAddress(uint16_t linuxAf, const uint32_t address[4]) noexcept
{
    if (address == nullptr)
    {
        return false;
    }

    uint8_t bytes[16]{};
    std::memcpy(bytes, address, sizeof(bytes));

    if (linuxAf == kLinuxAfInet)
    {
        const bool isAny = (bytes[0] == 0 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 0);
        const bool isLoopback = (bytes[0] == 127 && bytes[1] == 0 && bytes[2] == 0 && bytes[3] == 1);
        return isAny || isLoopback;
    }

    if (linuxAf == kLinuxAfInet6)
    {
        for (int i = 0; i < 15; ++i)
        {
            if (bytes[i] != 0)
            {
                return false;
            }
        }
        return bytes[15] == 0 || bytes[15] == 1;
    }

    return false;
}

std::optional<ParsedLocalhostRelayOp> ParseLocalhostRelayMessage(std::span<const uint8_t> bytes) noexcept
{
    proto::MessageReader reader(bytes);
    if (!reader.HasValidHeader())
    {
        return std::nullopt;
    }

    const auto* hdr = reader.Header();
    if (hdr->MessageType == proto::LxGnsMessagePortListenerRelayStart ||
        hdr->MessageType == proto::LxGnsMessagePortListenerRelayStop)
    {
        const auto* msg = reader.As<proto::LX_GNS_PORT_LISTENER_RELAY>();
        if (msg == nullptr)
        {
            return std::nullopt;
        }
        ParsedLocalhostRelayOp op{};
        op.kind = (hdr->MessageType == proto::LxGnsMessagePortListenerRelayStart)
                      ? ParsedLocalhostRelayOp::Kind::Start
                      : ParsedLocalhostRelayOp::Kind::Stop;
        op.linuxFamily = msg->Family;
        op.port = msg->Port;
        op.bindsLocalhost = IsLocalhostOrAnyAddress(msg->Family, msg->Address);
        op.allocate = (op.kind == ParsedLocalhostRelayOp::Kind::Start);
        op.protocol = 6; // IPPROTO_TCP
        return op;
    }

    if (hdr->MessageType == proto::LxGnsMessagePortMappingRequest)
    {
        const auto* msg = reader.As<proto::LX_GNS_PORT_ALLOCATION_REQUEST>();
        if (msg == nullptr)
        {
            return std::nullopt;
        }
        if (msg->Af < 0 || msg->Af > 0xFFFF)
        {
            return std::nullopt;
        }
        ParsedLocalhostRelayOp op{};
        op.kind = ParsedLocalhostRelayOp::Kind::PortAllocation;
        op.linuxFamily = static_cast<uint16_t>(msg->Af);
        op.port = msg->Port;
        op.bindsLocalhost = IsLocalhostOrAnyAddress(op.linuxFamily, msg->Address32);
        op.allocate = msg->Allocate;
        op.protocol = msg->Protocol;
        return op;
    }

    return std::nullopt;
}

std::vector<uint8_t> BuildStartSocketRelayMessage(uint16_t linuxFamily, uint16_t port, uint64_t bufferSize)
{
    proto::LX_INIT_START_SOCKET_RELAY msg{};
    msg.Family = linuxFamily;
    msg.Port = port;
    msg.BufferSize = bufferSize;

    const auto bytes = FixedMessageBytes(msg);
    return {bytes.begin(), bytes.end()};
}

// ============================================================================
// Runtime LocalhostRelay
// ============================================================================

LocalhostRelay::ListenerEntry::~ListenerEntry()
{
    NativeSocket socket = listenSocket.exchange(kInvalidSocket, std::memory_order_acq_rel);
    CloseNativeSocket(socket);
    if (acceptThread.joinable())
    {
        acceptThread.join();
    }
}

namespace {

void PumpOneWaySocket(NativeSocket src, NativeSocket dst) noexcept
{
    std::vector<uint8_t> buf(kLocalhostRelayBufferSize);
    for (;;)
    {
        const auto n = sockets::RecvChunk(src, buf.data(), buf.size());
        if (n <= 0)
        {
            break;
        }
        const auto size = static_cast<size_t>(n);
        size_t offset = 0;
        while (offset < size)
        {
            const auto sent = sockets::SendChunk(dst, buf.data() + offset, size - offset);
            if (sent <= 0)
            {
                return;
            }
            offset += static_cast<size_t>(sent);
        }
    }
    sockets::Shutdown(dst, sockets::kShutdownWrite);
}

void BridgeTcpAndHvSocket(
    NativeSocket tcpSock,
    const LocalhostRelay::ConnectHvSocketFn& connectHvSocket,
    int32_t guestHvSocketPort,
    uint16_t linuxFamily,
    uint16_t port)
{
    if (guestHvSocketPort <= 0)
    {
        CloseNativeSocket(tcpSock);
        return;
    }

    sockets::EnableOption(tcpSock, IPPROTO_TCP, TCP_NODELAY);
    sockets::SuppressSigPipe(tcpSock);

    auto hvRes = connectHvSocket(static_cast<uint32_t>(guestHvSocketPort));
    if (hvRes.Ok())
    {
        NativeSocket hvSock = hvRes.Value();
        // Send raw LX_INIT_START_SOCKET_RELAY before relaying the TCP stream.
        if (SendAllRawSocket(hvSock, BuildStartSocketRelayMessage(linuxFamily, port)).Ok())
        {
            sockets::SuppressSigPipe(hvSock);
            std::thread guestToHost(PumpOneWaySocket, hvSock, tcpSock);
            PumpOneWaySocket(tcpSock, hvSock);
            guestToHost.join();
        }
        CloseNativeSocket(hvSock);
    }
    CloseNativeSocket(tcpSock);
}

} // namespace

LocalhostRelay::LocalhostRelay(Channel&& localhostChannel, ConnectHvSocketFn connectHvSocket)
    : m_channel(std::move(localhostChannel)), m_connectHvSocket(std::move(connectHvSocket))
{
}

LocalhostRelay::~LocalhostRelay()
{
    Stop();
}

void LocalhostRelay::Start()
{
    m_stopRequested.store(false, std::memory_order_release);
    m_controlThread = std::thread([this]() { ControlLoop(); });
}

void LocalhostRelay::Stop()
{
    m_stopRequested.store(true, std::memory_order_release);
    m_channel.Close();
    if (m_controlThread.joinable())
    {
        m_controlThread.join();
    }
}

void LocalhostRelay::ControlLoop()
{
    // First message on Accept #4 is non-tx LX_GNS_SET_PORT_LISTENER (Id=1, Step=0).
    std::vector<uint8_t> buf;
    auto initRes = m_channel.ReceiveMessageOrClosed(buf, kDefaultChannelTimeoutMs);
    if (!initRes.Ok() || !initRes.Value())
    {
        return;
    }

    proto::MessageReader initReader(buf);
    const auto* setPort = initReader.As<proto::LX_GNS_SET_PORT_LISTENER>();
    if (setPort == nullptr || setPort->Header.MessageType != proto::LxGnsMessageSetPortListener)
    {
        return;
    }
    m_guestHvSocketPort.store(setPort->HvSocketPort, std::memory_order_release);

    while (!m_stopRequested.load(std::memory_order_acquire))
    {
        auto tx = m_channel.ReceiveTransaction(kInfiniteTimeout);
        auto rxRes = tx.ReceiveOrClosed(buf);
        if (!rxRes.Ok() || !rxRes.Value())
        {
            break;
        }

        const auto parsed = ParseLocalhostRelayMessage(buf);
        if (!parsed.has_value())
        {
            continue;
        }

        int32_t rc = 0;
        if (parsed->bindsLocalhost && parsed->protocol == IPPROTO_TCP)
        {
            if (parsed->allocate)
            {
                rc = StartPortListener(parsed->linuxFamily, parsed->port);
            }
            else
            {
                StopPortListener(parsed->linuxFamily, parsed->port);
            }
        }

        // Only allocation requests wait for a reply. Start/Stop notifications are one-way.
        if (parsed->kind == ParsedLocalhostRelayOp::Kind::PortAllocation)
        {
            (void)tx.SendResult<int32_t>(rc);
        }
    }

    m_listeners.clear();
}

int32_t LocalhostRelay::StartPortListener(uint16_t linuxFamily, uint16_t port)
{
    constexpr int32_t kLinuxEaddrInUse = -98;
    constexpr int32_t kLinuxEinval = -22;

    const auto winAf = LinuxAfToWindowsAf(linuxFamily);
    if (!winAf.has_value() || port == 0)
    {
        return kLinuxEinval;
    }

    const auto key = std::make_pair(linuxFamily, port);
    if (auto it = m_listeners.find(key); it != m_listeners.end())
    {
        ++it->second.refCount;
        return 0;
    }

#if defined(_WIN32)
    const SOCKET s = WSASocketW(*winAf, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
#else
    const int s = ::socket(linuxFamily == kLinuxAfInet ? AF_INET : AF_INET6, SOCK_STREAM, IPPROTO_TCP);
#endif
    NativeSocket socket = static_cast<NativeSocket>(s);
    if (socket == kInvalidSocket)
    {
        return kLinuxEinval;
    }

    sockets::EnableOption(socket, SOL_SOCKET, SO_REUSEADDR);
    int bindRc;
    if (linuxFamily == kLinuxAfInet)
    {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bindRc = ::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }
    else
    {
        sockets::EnableOption(socket, IPPROTO_IPV6, IPV6_V6ONLY);
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        addr.sin6_addr = in6addr_loopback;
        bindRc = ::bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
    }

    if (bindRc < 0)
    {
#if defined(_WIN32)
        const int err = WSAGetLastError();
        const bool inUse = err == WSAEADDRINUSE || err == WSAEACCES;
#else
        const bool inUse = errno == EADDRINUSE || errno == EACCES;
#endif
        CloseNativeSocket(socket);
        return inUse ? kLinuxEaddrInUse : kLinuxEinval;
    }
    if (::listen(s, SOMAXCONN) < 0)
    {
        CloseNativeSocket(socket);
        return kLinuxEinval;
    }

    auto& entry = m_listeners[key];
    auto& listenSocket = entry.listenSocket;
    listenSocket.store(socket, std::memory_order_release);
    entry.acceptThread = std::thread([this, &listenSocket, linuxFamily, port, connectFn = m_connectHvSocket]() {
        while (!m_stopRequested.load(std::memory_order_acquire))
        {
            const NativeSocket ls = listenSocket.load(std::memory_order_acquire);
            if (ls == kInvalidSocket)
            {
                break;
            }
            const auto listener = static_cast<sockets::Handle>(ls);
#if !defined(_WIN32)
            // Closing a POSIX fd on another thread may not interrupt a blocking accept.
            pollfd pfd{listener, POLLIN, 0};
            const int ready = ::poll(&pfd, 1, 100);
            if (ready == 0 || (ready < 0 && errno == EINTR))
            {
                continue;
            }
            if (ready < 0)
            {
                break;
            }
#endif
            const auto client = static_cast<NativeSocket>(::accept(listener, nullptr, nullptr));
            if (client == kInvalidSocket)
            {
#if !defined(_WIN32)
                if (errno == EINTR)
                {
                    continue;
                }
#endif
                break;
            }
            const auto hvPort = m_guestHvSocketPort.load(std::memory_order_acquire);
            std::thread(BridgeTcpAndHvSocket, client, connectFn, hvPort, linuxFamily, port).detach();
        }
    });
    return 0;
}

void LocalhostRelay::StopPortListener(uint16_t linuxFamily, uint16_t port)
{
    const auto it = m_listeners.find({linuxFamily, port});
    if (it != m_listeners.end() && --it->second.refCount == 0)
    {
        m_listeners.erase(it);
    }
}

} // namespace wsl::portable::session
