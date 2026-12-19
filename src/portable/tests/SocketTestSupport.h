// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/SocketUtils.h"
#include "../session/Channel.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace test {

using wsl::portable::NativeSocket;
namespace sockets = wsl::portable::sockets;

inline void ShutdownWrite(NativeSocket sock) noexcept
{
    sockets::Shutdown(sock, sockets::kShutdownWrite);
}

inline sockaddr_in LoopbackAddress(uint16_t port) noexcept
{
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    return addr;
}

inline NativeSocket ConnectLoopback(uint16_t port) noexcept
{
    const auto fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    NativeSocket sock = static_cast<NativeSocket>(fd);
    if (sock == wsl::portable::kInvalidSocket)
    {
        return sock;
    }
    sockets::EnableOption(sock, IPPROTO_TCP, TCP_NODELAY);
    sockets::SuppressSigPipe(sock);
    const auto addr = LoopbackAddress(port);
    if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0)
    {
        wsl::portable::session::CloseNativeSocket(sock);
    }
    return sock;
}

template <typename Consume>
void ReadUntilEof(NativeSocket sock, Consume consume)
{
    std::array<char, 8192> buf{};
    for (;;)
    {
        const auto n = sockets::RecvChunk(sock, reinterpret_cast<uint8_t*>(buf.data()), buf.size());
        if (n <= 0)
        {
            return;
        }
        consume(std::string_view(buf.data(), static_cast<size_t>(n)));
    }
}

inline std::string RecvUntilEof(NativeSocket sock)
{
    std::string out;
    ReadUntilEof(sock, [&](std::string_view chunk) { out.append(chunk); });
    return out;
}

// Both peers use blocking I/O. Only the bridge retries EINTR and suppresses SIGPIPE.
enum class SocketPeer { Bridge, Plan9 };

template <SocketPeer peer, typename Char, typename Operation>
bool TransferExact(NativeSocket sock, Char* data, size_t len, Operation operation, int flags)
{
    while (len > 0)
    {
#if defined(_WIN32)
        const int n = operation(static_cast<SOCKET>(sock), data, static_cast<int>(len), flags);
#else
        const ssize_t n = operation(static_cast<int>(sock), data, len, flags);
        if (peer == SocketPeer::Bridge && n < 0 && errno == EINTR)
        {
            continue;
        }
#endif
        if (n <= 0)
        {
            return false;
        }
        data += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

template <SocketPeer peer>
bool SendAll(NativeSocket sock, const void* data, size_t len)
{
#if !defined(_WIN32) && defined(MSG_NOSIGNAL)
    constexpr int flags = peer == SocketPeer::Bridge ? MSG_NOSIGNAL : 0;
#else
    constexpr int flags = 0;
#endif
    return TransferExact<peer>(sock, static_cast<const char*>(data), len, ::send, flags);
}

template <SocketPeer peer>
bool RecvExact(NativeSocket sock, void* data, size_t len)
{
    return TransferExact<peer>(sock, static_cast<char*>(data), len, ::recv, 0);
}

} // namespace test
