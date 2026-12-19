// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "Interfaces.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

namespace wsl::portable::sockets {

#if defined(_WIN32)
using Handle = SOCKET;
using Length = int;
inline constexpr int kShutdownBoth = SD_BOTH;
inline constexpr int kShutdownWrite = SD_SEND;
inline constexpr int kInterrupted = WSAEINTR;
inline constexpr int kConnectInProgress = WSAEWOULDBLOCK;
inline constexpr const char* kErrorLabel = "WSA error ";
inline int LastError() noexcept { return ::WSAGetLastError(); }
#else
using Handle = int;
using Length = socklen_t;
inline constexpr int kShutdownBoth = SHUT_RDWR;
inline constexpr int kShutdownWrite = SHUT_WR;
inline constexpr int kInterrupted = EINTR;
inline constexpr int kConnectInProgress = EINPROGRESS;
inline constexpr const char* kErrorLabel = "errno ";
inline int LastError() noexcept { return errno; }
#endif

inline Result<void> Initialize()
{
#if defined(_WIN32)
    static const int initErr = [] {
        WSADATA wsa{};
        return ::WSAStartup(MAKEWORD(2, 2), &wsa);
    }();
    if (initErr != 0)
    {
        return Result<void>::Fail(
            ErrorCode::InternalError,
            "WSAStartup failed with error " + std::to_string(initErr),
            static_cast<uint32_t>(initErr));
    }
#endif
    return Result<void>::Success();
}

inline void Shutdown(NativeSocket sock, int how = kShutdownBoth) noexcept
{
    if (sock != kInvalidSocket)
    {
        ::shutdown(static_cast<Handle>(sock), how);
    }
}

inline void EnableOption(NativeSocket sock, int level, int option) noexcept
{
    const int one = 1;
    (void)::setsockopt(static_cast<Handle>(sock), level, option, reinterpret_cast<const char*>(&one), sizeof(one));
}

inline void SuppressSigPipe([[maybe_unused]] NativeSocket sock) noexcept
{
#if defined(SO_NOSIGPIPE)
    EnableOption(sock, SOL_SOCKET, SO_NOSIGPIPE);
#endif
}

inline int64_t RecvChunk(NativeSocket sock, uint8_t* data, size_t len) noexcept
{
#if defined(_WIN32)
    const int chunk = static_cast<int>(std::min<size_t>(len, std::numeric_limits<int>::max()));
    return ::recv(static_cast<SOCKET>(sock), reinterpret_cast<char*>(data), chunk, 0);
#else
    ssize_t n;
    do
    {
        n = ::recv(static_cast<int>(sock), data, len, 0);
    } while (n < 0 && errno == EINTR);
    return n;
#endif
}

inline int64_t SendChunk(NativeSocket sock, const uint8_t* data, size_t len) noexcept
{
#if defined(_WIN32)
    const int chunk = static_cast<int>(std::min<size_t>(len, std::numeric_limits<int>::max()));
    return ::send(static_cast<SOCKET>(sock), reinterpret_cast<const char*>(data), chunk, 0);
#else
#if defined(MSG_NOSIGNAL)
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    ssize_t n;
    do
    {
        n = ::send(static_cast<int>(sock), data, len, flags);
    } while (n < 0 && errno == EINTR);
    return n;
#endif
}

} // namespace wsl::portable::sockets
