// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "HvSocket.h"

#include "../common/SocketUtils.h"
#include "../session/Channel.h"

#include <algorithm>
#include <chrono>

#if defined(_WIN32)
#include <mswsock.h>
#endif

namespace wsl::portable::vm {

#if defined(_WIN32)

namespace {

#ifndef SO_UPDATE_CONNECT_CONTEXT
#define SO_UPDATE_CONNECT_CONTEXT 0x7010
#endif

#ifndef SO_UPDATE_ACCEPT_CONTEXT
#define SO_UPDATE_ACCEPT_CONTEXT 0x700B
#endif

HvSockAddr MakeTargetAddr(const proto::Guid& vmId, uint32_t port) noexcept
{
    HvSockAddr addr{};
    addr.Family = kAfHyperV;
    addr.Reserved = 0;
    addr.VmId = vmId;
    addr.ServiceId = proto::MakeHvSocketServiceId(port);
    return addr;
}

HvSockAddr MakeWildcardAddr() noexcept
{
    HvSockAddr addr{};
    addr.Family = kAfHyperV;
    addr.Reserved = 0;
    // Wildcard VmId and ServiceId are both all-zero GUIDs (HV_GUID_WILDCARD == HV_GUID_ZERO).
    return addr;
}

SOCKET CreateRawHvSocket(int* wsaErrOut = nullptr) noexcept
{
    SOCKET s = WSASocketW(kAfHyperV, SOCK_STREAM, kHvProtocolRaw, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET)
    {
        if (wsaErrOut)
        {
            *wsaErrOut = WSAGetLastError();
        }
        return INVALID_SOCKET;
    }

    ULONG suspend = 1;
    if (setsockopt(s, kHvProtocolRaw, kHvSocketConnectedSuspend, reinterpret_cast<const char*>(&suspend), sizeof(suspend)) ==
        SOCKET_ERROR)
    {
        if (wsaErrOut)
        {
            *wsaErrOut = WSAGetLastError();
        }
        closesocket(s);
        return INVALID_SOCKET;
    }

    return s;
}

Result<NativeSocket> ConnectOnce(
    const proto::Guid& vmId,
    uint32_t guestPort,
    uint32_t timeoutMs,
    HANDLE cancelEvent,
    int& lastWsaError)
{
    lastWsaError = 0;
    int createErr = 0;
    SOCKET s = CreateRawHvSocket(&createErr);
    if (s == INVALID_SOCKET)
    {
        lastWsaError = createErr;
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "Failed to create AF_HYPERV socket (WSA error " + std::to_string(createErr) + ")",
            static_cast<uint32_t>(createErr));
    }

    auto closeSock = [&]() {
        if (s != INVALID_SOCKET)
        {
            closesocket(s);
            s = INVALID_SOCKET;
        }
    };

    const ULONG hvTimeout = std::min<uint32_t>(std::max<uint32_t>(timeoutMs, 1000u), kHvSocketConnectTimeoutMaxMs);
    if (setsockopt(s, kHvProtocolRaw, kHvSocketConnectTimeout, reinterpret_cast<const char*>(&hvTimeout), sizeof(hvTimeout)) ==
        SOCKET_ERROR)
    {
        lastWsaError = WSAGetLastError();
        closeSock();
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "setsockopt(HVSOCKET_CONNECT_TIMEOUT) failed (WSA error " + std::to_string(lastWsaError) + ")",
            static_cast<uint32_t>(lastWsaError));
    }

    // Bind to wildcard AF_HYPERV address (required by ConnectEx).
    HvSockAddr bindAddr = MakeWildcardAddr();
    if (bind(s, reinterpret_cast<const sockaddr*>(&bindAddr), sizeof(bindAddr)) == SOCKET_ERROR)
    {
        lastWsaError = WSAGetLastError();
        closeSock();
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "bind(AF_HYPERV wildcard) failed (WSA error " + std::to_string(lastWsaError) + ")",
            static_cast<uint32_t>(lastWsaError));
    }

    // Query ConnectEx extension pointer.
    GUID connectExGuid = WSAID_CONNECTEX;
    LPFN_CONNECTEX connectExFn = nullptr;
    DWORD bytesReturned = 0;
    if (WSAIoctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &connectExGuid,
            sizeof(connectExGuid),
            &connectExFn,
            sizeof(connectExFn),
            &bytesReturned,
            nullptr,
            nullptr) != 0 ||
        connectExFn == nullptr)
    {
        lastWsaError = WSAGetLastError();
        closeSock();
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "WSAIoctl(WSAID_CONNECTEX) failed (WSA error " + std::to_string(lastWsaError) + ")",
            static_cast<uint32_t>(lastWsaError));
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev)
    {
        const DWORD err = GetLastError();
        closeSock();
        return Result<NativeSocket>::Fail(
            ErrorCode::InternalError,
            "CreateEventW failed for HvSocket ConnectEx",
            static_cast<uint32_t>(err));
    }

    OVERLAPPED ov{};
    ov.hEvent = ev;
    HvSockAddr target = MakeTargetAddr(vmId, guestPort);
    BOOL immediate = connectExFn(
        s,
        reinterpret_cast<const sockaddr*>(&target),
        sizeof(target),
        nullptr,
        0,
        nullptr,
        &ov);

    if (!immediate)
    {
        const int err = WSAGetLastError();
        if (err != WSA_IO_PENDING)
        {
            lastWsaError = err;
            CloseHandle(ev);
            closeSock();
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "ConnectEx failed for guest port " + std::to_string(guestPort) + " (WSA error " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        HANDLE handles[2] = {ev, cancelEvent};
        const DWORD handleCount = (cancelEvent != nullptr) ? 2u : 1u;
        const DWORD waitRes = WaitForMultipleObjects(handleCount, handles, FALSE, timeoutMs);
        if (waitRes == WAIT_OBJECT_0 + 1)
        {
            CancelIoEx(reinterpret_cast<HANDLE>(s), &ov);
            DWORD dummy = 0;
            DWORD dummyFlags = 0;
            WSAGetOverlappedResult(s, &ov, &dummy, TRUE, &dummyFlags);
            CloseHandle(ev);
            closeSock();
            return Result<NativeSocket>::Fail(ErrorCode::Cancelled, "HvSocket connect cancelled");
        }
        if (waitRes != WAIT_OBJECT_0)
        {
            CancelIoEx(reinterpret_cast<HANDLE>(s), &ov);
            DWORD dummy = 0;
            DWORD dummyFlags = 0;
            WSAGetOverlappedResult(s, &ov, &dummy, TRUE, &dummyFlags);
            CloseHandle(ev);
            closeSock();
            lastWsaError = WSAETIMEDOUT;
            return Result<NativeSocket>::Fail(
                ErrorCode::Timeout,
                "Timed out connecting HvSocket to guest port " + std::to_string(guestPort),
                static_cast<uint32_t>(WSAETIMEDOUT));
        }

        DWORD transferred = 0;
        DWORD flags = 0;
        if (!WSAGetOverlappedResult(s, &ov, &transferred, FALSE, &flags))
        {
            lastWsaError = WSAGetLastError();
            CloseHandle(ev);
            closeSock();
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "HvSocket ConnectEx completion failed for guest port " + std::to_string(guestPort) +
                    " (WSA error " + std::to_string(lastWsaError) + ")",
                static_cast<uint32_t>(lastWsaError));
        }
    }

    CloseHandle(ev);

    // Required so shutdown() / getpeername() work cleanly after ConnectEx.
    if (setsockopt(s, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0) == SOCKET_ERROR)
    {
        lastWsaError = WSAGetLastError();
        closeSock();
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "setsockopt(SO_UPDATE_CONNECT_CONTEXT) failed (WSA error " + std::to_string(lastWsaError) + ")",
            static_cast<uint32_t>(lastWsaError));
    }

    const NativeSocket out = static_cast<NativeSocket>(s);
    s = INVALID_SOCKET;
    return Result<NativeSocket>::Success(out);
}

} // namespace

Result<void> EnsureWinsockInitialized()
{
    return sockets::Initialize();
}

void CloseNativeSocket(NativeSocket sock) noexcept
{
    session::CloseNativeSocket(sock);
}

HvSocketListener::~HvSocketListener()
{
    Close();
}

HvSocketListener::HvSocketListener(HvSocketListener&& other) noexcept
    : m_socket(other.m_socket), m_acceptExFn(other.m_acceptExFn)
{
    other.m_socket = kInvalidSocket;
    other.m_acceptExFn = nullptr;
}

HvSocketListener& HvSocketListener::operator=(HvSocketListener&& other) noexcept
{
    if (this != &other)
    {
        Close();
        m_socket = other.m_socket;
        m_acceptExFn = other.m_acceptExFn;
        other.m_socket = kInvalidSocket;
        other.m_acceptExFn = nullptr;
    }
    return *this;
}

void HvSocketListener::Close() noexcept
{
    session::CloseNativeSocket(m_socket);
    m_acceptExFn = nullptr;
}

Result<void> HvSocketListener::Listen(const proto::Guid& vmId, uint32_t hostPort, int backlog)
{
    if (auto wsa = EnsureWinsockInitialized(); !wsa)
    {
        return wsa;
    }

    Close();

    int createErr = 0;
    SOCKET s = CreateRawHvSocket(&createErr);
    if (s == INVALID_SOCKET)
    {
        return Result<void>::Fail(
            ErrorCode::IoError,
            "Failed to create AF_HYPERV listening socket on port " + std::to_string(hostPort) +
                " (WSA error " + std::to_string(createErr) + ")",
            static_cast<uint32_t>(createErr));
    }

    HvSockAddr addr = MakeTargetAddr(vmId, hostPort);
    if (bind(s, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR)
    {
        const int err = WSAGetLastError();
        closesocket(s);
        return Result<void>::Fail(
            ErrorCode::IoError,
            "Failed to bind AF_HYPERV port " + std::to_string(hostPort) + " (WSA error " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    if (listen(s, backlog) == SOCKET_ERROR)
    {
        const int err = WSAGetLastError();
        closesocket(s);
        return Result<void>::Fail(
            ErrorCode::IoError,
            "listen() failed on AF_HYPERV port " + std::to_string(hostPort) + " (WSA error " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    // Query AcceptEx extension pointer once (matches HandleIO.cpp:478-525; avoids WSAEventSelect on hvsocket.sys).
    GUID acceptExGuid = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX acceptExFn = nullptr;
    DWORD bytesReturned = 0;
    if (WSAIoctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &acceptExGuid,
            sizeof(acceptExGuid),
            &acceptExFn,
            sizeof(acceptExFn),
            &bytesReturned,
            nullptr,
            nullptr) != 0 ||
        acceptExFn == nullptr)
    {
        const int err = WSAGetLastError();
        closesocket(s);
        return Result<void>::Fail(
            ErrorCode::IoError,
            "WSAIoctl(WSAID_ACCEPTEX) failed (WSA error " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    m_socket = static_cast<NativeSocket>(s);
    m_acceptExFn = reinterpret_cast<void*>(acceptExFn);
    return Result<void>::Success();
}

Result<NativeSocket> HvSocketListener::Accept(uint32_t timeoutMs, void* cancelEventHandle)
{
    if (m_socket == kInvalidSocket || m_acceptExFn == nullptr)
    {
        return Result<NativeSocket>::Fail(ErrorCode::NotRunning, "HvSocket listener is not open");
    }

    SOCKET listenSock = static_cast<SOCKET>(m_socket);
    auto acceptExFn = reinterpret_cast<LPFN_ACCEPTEX>(m_acceptExFn);
    HANDLE cancelEv = static_cast<HANDLE>(cancelEventHandle);

    // Pre-create accepted AF_HYPERV socket with HVSOCKET_CONNECTED_SUSPEND set BEFORE AcceptEx
    // (matches upstream HandleIO.cpp:478-490).
    int createErr = 0;
    SOCKET accepted = CreateRawHvSocket(&createErr);
    if (accepted == INVALID_SOCKET)
    {
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "Failed to create accept AF_HYPERV socket (WSA error " + std::to_string(createErr) + ")",
            static_cast<uint32_t>(createErr));
    }

    HANDLE ev = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ev)
    {
        const DWORD err = GetLastError();
        closesocket(accepted);
        return Result<NativeSocket>::Fail(
            ErrorCode::InternalError,
            "CreateEventW failed for HvSocket AcceptEx",
            static_cast<uint32_t>(err));
    }

    // Upstream HandleIO.cpp:518 uses 2 * sizeof(SOCKADDR_STORAGE) for local + remote address slots.
    alignas(8) uint8_t addrBuf[sizeof(SOCKADDR_STORAGE) * 2]{};
    DWORD bytesReceived = 0;
    OVERLAPPED ov{};
    ov.hEvent = ev;

    const BOOL immediate = acceptExFn(
        listenSock,
        accepted,
        addrBuf,
        0,
        static_cast<DWORD>(sizeof(SOCKADDR_STORAGE)),
        static_cast<DWORD>(sizeof(SOCKADDR_STORAGE)),
        &bytesReceived,
        &ov);

    if (!immediate)
    {
        const int err = WSAGetLastError();
        if (err != WSA_IO_PENDING)
        {
            CloseHandle(ev);
            closesocket(accepted);
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "AcceptEx on AF_HYPERV listener failed (WSA error " + std::to_string(err) + ")",
                static_cast<uint32_t>(err));
        }

        HANDLE waitHandles[2] = {ev, cancelEv};
        const DWORD handleCount = (cancelEv != nullptr) ? 2u : 1u;
        const DWORD waitRes = WaitForMultipleObjects(handleCount, waitHandles, FALSE, timeoutMs);
        if (waitRes == WAIT_OBJECT_0 + 1)
        {
            CancelIoEx(reinterpret_cast<HANDLE>(listenSock), &ov);
            DWORD dummy = 0;
            DWORD dummyFlags = 0;
            WSAGetOverlappedResult(listenSock, &ov, &dummy, TRUE, &dummyFlags);
            CloseHandle(ev);
            closesocket(accepted);
            return Result<NativeSocket>::Fail(ErrorCode::Cancelled, "HvSocket accept cancelled (VM terminated)");
        }
        if (waitRes != WAIT_OBJECT_0)
        {
            CancelIoEx(reinterpret_cast<HANDLE>(listenSock), &ov);
            DWORD dummy = 0;
            DWORD dummyFlags = 0;
            WSAGetOverlappedResult(listenSock, &ov, &dummy, TRUE, &dummyFlags);
            CloseHandle(ev);
            closesocket(accepted);
            if (waitRes == WAIT_TIMEOUT)
            {
                return Result<NativeSocket>::Fail(
                    ErrorCode::Timeout,
                    "Timed out waiting for guest HvSocket connection",
                    static_cast<uint32_t>(WSAETIMEDOUT));
            }
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "WaitForMultipleObjects failed on HvSocket AcceptEx",
                static_cast<uint32_t>(GetLastError()));
        }

        DWORD transferred = 0;
        DWORD flags = 0;
        if (!WSAGetOverlappedResult(listenSock, &ov, &transferred, FALSE, &flags))
        {
            const int compErr = WSAGetLastError();
            CloseHandle(ev);
            closesocket(accepted);
            return Result<NativeSocket>::Fail(
                ErrorCode::IoError,
                "AcceptEx completion failed on AF_HYPERV listener (WSA error " + std::to_string(compErr) + ")",
                static_cast<uint32_t>(compErr));
        }
    }

    CloseHandle(ev);

    // Required after AcceptEx so standard socket APIs (shutdown/getsockname/etc.) work cleanly.
    if (setsockopt(
            accepted,
            SOL_SOCKET,
            SO_UPDATE_ACCEPT_CONTEXT,
            reinterpret_cast<const char*>(&listenSock),
            sizeof(listenSock)) == SOCKET_ERROR)
    {
        const int err = WSAGetLastError();
        closesocket(accepted);
        return Result<NativeSocket>::Fail(
            ErrorCode::IoError,
            "setsockopt(SO_UPDATE_ACCEPT_CONTEXT) failed (WSA error " + std::to_string(err) + ")",
            static_cast<uint32_t>(err));
    }

    return Result<NativeSocket>::Success(static_cast<NativeSocket>(accepted));
}

Result<NativeSocket> HvSocketConnect(
    const proto::Guid& vmId,
    uint32_t guestPort,
    uint32_t timeoutMs,
    void* cancelEventHandle)
{
    if (auto wsa = EnsureWinsockInitialized(); !wsa)
    {
        return Result<NativeSocket>::Fail(wsa.Error());
    }

    HANDLE cancelEv = static_cast<HANDLE>(cancelEventHandle);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);

    for (;;)
    {
        const auto now = std::chrono::steady_clock::now();
        const uint32_t remainingMs = (now < deadline)
            ? static_cast<uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count())
            : 0u;
        if (remainingMs == 0)
        {
            return Result<NativeSocket>::Fail(
                ErrorCode::Timeout,
                "Timed out connecting HvSocket to guest port " + std::to_string(guestPort),
                static_cast<uint32_t>(WSAETIMEDOUT));
        }

        int lastWsa = 0;
        auto attempt = ConnectOnce(vmId, guestPort, remainingMs, cancelEv, lastWsa);
        if (attempt.Ok() || attempt.Error().code == ErrorCode::Cancelled)
        {
            return attempt;
        }

        // Retry transient guest-not-listening-yet errors with brief backoff.
        const bool transient = (lastWsa == WSAECONNREFUSED || lastWsa == WSAENOTCONN || lastWsa == WSAEHOSTUNREACH);
        if (!transient || std::chrono::steady_clock::now() >= deadline)
        {
            return attempt;
        }

        if (cancelEv != nullptr)
        {
            if (WaitForSingleObject(cancelEv, 50) == WAIT_OBJECT_0)
            {
                return Result<NativeSocket>::Fail(ErrorCode::Cancelled, "HvSocket connect cancelled");
            }
        }
        else
        {
            Sleep(50);
        }
    }
}

#else

Result<void> EnsureWinsockInitialized()
{
    return Result<void>::Fail(ErrorCode::FeatureUnavailable, "AF_HYPERV sockets are only available on Windows");
}

void CloseNativeSocket(NativeSocket) noexcept
{
}

HvSocketListener::~HvSocketListener() = default;
HvSocketListener::HvSocketListener(HvSocketListener&&) noexcept = default;
HvSocketListener& HvSocketListener::operator=(HvSocketListener&&) noexcept = default;
void HvSocketListener::Close() noexcept
{
    m_socket = kInvalidSocket;
}

Result<void> HvSocketListener::Listen(const proto::Guid&, uint32_t, int)
{
    return Result<void>::Fail(ErrorCode::FeatureUnavailable, "AF_HYPERV sockets are only available on Windows");
}

Result<NativeSocket> HvSocketListener::Accept(uint32_t, void*)
{
    return Result<NativeSocket>::Fail(ErrorCode::FeatureUnavailable, "AF_HYPERV sockets are only available on Windows");
}

Result<NativeSocket> HvSocketConnect(const proto::Guid&, uint32_t, uint32_t, void*)
{
    return Result<NativeSocket>::Fail(ErrorCode::FeatureUnavailable, "AF_HYPERV sockets are only available on Windows");
}

#endif // _WIN32

} // namespace wsl::portable::vm
