// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "Channel.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <limits>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifdef SendMessage
#undef SendMessage
#endif
#else
#include <cerrno>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace wsl::portable::session {

namespace {

using Deadline = std::chrono::steady_clock::time_point;

Deadline SocketDeadline(uint32_t timeoutMs) noexcept
{
    return timeoutMs == kInfiniteTimeout ? Deadline::max() : Deadline::clock::now() + std::chrono::milliseconds(timeoutMs);
}

uint32_t RemainingMs(Deadline deadline) noexcept
{
    if (deadline == Deadline::max())
    {
        return kInfiniteTimeout;
    }
    const auto remaining = deadline - Deadline::clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count();
    return ms > 0 ? static_cast<uint32_t>(ms) : 0;
}

#if defined(_WIN32)

struct ScopedEvent
{
    HANDLE handle = nullptr;

    ScopedEvent() : handle(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}
    ~ScopedEvent()
    {
        if (handle != nullptr)
        {
            CloseHandle(handle);
        }
    }

    ScopedEvent(const ScopedEvent&) = delete;
    ScopedEvent& operator=(const ScopedEvent&) = delete;
};

Result<void> WaitForSocketEvent(SOCKET socket, OVERLAPPED& ov, Deadline deadline, bool sending)
{
    const DWORD wait = WaitForSingleObject(ov.hEvent, RemainingMs(deadline));
    if (wait == WAIT_OBJECT_0)
    {
        return Result<void>::Success();
    }

    // OVERLAPPED and the caller's buffer must stay alive until cancellation finishes.
    CancelIoEx(reinterpret_cast<HANDLE>(socket), &ov);
    DWORD transferred = 0;
    DWORD flags = 0;
    WSAGetOverlappedResult(socket, &ov, &transferred, TRUE, &flags);
    if (wait == WAIT_TIMEOUT)
    {
        return Result<void>::Fail(ErrorCode::Timeout, sending ? "Socket send timed out" : "Socket receive timed out");
    }
    return Result<void>::Fail(
        ErrorCode::IoError,
        sending ? "WaitForSingleObject failed during WSASend" : "WaitForSingleObject failed during WSARecv",
        GetLastError());
}

bool IsSocketClosedError(int error) noexcept
{
    return error == WSAECONNRESET || error == WSAECONNABORTED || error == WSAESHUTDOWN;
}

#else

Result<void> PollSocket(int fd, short events, Deadline deadline)
{
    // Infinite transfers use blocking send/recv directly.
    while (deadline != Deadline::max())
    {
        pollfd pfd{fd, events, 0};
        const auto wait = std::min<uint32_t>(RemainingMs(deadline), std::numeric_limits<int>::max());
        const int rc = ::poll(&pfd, 1, static_cast<int>(wait));
        if (rc > 0)
        {
            break;
        }
        if (rc == 0)
        {
            return Result<void>::Fail(
                ErrorCode::Timeout, events == POLLOUT ? "Socket send timed out" : "Socket receive timed out");
        }
        if (errno != EINTR)
        {
            return Result<void>::Fail(
                ErrorCode::IoError,
                events == POLLOUT ? "poll() failed before send" : "poll() failed before recv",
                static_cast<uint32_t>(errno));
        }
    }
    return Result<void>::Success();
}

#endif

} // namespace

void CloseNativeSocket(NativeSocket& sock) noexcept
{
    if (sock == kInvalidSocket)
    {
        return;
    }
#if defined(_WIN32)
    closesocket(static_cast<SOCKET>(sock));
#else
    ::close(static_cast<int>(sock));
#endif
    sock = kInvalidSocket;
}

void CloseProcessChannels(ProcessChannels& channels) noexcept
{
    CloseNativeSocket(channels.stdIn);
    CloseNativeSocket(channels.stdOut);
    CloseNativeSocket(channels.stdErr);
    CloseNativeSocket(channels.control);
    CloseNativeSocket(channels.interop);
}

Result<ProcessChannels> ConnectProcessChannels(
    const proto::Guid& instanceId,
    uint32_t guestPort,
    const GuestSocketConnector& connectGuestPort,
    size_t& failedSocket)
{
    ProcessChannels channels{};
    channels.instanceId = instanceId;
    // PROTOCOL_SPEC.md §5.1: the last two sockets carry terminal control and interop, respectively.
    const std::array sockets{&channels.stdIn, &channels.stdOut, &channels.stdErr, &channels.control, &channels.interop};
    static_assert(sockets.size() == proto::kUtilityVmCreateProcessSocketCount);
    for (size_t i = 0; i < sockets.size(); ++i)
    {
        auto connection = connectGuestPort(guestPort);
        if (!connection.Ok())
        {
            failedSocket = i;
            CloseProcessChannels(channels);
            return Result<ProcessChannels>::Fail(connection.Error());
        }
        *sockets[i] = connection.Value();
    }
    return Result<ProcessChannels>::Success(channels);
}

Result<void> SendAllRawSocket(
    NativeSocket sock,
    std::span<const uint8_t> data,
    uint32_t timeoutMs)
{
    if (sock == kInvalidSocket)
    {
        return Result<void>::Fail(ErrorCode::InvalidArgument, "Cannot send on invalid socket");
    }
    if (data.empty())
    {
        return Result<void>::Success();
    }

    const auto deadline = SocketDeadline(timeoutMs);

#if defined(_WIN32)
    const SOCKET s = static_cast<SOCKET>(sock);
    ScopedEvent evt;
    if (evt.handle == nullptr)
    {
        return Result<void>::Fail(ErrorCode::InternalError, "CreateEventW failed for socket send", GetLastError());
    }

    size_t offset = 0;
    while (offset < data.size())
    {
        ResetEvent(evt.handle);
        OVERLAPPED ov{};
        ov.hEvent = evt.handle;

        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(data.size() - offset, 0x1000000u));
        WSABUF wsaBuf{};
        wsaBuf.buf = reinterpret_cast<CHAR*>(const_cast<uint8_t*>(data.data() + offset));
        wsaBuf.len = chunk;

        DWORD bytesSent = 0;
        const int rc = WSASend(s, &wsaBuf, 1, &bytesSent, 0, &ov, nullptr);
        if (rc == SOCKET_ERROR)
        {
            const int wsaErr = WSAGetLastError();
            if (wsaErr != WSA_IO_PENDING)
            {
                return Result<void>::Fail(
                    ErrorCode::IoError,
                    "WSASend failed with WSA error " + std::to_string(wsaErr),
                    static_cast<uint32_t>(wsaErr));
            }

            auto ready = WaitForSocketEvent(s, ov, deadline, /*sending=*/true);
            if (!ready.Ok())
            {
                return ready;
            }

            DWORD flags = 0;
            if (!WSAGetOverlappedResult(s, &ov, &bytesSent, FALSE, &flags))
            {
                const int err = WSAGetLastError();
                return Result<void>::Fail(
                    ErrorCode::IoError,
                    "WSAGetOverlappedResult failed for send with WSA error " + std::to_string(err),
                    static_cast<uint32_t>(err));
            }
        }

        if (bytesSent == 0)
        {
            return Result<void>::Fail(ErrorCode::IoError, "Socket closed during send");
        }
        offset += bytesSent;
    }

    return Result<void>::Success();
#else
    const int fd = static_cast<int>(sock);
    size_t offset = 0;
    while (offset < data.size())
    {
        auto ready = PollSocket(fd, POLLOUT, deadline);
        if (!ready.Ok())
        {
            return ready;
        }

        const ssize_t n = ::send(fd, data.data() + offset, data.size() - offset, 0);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return Result<void>::Fail(ErrorCode::IoError, "send() failed", static_cast<uint32_t>(errno));
        }
        if (n == 0)
        {
            return Result<void>::Fail(ErrorCode::IoError, "Socket closed during send");
        }
        offset += static_cast<size_t>(n);
    }

    return Result<void>::Success();
#endif
}

Result<size_t> RecvExactRawSocket(
    NativeSocket sock,
    std::span<uint8_t> buf,
    uint32_t timeoutMs)
{
    if (sock == kInvalidSocket)
    {
        return Result<size_t>::Fail(ErrorCode::InvalidArgument, "Cannot receive on invalid socket");
    }
    if (buf.empty())
    {
        return Result<size_t>::Success(0);
    }

    const auto deadline = SocketDeadline(timeoutMs);

#if defined(_WIN32)
    const SOCKET s = static_cast<SOCKET>(sock);
    ScopedEvent evt;
    if (evt.handle == nullptr)
    {
        return Result<size_t>::Fail(ErrorCode::InternalError, "CreateEventW failed for socket recv", GetLastError());
    }

    size_t offset = 0;
    while (offset < buf.size())
    {
        ResetEvent(evt.handle);
        OVERLAPPED ov{};
        ov.hEvent = evt.handle;

        const ULONG chunk = static_cast<ULONG>(std::min<size_t>(buf.size() - offset, 0x1000000u));
        WSABUF wsaBuf{};
        wsaBuf.buf = reinterpret_cast<CHAR*>(buf.data() + offset);
        wsaBuf.len = chunk;

        DWORD bytesRead = 0;
        DWORD flags = 0;
        const int rc = WSARecv(s, &wsaBuf, 1, &bytesRead, &flags, &ov, nullptr);
        if (rc == SOCKET_ERROR)
        {
            const int wsaErr = WSAGetLastError();
            if (IsSocketClosedError(wsaErr))
            {
                if (offset == 0)
                {
                    return Result<size_t>::Success(0);
                }
                return Result<size_t>::Fail(
                    ErrorCode::IoError,
                    "Socket closed mid-message with WSA error " + std::to_string(wsaErr),
                    static_cast<uint32_t>(wsaErr));
            }
            if (wsaErr != WSA_IO_PENDING)
            {
                return Result<size_t>::Fail(
                    ErrorCode::IoError,
                    "WSARecv failed with WSA error " + std::to_string(wsaErr),
                    static_cast<uint32_t>(wsaErr));
            }

            auto ready = WaitForSocketEvent(s, ov, deadline, /*sending=*/false);
            if (!ready.Ok())
            {
                return Result<size_t>::Fail(ready.Error());
            }

            if (!WSAGetOverlappedResult(s, &ov, &bytesRead, FALSE, &flags))
            {
                const int err = WSAGetLastError();
                if (offset == 0 && (IsSocketClosedError(err) || err == ERROR_OPERATION_ABORTED))
                {
                    return Result<size_t>::Success(0);
                }
                return Result<size_t>::Fail(
                    ErrorCode::IoError,
                    "WSAGetOverlappedResult failed for recv with WSA error " + std::to_string(err),
                    static_cast<uint32_t>(err));
            }
        }

        if (bytesRead == 0)
        {
            if (offset == 0)
            {
                return Result<size_t>::Success(0);
            }
            return Result<size_t>::Fail(ErrorCode::ProtocolError, "Unexpected EOF mid-message");
        }
        offset += bytesRead;
    }

    return Result<size_t>::Success(offset);
#else
    const int fd = static_cast<int>(sock);
    size_t offset = 0;
    while (offset < buf.size())
    {
        auto ready = PollSocket(fd, POLLIN, deadline);
        if (!ready.Ok())
        {
            return Result<size_t>::Fail(ready.Error());
        }

        const ssize_t n = ::recv(fd, buf.data() + offset, buf.size() - offset, 0);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            if ((errno == ECONNRESET || errno == EPIPE) && offset == 0)
            {
                return Result<size_t>::Success(0);
            }
            return Result<size_t>::Fail(ErrorCode::IoError, "recv() failed", static_cast<uint32_t>(errno));
        }
        if (n == 0)
        {
            if (offset == 0)
            {
                return Result<size_t>::Success(0);
            }
            return Result<size_t>::Fail(ErrorCode::ProtocolError, "Unexpected EOF mid-message");
        }
        offset += static_cast<size_t>(n);
    }

    return Result<size_t>::Success(offset);
#endif
}

namespace {

class SocketChannelTransport final : public IChannelTransport
{
public:
    explicit SocketChannelTransport(NativeSocket sock) noexcept : m_socket(sock) {}

    ~SocketChannelTransport() override
    {
        Close();
    }

    Result<void> SendAll(std::span<const uint8_t> data, uint32_t timeoutMs) override
    {
        return SendAllRawSocket(m_socket.load(std::memory_order_acquire), data, timeoutMs);
    }

    Result<size_t> RecvExact(std::span<uint8_t> buf, uint32_t timeoutMs) override
    {
        return RecvExactRawSocket(m_socket.load(std::memory_order_acquire), buf, timeoutMs);
    }

    bool IsOpen() const noexcept override
    {
        return m_socket.load(std::memory_order_acquire) != kInvalidSocket;
    }

    void Close() noexcept override
    {
        NativeSocket s = m_socket.exchange(kInvalidSocket, std::memory_order_acq_rel);
        if (s == kInvalidSocket)
        {
            return;
        }
#if defined(_WIN32)
        shutdown(static_cast<SOCKET>(s), SD_BOTH);
        CancelIoEx(reinterpret_cast<HANDLE>(s), nullptr);
#else
        ::shutdown(static_cast<int>(s), SHUT_RDWR);
#endif
        CloseNativeSocket(s);
    }

private:
    std::atomic<NativeSocket> m_socket;
};

} // namespace

// ============================================================================
// ChannelTransaction
// ============================================================================

ChannelTransaction::ChannelTransaction(Channel& channel, uint32_t id, uint32_t timeoutMs) noexcept
    : m_channel(channel), m_id(id), m_timeoutMs(timeoutMs)
{
}

Result<void> ChannelTransaction::Send(std::span<const uint8_t> messageBytes)
{
    auto res = m_channel.SendFramed(messageBytes, m_step, m_id, m_timeoutMs);
    if (res.Ok())
    {
        ++m_step;
    }
    return res;
}

Result<bool> ChannelTransaction::ReceiveOrClosed(std::vector<uint8_t>& outBuf)
{
    auto res = m_channel.ReceiveFramed(outBuf, m_timeoutMs, this);
    if (res.Ok() && res.Value())
    {
        ++m_step;
    }
    return res;
}

Result<void> ChannelTransaction::Receive(std::vector<uint8_t>& outBuf)
{
    auto res = ReceiveOrClosed(outBuf);
    if (!res.Ok())
    {
        return Result<void>::Fail(res.Error());
    }
    if (!res.Value())
    {
        return Result<void>::Fail(
            ErrorCode::ProtocolError,
            "Channel '" + m_channel.Name() + "' closed while awaiting transaction reply");
    }
    return Result<void>::Success();
}

// ============================================================================
// Channel
// ============================================================================

Channel::Channel(NativeSocket sock, std::string name)
    : Channel(std::make_unique<SocketChannelTransport>(sock), std::move(name))
{
}

Channel::Channel(std::unique_ptr<IChannelTransport> transport, std::string name)
    : m_transport(std::move(transport)),
      m_name(std::move(name))
{
}

Channel::Channel(Channel&& other) noexcept
{
    *this = std::move(other);
}

Channel& Channel::operator=(Channel&& other) noexcept
{
    if (this != &other)
    {
        m_transport = std::move(other.m_transport);
        m_name = std::move(other.m_name);
        m_ignoreSequenceNumbers = other.m_ignoreSequenceNumbers;
        m_sendSequenceNumber = other.m_sendSequenceNumber;
        m_receiveSequenceNumber = other.m_receiveSequenceNumber;
        m_nextTransactionId.store(other.m_nextTransactionId.load(std::memory_order_relaxed), std::memory_order_relaxed);
    }
    return *this;
}

bool Channel::IsOpen() const noexcept
{
    return m_transport != nullptr && m_transport->IsOpen();
}

void Channel::Close() noexcept
{
    if (m_transport != nullptr)
    {
        m_transport->Close();
    }
}

Result<void> Channel::SendFramed(
    std::span<const uint8_t> messageBytes,
    uint32_t transactionStep,
    uint32_t transactionId,
    uint32_t timeoutMs)
{
    if (!IsOpen())
    {
        return Result<void>::Fail(ErrorCode::NotRunning, "Channel '" + m_name + "' is closed");
    }
    if (messageBytes.size() < sizeof(proto::MESSAGE_HEADER) || messageBytes.size() > proto::kMaxMessageSize)
    {
        return Result<void>::Fail(
            ErrorCode::ProtocolError,
            "Invalid outgoing message size " + std::to_string(messageBytes.size()) + " on channel '" + m_name + "'");
    }

    proto::MESSAGE_HEADER hdr{};
    std::memcpy(&hdr, messageBytes.data(), sizeof(hdr));
    if (hdr.MessageSize != static_cast<uint32_t>(messageBytes.size()))
    {
        return Result<void>::Fail(
            ErrorCode::ProtocolError,
            "Header MessageSize (" + std::to_string(hdr.MessageSize) + ") does not match buffer size (" +
                std::to_string(messageBytes.size()) + ") on channel '" + m_name + "'");
    }

    std::lock_guard<std::mutex> lock(m_sendMutex);
    hdr.TransactionStep = transactionStep;
    hdr.TransactionId = transactionStep == static_cast<uint32_t>(proto::TRANSACTION_STEP::NONE)
        ? ++m_sendSequenceNumber
        : transactionId;

    // Send patched header + remaining body in a single contiguous buffer so the peer observes one atomic write.
    std::vector<uint8_t> wire(messageBytes.begin(), messageBytes.end());
    std::memcpy(wire.data(), &hdr, sizeof(hdr));
    return m_transport->SendAll(wire, timeoutMs);
}

Result<void> Channel::SendMessage(std::span<const uint8_t> messageBytes, uint32_t timeoutMs)
{
    return SendFramed(messageBytes, static_cast<uint32_t>(proto::TRANSACTION_STEP::NONE), 0, timeoutMs);
}

Result<void> Channel::SendRaw(std::span<const uint8_t> messageBytes, uint32_t timeoutMs)
{
    if (!IsOpen())
    {
        return Result<void>::Fail(ErrorCode::NotRunning, "Channel '" + m_name + "' is closed");
    }
    if (messageBytes.size() < sizeof(proto::MESSAGE_HEADER) || messageBytes.size() > proto::kMaxMessageSize)
    {
        return Result<void>::Fail(ErrorCode::ProtocolError, "Invalid raw message size on channel '" + m_name + "'");
    }

    std::lock_guard<std::mutex> lock(m_sendMutex);
    return m_transport->SendAll(messageBytes, timeoutMs);
}

Result<bool> Channel::ReadOnePacketLocked(std::vector<uint8_t>& outBuf, uint32_t timeoutMs, proto::MESSAGE_HEADER& hdr)
{
    outBuf.clear();
    if (!IsOpen())
    {
        return Result<bool>::Success(false);
    }

    auto hdrRes = m_transport->RecvExact({reinterpret_cast<uint8_t*>(&hdr), sizeof(hdr)}, timeoutMs);
    if (!hdrRes.Ok())
    {
        return Result<bool>::Fail(hdrRes.Error());
    }
    if (hdrRes.Value() == 0)
    {
        return Result<bool>::Success(false);
    }

    if (hdr.MessageSize < sizeof(proto::MESSAGE_HEADER) || hdr.MessageSize > proto::kMaxMessageSize)
    {
        return Result<bool>::Fail(
            ErrorCode::ProtocolError,
            "Invalid incoming MessageSize " + std::to_string(hdr.MessageSize) + " on channel '" + m_name + "'");
    }

    outBuf.resize(hdr.MessageSize);
    std::memcpy(outBuf.data(), &hdr, sizeof(hdr));

    const auto body = std::span<uint8_t>(outBuf).subspan(sizeof(hdr));
    if (!body.empty())
    {
        auto bodyRes = m_transport->RecvExact(body, timeoutMs);
        if (!bodyRes.Ok())
        {
            outBuf.clear();
            return Result<bool>::Fail(bodyRes.Error());
        }
        if (bodyRes.Value() != body.size())
        {
            outBuf.clear();
            return Result<bool>::Fail(ErrorCode::ProtocolError, "Truncated message body on channel '" + m_name + "'");
        }
    }

    return Result<bool>::Success(true);
}

Result<bool> Channel::ReceiveFramed(std::vector<uint8_t>& outBuf, uint32_t timeoutMs, ChannelTransaction* transaction)
{
    std::lock_guard<std::mutex> lock(m_recvMutex);
    constexpr uint32_t kNone = static_cast<uint32_t>(proto::TRANSACTION_STEP::NONE);
    constexpr uint32_t kRequest = static_cast<uint32_t>(proto::TRANSACTION_STEP::REQUEST);
    const uint32_t expectedStep = transaction ? transaction->m_step : kNone;

    if (expectedStep == kNone)
    {
        // Match upstream SocketChannel.h:292: increment before even a failed receive.
        ++m_receiveSequenceNumber;
        proto::MESSAGE_HEADER hdr{};
        auto packet = ReadOnePacketLocked(outBuf, timeoutMs, hdr);
        if (!packet.Ok() || !packet.Value() || m_ignoreSequenceNumbers)
        {
            return packet;
        }
        if (hdr.TransactionStep != kNone)
        {
            return Result<bool>::Fail(
                ErrorCode::ProtocolError,
                "Unexpected transaction message (step=" + std::to_string(hdr.TransactionStep) +
                    ") on non-transaction receive on channel '" + m_name + "'");
        }
        if (hdr.TransactionId != m_receiveSequenceNumber)
        {
            return Result<bool>::Fail(
                ErrorCode::ProtocolError,
                "Non-transaction sequence mismatch on channel '" + m_name + "': got " +
                    std::to_string(hdr.TransactionId) + ", expected " + std::to_string(m_receiveSequenceNumber));
        }
        return packet;
    }

    for (;;)
    {
        proto::MESSAGE_HEADER hdr{};
        auto packet = ReadOnePacketLocked(outBuf, timeoutMs, hdr);
        if (!packet.Ok() || !packet.Value())
        {
            return packet;
        }

        // Ignore non-transaction messages and stale replies (SocketChannel.h:365-475).
        if (hdr.TransactionStep == kNone)
        {
            continue;
        }
        if (expectedStep == kRequest)
        {
            if (hdr.TransactionStep != kRequest)
            {
                continue;
            }
            transaction->m_id = hdr.TransactionId;
            return packet;
        }

        const int32_t diff = static_cast<int32_t>(hdr.TransactionId - transaction->m_id);
        if (diff < 0)
        {
            continue;
        }
        if (diff > 0)
        {
            return Result<bool>::Fail(
                ErrorCode::ProtocolError,
                "Unexpected future transaction id on channel '" + m_name + "': got " +
                    std::to_string(hdr.TransactionId) + ", expected " + std::to_string(transaction->m_id));
        }
        if (hdr.TransactionStep != expectedStep)
        {
            return Result<bool>::Fail(
                ErrorCode::ProtocolError,
                "Unexpected transaction step on channel '" + m_name + "': got " +
                    std::to_string(hdr.TransactionStep) + ", expected " + std::to_string(expectedStep));
        }
        return packet;
    }
}

Result<bool> Channel::ReceiveMessageOrClosed(std::vector<uint8_t>& outBuf, uint32_t timeoutMs)
{
    return ReceiveFramed(outBuf, timeoutMs, nullptr);
}

Result<void> Channel::ReceiveMessage(std::vector<uint8_t>& outBuf, uint32_t timeoutMs)
{
    auto res = ReceiveMessageOrClosed(outBuf, timeoutMs);
    if (!res.Ok())
    {
        return Result<void>::Fail(res.Error());
    }
    if (!res.Value())
    {
        return Result<void>::Fail(ErrorCode::ProtocolError, "Channel '" + m_name + "' closed unexpectedly");
    }
    return Result<void>::Success();
}

Result<bool> Channel::ReceiveRawOrClosed(std::vector<uint8_t>& outBuf, uint32_t timeoutMs)
{
    std::lock_guard<std::mutex> lock(m_recvMutex);
    proto::MESSAGE_HEADER header{};
    return ReadOnePacketLocked(outBuf, timeoutMs, header);
}

ChannelTransaction Channel::StartTransaction(uint32_t timeoutMs)
{
    const uint32_t id = m_nextTransactionId.fetch_add(1, std::memory_order_relaxed);
    return ChannelTransaction(*this, id, timeoutMs);
}

ChannelTransaction Channel::ReceiveTransaction(uint32_t timeoutMs)
{
    return ChannelTransaction(*this, 0, timeoutMs);
}

Result<void> Channel::SendTransactionOnly(std::span<const uint8_t> messageBytes, uint32_t timeoutMs)
{
    return StartTransaction(timeoutMs).Send(messageBytes);
}

Result<void> Channel::Transaction(
    std::span<const uint8_t> requestBytes,
    std::vector<uint8_t>& replyOut,
    uint32_t timeoutMs)
{
    auto tx = StartTransaction(timeoutMs);
    auto sendRes = tx.Send(requestBytes);
    if (!sendRes.Ok())
    {
        return sendRes;
    }
    return tx.Receive(replyOut);
}

} // namespace wsl::portable::session
