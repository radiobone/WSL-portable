// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

// Guard against Win32 <winuser.h> SendMessageA/SendMessageW macro collision.
#ifdef SendMessage
#undef SendMessage
#endif

#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <vector>

namespace wsl::portable::session {

inline constexpr uint32_t kInfiniteTimeout = 0xFFFFFFFFu;
inline constexpr uint32_t kDefaultChannelTimeoutMs = proto::kHvSocketTimeoutSeconds * 1000u;

using GuestSocketConnector = std::function<Result<NativeSocket>(uint32_t guestPort)>;

// Closes a NativeSocket (WinSock SOCKET on Windows, POSIX fd elsewhere) and resets it to kInvalidSocket.
void CloseNativeSocket(NativeSocket& sock) noexcept;
void CloseProcessChannels(ProcessChannels& channels) noexcept;

// Connect in wire order. On failure close the partial set and report the failing socket index.
Result<ProcessChannels> ConnectProcessChannels(
    const proto::Guid& instanceId,
    uint32_t guestPort,
    const GuestSocketConnector& connectGuestPort,
    size_t& failedSocket);

// Raw stream helpers using overlapped WSASend/WSARecv on Windows (compatible with AF_HYPERV & TCP)
// and poll+send/recv on POSIX.
Result<void> SendAllRawSocket(
    NativeSocket sock,
    std::span<const uint8_t> data,
    uint32_t timeoutMs = kDefaultChannelTimeoutMs);

// Reads up to buf.size() bytes until buffer is filled or clean EOF before first byte.
// Returns 0 on clean EOF at byte 0; returns buf.size() when full; fails on timeout/partial EOF/error.
Result<size_t> RecvExactRawSocket(
    NativeSocket sock,
    std::span<uint8_t> buf,
    uint32_t timeoutMs = kDefaultChannelTimeoutMs);

// Stamp a fixed-size wire message. Channel replaces the transaction fields for framed sends.
template <typename TMessage>
std::span<const uint8_t> FixedMessageBytes(TMessage& msg) noexcept
{
    msg.Header = {TMessage::Type, sizeof(TMessage), 0, 0};
    return {reinterpret_cast<const uint8_t*>(&msg), sizeof(TMessage)};
}

// Abstract byte stream backing Channel (allows deterministic host unit testing without real HvSockets).
class IChannelTransport
{
public:
    virtual ~IChannelTransport() = default;

    virtual Result<void> SendAll(std::span<const uint8_t> data, uint32_t timeoutMs) = 0;
    virtual Result<size_t> RecvExact(std::span<uint8_t> buf, uint32_t timeoutMs) = 0;
    virtual void Close() noexcept = 0;
    virtual bool IsOpen() const noexcept = 0;
};

class Channel;

// RAII transaction scope matching upstream wsl::shared::Transaction (src/shared/inc/SocketChannel.h).
// - Initiator (StartTransaction): 0-based TransactionId, sends Step=1 (REQUEST), receives Step=2 (FIRST_REPLY)...
// - Responder (ReceiveTransaction): receives Step=1 (adopts peer's TransactionId), replies Step=2...
class ChannelTransaction
{
    friend class Channel;

public:
    ChannelTransaction(ChannelTransaction&& other) noexcept = default;
    ChannelTransaction& operator=(ChannelTransaction&& other) noexcept = delete;
    ChannelTransaction(const ChannelTransaction&) = delete;
    ChannelTransaction& operator=(const ChannelTransaction&) = delete;
    ~ChannelTransaction() = default;

    // Sends the next message in this transaction (stamps TransactionId & TransactionStep, increments step).
    Result<void> Send(std::span<const uint8_t> messageBytes);

    template <typename TMessage>
    Result<void> SendStruct(TMessage msg)
    {
        return Send(FixedMessageBytes(msg));
    }

    template <typename TResult>
    Result<void> SendResult(TResult value)
    {
        proto::RESULT_MESSAGE<TResult> msg{};
        msg.Result = value;
        return Send(FixedMessageBytes(msg));
    }

    // Receives the next message in this transaction.
    // Returns Success(false) on clean EOF/close, Success(true) when outBuf holds a validated message.
    Result<bool> ReceiveOrClosed(std::vector<uint8_t>& outBuf);

    // Same as ReceiveOrClosed, but fails with ProtocolError on EOF.
    Result<void> Receive(std::vector<uint8_t>& outBuf);

    uint32_t Id() const noexcept
    {
        return m_id;
    }

    uint32_t NextStep() const noexcept
    {
        return m_step;
    }

private:
    ChannelTransaction(Channel& channel, uint32_t id, uint32_t timeoutMs) noexcept;

    Channel& m_channel;
    uint32_t m_id;
    uint32_t m_step = static_cast<uint32_t>(proto::TRANSACTION_STEP::REQUEST);
    uint32_t m_timeoutMs;
};

// Exact WSL2 socket channel framing matching PROTOCOL_SPEC.md Section 2 and src/shared/inc/SocketChannel.h.
class Channel
{
    friend class ChannelTransaction;

public:
    Channel() = default;
    // Takes ownership of the socket. Close also unblocks any pending I/O.
    Channel(NativeSocket sock, std::string name);
    Channel(std::unique_ptr<IChannelTransport> transport, std::string name);
    ~Channel() = default;

    Channel(const Channel&) = delete;
    Channel& operator=(const Channel&) = delete;
    Channel(Channel&& other) noexcept;
    Channel& operator=(Channel&& other) noexcept;

    const std::string& Name() const noexcept
    {
        return m_name;
    }

    bool IsOpen() const noexcept;
    void Close() noexcept;

    // Disables 1-based sequence validation on non-transaction receives (used on Process TerminalControl [3]).
    void IgnoreSequenceNumbers(bool ignore = true) noexcept
    {
        m_ignoreSequenceNumbers = ignore;
    }

    // --- Non-Transaction API (TransactionStep == 0, 1-based monotonic TransactionId) ---
    Result<void> SendMessage(std::span<const uint8_t> messageBytes, uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    template <typename TMessage>
    Result<void> SendStruct(TMessage msg, uint32_t timeoutMs = kDefaultChannelTimeoutMs)
    {
        return SendMessage(FixedMessageBytes(msg), timeoutMs);
    }

    // Returns Success(true) on message received, Success(false) on clean EOF.
    Result<bool> ReceiveMessageOrClosed(
        std::vector<uint8_t>& outBuf,
        uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    Result<void> ReceiveMessage(
        std::vector<uint8_t>& outBuf,
        uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    // --- Raw API (TransactionId == 0, TransactionStep == 0, sequence counters untouched) ---
    Result<void> SendRaw(std::span<const uint8_t> messageBytes, uint32_t timeoutMs = kDefaultChannelTimeoutMs);
    Result<bool> ReceiveRawOrClosed(std::vector<uint8_t>& outBuf, uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    // --- Transaction API (0-based TransactionId, Step >= 1) ---
    ChannelTransaction StartTransaction(uint32_t timeoutMs = kDefaultChannelTimeoutMs);
    ChannelTransaction ReceiveTransaction(uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    // Fire-and-forget transaction request (Step=1, no reply awaited — e.g. EarlyConfig, InitialConfig, LaunchInit).
    Result<void> SendTransactionOnly(
        std::span<const uint8_t> messageBytes,
        uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    // Request/reply transaction (Step=1 -> Step=2).
    Result<void> Transaction(
        std::span<const uint8_t> requestBytes,
        std::vector<uint8_t>& replyOut,
        uint32_t timeoutMs = kDefaultChannelTimeoutMs);

    template <typename TMessage>
    Result<void> TransactionStruct(
        TMessage msg,
        std::vector<uint8_t>& replyOut,
        uint32_t timeoutMs = kDefaultChannelTimeoutMs)
    {
        return Transaction(FixedMessageBytes(msg), replyOut, timeoutMs);
    }

    // Introspection helpers (useful for diagnostics and unit tests).
    uint32_t SentNonTxCount() const noexcept
    {
        return m_sendSequenceNumber;
    }
    uint32_t ReceivedNonTxCount() const noexcept
    {
        return m_receiveSequenceNumber;
    }
    uint32_t NextTransactionId() const noexcept
    {
        return m_nextTransactionId.load(std::memory_order_relaxed);
    }

private:
    Result<void> SendFramed(
        std::span<const uint8_t> messageBytes,
        uint32_t transactionStep,
        uint32_t transactionId,
        uint32_t timeoutMs);

    Result<bool> ReceiveFramed(std::vector<uint8_t>& outBuf, uint32_t timeoutMs, ChannelTransaction* transaction);
    Result<bool> ReadOnePacketLocked(std::vector<uint8_t>& outBuf, uint32_t timeoutMs, proto::MESSAGE_HEADER& header);

    std::unique_ptr<IChannelTransport> m_transport;
    std::string m_name;
    std::mutex m_sendMutex;
    std::mutex m_recvMutex;
    bool m_ignoreSequenceNumbers = false;
    uint32_t m_sendSequenceNumber = 0;
    uint32_t m_receiveSequenceNumber = 0;
    std::atomic<uint32_t> m_nextTransactionId{0};
};

} // namespace wsl::portable::session
