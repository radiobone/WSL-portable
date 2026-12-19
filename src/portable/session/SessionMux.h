// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace wsl::portable::session {

class WslGuestSession;

inline constexpr uint32_t kMuxMagic = 0x584D5057u; // "WPMX" little-endian
inline constexpr uint16_t kMuxVersion = 1;
inline constexpr size_t kMuxHeaderSize = 12;
inline constexpr uint32_t kMuxMaxPayloadSize = 4u * 1024u * 1024u;

enum class MuxMessageType : uint16_t
{
    Ping = 1,
    Pong = 2,
    ListRunningRequest = 3,
    ListRunningResponse = 4,
    LaunchSessionRequest = 5,
    LaunchSessionResponse = 6,
    TerminateDistroRequest = 7,
    ShutdownVmRequest = 8,
    StatusResponse = 9,
};

struct MuxFrame
{
    MuxMessageType type = MuxMessageType::Ping;
    std::string payload;
};

struct MuxPongInfo
{
    uint32_t hostPid = 0;
    proto::Guid vmId{};
    std::string guestKernelVersion;
    std::string backendName;
};

struct MuxLaunchResponse
{
    bool ok = false;
    ErrorCode errorCode = ErrorCode::Ok;
    std::string errorMessage;
    proto::Guid vmId{};
    proto::Guid instanceId{};
    uint32_t processPort = proto::kUtilityVmInvalidPort;
    std::string distroName;
    std::string transportMode = "hvsocket"; // "hvsocket" or "tcp-bridge"
    uint16_t bridgePort = 0;
    uint64_t bridgeToken = 0;
};

struct MuxStatusResponse
{
    bool ok = false;
    ErrorCode errorCode = ErrorCode::Ok;
    std::string errorMessage;
};

struct MuxTerminateRequest
{
    std::string distroName;
    bool force = false;
};

// ============================================================================
// Pure Host-Compilable IPC Frame & Payload Codecs
// ============================================================================

std::vector<uint8_t> EncodeMuxFrame(MuxMessageType type, std::string_view payload);
Result<MuxFrame> DecodeMuxFrame(std::span<const uint8_t> frameBytes);

std::string EncodePong(const MuxPongInfo& info);
Result<MuxPongInfo> DecodePong(std::string_view jsonText);

std::string EncodeListRunningResponse(const std::vector<RunningDistroInfo>& distros);
Result<std::vector<RunningDistroInfo>> DecodeListRunningResponse(std::string_view jsonText);

std::string EncodeLaunchRequest(const LaunchOptions& options);
Result<LaunchOptions> DecodeLaunchRequest(std::string_view jsonText);

std::string EncodeLaunchResponse(const MuxLaunchResponse& resp);
Result<MuxLaunchResponse> DecodeLaunchResponse(std::string_view jsonText);

std::string EncodeTerminateRequest(std::string_view distroName, bool force);
Result<MuxTerminateRequest> DecodeTerminateRequest(std::string_view jsonText);

std::string EncodeShutdownRequest(bool force);
Result<bool> DecodeShutdownRequest(std::string_view jsonText);

std::string EncodeStatusResponse(const MuxStatusResponse& resp);
Result<MuxStatusResponse> DecodeStatusResponse(std::string_view jsonText);

// ============================================================================
// Per-Data-Dir Named Mutex Host Election (Windows)
// ============================================================================

class SessionHostLock
{
public:
    SessionHostLock() = default;
    ~SessionHostLock();

    SessionHostLock(const SessionHostLock&) = delete;
    SessionHostLock& operator=(const SessionHostLock&) = delete;
    SessionHostLock(SessionHostLock&& other) noexcept;
    SessionHostLock& operator=(SessionHostLock&& other) noexcept;

    // Attempts non-blocking ownership of `mutexName`. Returns true if this process is the VM host.
    bool TryAcquire(std::string_view mutexName);
    void Release() noexcept;
    bool IsHeld() const noexcept
    {
        return m_handle != nullptr;
    }

private:
    void* m_handle = nullptr;
};

// ============================================================================
// Named Pipe Host Server & Client (Windows)
// ============================================================================

class SessionMuxServer
{
public:
    SessionMuxServer(std::string pipeName, WslGuestSession& session);
    ~SessionMuxServer();

    SessionMuxServer(const SessionMuxServer&) = delete;
    SessionMuxServer& operator=(const SessionMuxServer&) = delete;

    Result<void> Start();
    void Stop();

    uint32_t ActiveRemoteSessionCount() const noexcept
    {
        return m_activeRemoteSessions.load(std::memory_order_acquire);
    }

    bool ShutdownRequested() const noexcept
    {
        return m_shutdownRequested.load(std::memory_order_acquire);
    }

    bool ForceShutdownRequested() const noexcept
    {
        return m_forceShutdownRequested.load(std::memory_order_acquire);
    }

    // Blocks while secondary terminals are still attached (or until --shutdown is received).
    void WaitForRemoteSessionsToFinish();

private:
    void AcceptLoop();
    void HandleClientPipe(void* pipeHandle);

    std::string m_pipeName;
    WslGuestSession& m_session;
    std::atomic<bool> m_stop{false};
    std::atomic<bool> m_shutdownRequested{false};
    std::atomic<bool> m_forceShutdownRequested{false};
    std::atomic<uint32_t> m_activeRemoteSessions{0};
    void* m_stopEvent = nullptr;
    std::thread m_acceptThread;

    std::mutex m_waitMutex;
    std::condition_variable m_waitCv;
};

class SessionMuxClient
{
public:
    SessionMuxClient() = default;
    ~SessionMuxClient();

    SessionMuxClient(const SessionMuxClient&) = delete;
    SessionMuxClient& operator=(const SessionMuxClient&) = delete;

    // Connects to an already-running VM host pipe. Returns false if no host is listening.
    bool TryConnect(std::string_view pipeName, uint32_t waitMs = 200);
    void Close() noexcept;
    bool IsConnected() const noexcept
    {
        return m_pipeHandle != nullptr;
    }

    Result<MuxPongInfo> Ping();
    Result<std::vector<RunningDistroInfo>> ListRunning();
    Result<MuxLaunchResponse> LaunchSession(const LaunchOptions& options);
    Result<MuxStatusResponse> TerminateDistro(std::string_view distroName, bool force = false);
    Result<MuxStatusResponse> ShutdownVm(bool force = false);

private:
    Result<MuxFrame> SendAndReceive(MuxMessageType reqType, std::string_view payload);

    void* m_pipeHandle = nullptr;
};

} // namespace wsl::portable::session
