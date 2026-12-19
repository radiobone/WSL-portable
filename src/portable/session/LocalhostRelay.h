// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "Channel.h"
#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace wsl::portable::session {

inline constexpr uint16_t kLinuxAfInet = 2;
inline constexpr uint16_t kLinuxAfInet6 = 10;
inline constexpr uint16_t kWindowsAfInet = 2;
inline constexpr uint16_t kWindowsAfInet6 = 23;
inline constexpr uint64_t kLocalhostRelayBufferSize = 0x20000u; // 128 KiB (matches localhost.cpp)

// Translates Linux socket address family constants (AF_INET=2, AF_INET6=10)
// to Windows Winsock constants (AF_INET=2, AF_INET6=23).
std::optional<uint16_t> LinuxAfToWindowsAf(uint16_t linuxAf) noexcept;
std::optional<uint16_t> WindowsAfToLinuxAf(uint16_t windowsAf) noexcept;

// Returns true iff the raw 16-byte Linux socket address represents ANY (0.0.0.0 / ::)
// or loopback (127.0.0.1 / ::1) for the given Linux address family.
bool IsLocalhostOrAnyAddress(uint16_t linuxAf, const uint32_t address[4]) noexcept;

struct ParsedLocalhostRelayOp
{
    enum class Kind
    {
        Start,
        Stop,
        PortAllocation,
    };

    Kind kind = Kind::Start;
    uint16_t linuxFamily = 0;
    uint16_t port = 0;
    bool bindsLocalhost = false;
    bool allocate = false;
    int32_t protocol = 0;
};

// Pure wire parser for LX_GNS_PORT_LISTENER_RELAY (59/60) and LX_GNS_PORT_ALLOCATION_REQUEST (56).
std::optional<ParsedLocalhostRelayOp> ParseLocalhostRelayMessage(std::span<const uint8_t> bytes) noexcept;

// Builds a raw (TransactionId=0, Step=0) 32-byte LX_INIT_START_SOCKET_RELAY packet.
std::vector<uint8_t> BuildStartSocketRelayMessage(
    uint16_t linuxFamily,
    uint16_t port,
    uint64_t bufferSize = kLocalhostRelayBufferSize);

// Bridges guest loopback TCP listeners (127.0.0.1 / ::1) onto Windows host loopback ports.
class LocalhostRelay
{
public:
    using ConnectHvSocketFn = GuestSocketConnector;

    LocalhostRelay(Channel&& localhostChannel, ConnectHvSocketFn connectHvSocket);
    ~LocalhostRelay();

    LocalhostRelay(const LocalhostRelay&) = delete;
    LocalhostRelay& operator=(const LocalhostRelay&) = delete;

    // Starts the background control loop reading LX_GNS_SET_PORT_LISTENER & Start/Stop messages.
    void Start();

    // Stops all host TCP listeners and joins the control thread.
    void Stop();

    int32_t GuestHvSocketPort() const noexcept
    {
        return m_guestHvSocketPort.load(std::memory_order_acquire);
    }

private:
    struct ListenerEntry
    {
        int refCount = 1;
        std::atomic<NativeSocket> listenSocket{kInvalidSocket};
        std::thread acceptThread;

        ~ListenerEntry();
    };

    void ControlLoop();
    int32_t StartPortListener(uint16_t linuxFamily, uint16_t port);
    void StopPortListener(uint16_t linuxFamily, uint16_t port);

    Channel m_channel;
    ConnectHvSocketFn m_connectHvSocket;
    std::atomic<bool> m_stopRequested{false};
    std::atomic<int32_t> m_guestHvSocketPort{-1};
    std::thread m_controlThread;

    // The control thread alone owns the map. Erasing an entry stops and joins its accept thread.
    std::map<std::pair<uint16_t, uint16_t>, ListenerEntry> m_listeners;
};

} // namespace wsl::portable::session
