// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <cstdint>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#endif

namespace wsl::portable::vm {

// Self-contained Hyper-V socket constants (independent of MinGW vs MSVC <hvsocket.h>).
inline constexpr uint16_t kAfHyperV = 34;
inline constexpr int kHvProtocolRaw = 1;
inline constexpr int kHvSocketConnectTimeout = 0x01;
inline constexpr uint32_t kHvSocketConnectTimeoutMaxMs = 300000;
inline constexpr int kHvSocketConnectedSuspend = 0x04;

// Binary-identical to Windows SOCKADDR_HV (36 bytes).
struct HvSockAddr
{
    uint16_t Family;
    uint16_t Reserved;
    proto::Guid VmId;
    proto::Guid ServiceId;
};
static_assert(sizeof(HvSockAddr) == 36);
static_assert(offsetof(HvSockAddr, VmId) == 4);
static_assert(offsetof(HvSockAddr, ServiceId) == 20);

Result<void> EnsureWinsockInitialized();
void CloseNativeSocket(NativeSocket sock) noexcept;

class HvSocketListener
{
public:
    HvSocketListener() = default;
    ~HvSocketListener();

    HvSocketListener(const HvSocketListener&) = delete;
    HvSocketListener& operator=(const HvSocketListener&) = delete;

    HvSocketListener(HvSocketListener&& other) noexcept;
    HvSocketListener& operator=(HvSocketListener&& other) noexcept;

    Result<void> Listen(const proto::Guid& vmId, uint32_t hostPort, int backlog = 128);
    Result<NativeSocket> Accept(uint32_t timeoutMs, void* cancelEventHandle = nullptr);
    void Close() noexcept;

    bool IsOpen() const noexcept
    {
        return m_socket != kInvalidSocket;
    }

private:
    NativeSocket m_socket = kInvalidSocket;
    void* m_acceptExFn = nullptr; // LPFN_ACCEPTEX on Windows
};

// Connects an outbound AF_HYPERV socket to a guest-bound vsock port (PROTOCOL_SPEC.md §1.1).
Result<NativeSocket> HvSocketConnect(
    const proto::Guid& vmId,
    uint32_t guestPort,
    uint32_t timeoutMs = 30000,
    void* cancelEventHandle = nullptr);

} // namespace wsl::portable::vm
