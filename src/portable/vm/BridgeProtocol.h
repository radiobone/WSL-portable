// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#if !defined(WSL_PORTABLE_GUEST_INIT)
#include "../common/Interfaces.h"
#endif

namespace wsl::portable::vm {

// ============================================================================
// Zero-Admin Loopback TCP Bridge Wire Protocol (Guest <-> Host & Secondary CLI)
// ============================================================================
//
// All connections to the host's loopback listener (127.0.0.1:<bridgePort>) begin
// with a 16-byte little-endian BridgeConnHeader:
//
//  1) Guest -> Host (magic == kBridgeMagicGuest = "WSLB"):
//     - targetPort == kBridgeControlPort (0xFFFFFFFE):
//         Persistent control socket. Host writes 8-byte BridgeConnectRequest
//         {connId, guestPort} frames whenever ConnectHvSocket(guestPort) is
//         called. Guest dials a fresh TCP connection to the bridge with
//         targetPort = connId (bit 31 set) and hands that fd to its listener
//         for guestPort.
//     - targetPort == 50000 (kUtilityVmInitPort):
//         Queued for IPortableVm::AcceptHvSocket(50000).
//     - targetPort == 50002 (kUtilityVmPlan9DrvFsPort):
//         Dispatched directly to in-process Plan9Server::HandleConnection().
//     - (targetPort & kBridgeReverseConnBit) != 0:
//         Fulfills the pending ConnectHvSocket() call awaiting connId = targetPort.
//
//  2) Secondary Terminal -> Host (magic == kBridgeMagicClient = "WSLC"):
//     - targetPort == guestPort (e.g. processPort or binfmt interopPort):
//         Host authenticates `token`, performs ConnectHvSocket(targetPort), and
//         splices the secondary terminal's socket bidirectionally with the guest
//         reverse-connected socket (preserving shutdown half-close in both dirs).

inline constexpr uint32_t kBridgeMagicGuest = 0x57534C42u;  // "WSLB" little-endian
inline constexpr uint32_t kBridgeMagicClient = 0x57534C43u; // "WSLC" little-endian
inline constexpr uint32_t kBridgeControlPort = 0xFFFFFFFEu;
inline constexpr uint32_t kBridgeReverseConnBit = 0x80000000u;

// Default SLIRP host gateway IP & restricted-mode guestfwd endpoint.
inline constexpr const char* kBridgeSlirpNatHostIp = "10.0.2.2";
inline constexpr const char* kBridgeSlirpNoneHostIp = "10.0.2.100";
inline constexpr uint16_t kBridgeSlirpNoneHostPort = 50000;

struct BridgeConnHeader
{
    uint32_t magic;      // kBridgeMagicGuest or kBridgeMagicClient
    uint32_t targetPort; // 50000, 50002, kBridgeControlPort, connId (bit 31 set), or guestPort
    uint64_t token;      // Per-VM 64-bit cryptographic session auth token
};
static_assert(sizeof(BridgeConnHeader) == 16);
static_assert(offsetof(BridgeConnHeader, magic) == 0);
static_assert(offsetof(BridgeConnHeader, targetPort) == 4);
static_assert(offsetof(BridgeConnHeader, token) == 8);
static_assert(std::is_trivially_copyable_v<BridgeConnHeader>);

struct BridgeConnectRequest
{
    uint32_t connId;    // Always has kBridgeReverseConnBit set (0x80000001..0xFFFFFFFD)
    uint32_t guestPort; // Ephemeral guest virtual port to connect to
};
static_assert(sizeof(BridgeConnectRequest) == 8);
static_assert(offsetof(BridgeConnectRequest, connId) == 0);
static_assert(offsetof(BridgeConnectRequest, guestPort) == 4);
static_assert(std::is_trivially_copyable_v<BridgeConnectRequest>);

#if !defined(WSL_PORTABLE_GUEST_INIT)
// Connects a secondary wsl-portable.exe process to 127.0.0.1:<bridgePort>, sends
// BridgeConnHeader{kBridgeMagicClient, guestPort, token}, and returns a ready
// loopback NativeSocket bridged to `guestPort` inside the guest VM.
wsl::portable::Result<wsl::portable::NativeSocket> BridgeTcpConnect(
    uint16_t bridgePort,
    uint64_t token,
    uint32_t guestPort,
    uint32_t timeoutMs = 15000);
#endif

} // namespace wsl::portable::vm
