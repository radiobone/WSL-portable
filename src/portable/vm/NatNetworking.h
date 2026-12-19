// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"
#include "HcsApi.h"

#include <string>

namespace wsl::portable::vm {

// Dedicated deterministic HNS NAT network GUID for WSL-Portable so we never collide
// with installed Microsoft WSL's default NAT switch and cleanly reuse across sessions.
inline constexpr proto::Guid kPortableNatNetworkId{
    0x7b94b96eu,
    0x9a7du,
    0x4c2eu,
    {0x8a, 0x5f, 0x3b, 0x2f, 0x4d, 0x6c, 0x8e, 0x11},
};

class NatNetworking
{
public:
    NatNetworking() = default;
    ~NatNetworking();

    NatNetworking(const NatNetworking&) = delete;
    NatNetworking& operator=(const NatNetworking&) = delete;

    // Creates/opens the "WSL-Portable" HNS NAT network and allocates a fresh per-VM endpoint.
    Result<NetworkConfig> Initialize();

    // Deletes the per-VM endpoint and closes HNS handles.
    void Teardown() noexcept;

    bool IsActive() const noexcept
    {
        return m_active;
    }

    const NetworkConfig& Config() const noexcept
    {
        return m_config;
    }

private:
    bool m_active = false;
    NetworkConfig m_config{};
#if defined(_WIN32)
    HcnNetworkHandle m_network = nullptr;
    HcnEndpointHandle m_endpoint = nullptr;
#endif
};

} // namespace wsl::portable::vm
