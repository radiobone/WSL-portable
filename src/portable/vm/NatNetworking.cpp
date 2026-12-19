// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#endif

#include "NatNetworking.h"

#include "../common/DistroStore.h"
#include "../common/Utf8.h"
#include "HcsSchema.h"

#include <algorithm>
#include <vector>

namespace wsl::portable::vm {

#if defined(_WIN32)

namespace {

std::vector<std::string> CollectHostIpv4DnsServers(size_t maxCount)
{
    std::vector<std::string> servers;
    ULONG bufSize = 16 * 1024;
    std::vector<uint8_t> buf(bufSize);

    ULONG ret = GetAdaptersAddresses(
        AF_INET,
        GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
        nullptr,
        reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()),
        &bufSize);
    if (ret == ERROR_BUFFER_OVERFLOW && bufSize > 0)
    {
        buf.resize(bufSize);
        ret = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
            nullptr,
            reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()),
            &bufSize);
    }
    if (ret != NO_ERROR)
    {
        return servers;
    }

    for (const auto* adapter = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buf.data());
         adapter != nullptr && servers.size() < maxCount;
         adapter = adapter->Next)
    {
        if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
        {
            continue;
        }
        for (const auto* dns = adapter->FirstDnsServerAddress; dns != nullptr && servers.size() < maxCount; dns = dns->Next)
        {
            if (dns->Address.lpSockaddr == nullptr || dns->Address.lpSockaddr->sa_family != AF_INET)
            {
                continue;
            }
            const auto* sin = reinterpret_cast<const sockaddr_in*>(dns->Address.lpSockaddr);
            char ipBuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf)) != nullptr)
            {
                std::string ip(ipBuf);
                // Skip loopback DNS entries (unreachable from inside VM NAT).
                if (ip.rfind("127.", 0) == 0)
                {
                    continue;
                }
                if (std::find(servers.begin(), servers.end(), ip) == servers.end())
                {
                    servers.push_back(std::move(ip));
                }
            }
        }
    }
    return servers;
}

} // namespace

NatNetworking::~NatNetworking()
{
    Teardown();
}

Result<NetworkConfig> NatNetworking::Initialize()
{
    Teardown();

    const auto& api = GetHcsApi();
    if (!api.HasHcn())
    {
        return Result<NetworkConfig>::Fail(
            ErrorCode::FeatureUnavailable,
            "computenetwork.dll (HNS) is not available on this host");
    }

    const GUID netGuid = kPortableNatNetworkId.ToNativeGuid<GUID>();

    // 1. Open existing "WSL-Portable" NAT network or create it.
    {
        CoTaskWstr errRec;
        HRESULT hr = api.HcnOpenNetwork(netGuid, &m_network, &errRec.ptr);
        if (FAILED(hr))
        {
            m_network = nullptr;
            const std::wstring settingsConstrained =
                utf8::ToWide(BuildHnsNatNetworkJson("WSL-Portable", "172.28.160.0/20", "172.28.160.1"));
            CoTaskWstr createErr;
            hr = api.HcnCreateNetwork(netGuid, settingsConstrained.c_str(), &m_network, &createErr.ptr);

            if (static_cast<uint32_t>(hr) == kHcnENetworkAlreadyExists)
            {
                CoTaskWstr reopenErr;
                hr = api.HcnOpenNetwork(netGuid, &m_network, &reopenErr.ptr);
            }
            else if (FAILED(hr))
            {
                // Constrained subnet may overlap an existing host/Docker/VPN route; retry letting HNS pick.
                const std::wstring settingsAuto = utf8::ToWide(BuildHnsNatNetworkJson("WSL-Portable", "", ""));
                CoTaskWstr retryErr;
                hr = api.HcnCreateNetwork(netGuid, settingsAuto.c_str(), &m_network, &retryErr.ptr);
                if (static_cast<uint32_t>(hr) == kHcnENetworkAlreadyExists)
                {
                    CoTaskWstr reopenErr;
                    hr = api.HcnOpenNetwork(netGuid, &m_network, &reopenErr.ptr);
                }
                else if (FAILED(hr))
                {
                    const std::string detail = utf8::FromWide(retryErr.ptr);
                    return Result<NetworkConfig>::Fail(
                        ErrorCode::NetworkFailed,
                        "HcnCreateNetwork failed: " + FormatHResult(hr) + (detail.empty() ? "" : (" - " + detail)),
                        static_cast<uint32_t>(hr));
                }
            }

            if (FAILED(hr) || m_network == nullptr)
            {
                return Result<NetworkConfig>::Fail(
                    ErrorCode::NetworkFailed,
                    "Failed to open/create HNS NAT network: " + FormatHResult(hr),
                    static_cast<uint32_t>(hr));
            }
        }
    }

    // 2. Create a fresh per-VM HNS endpoint.
    const proto::Guid endpointGuid = GenerateRandomGuid();
    const GUID nativeEndpointGuid = endpointGuid.ToNativeGuid<GUID>();
    const std::wstring endpointSettings = utf8::ToWide(BuildHnsEndpointJson(kPortableNatNetworkId));
    {
        CoTaskWstr errRec;
        const HRESULT hr = api.HcnCreateEndpoint(
            m_network,
            nativeEndpointGuid,
            endpointSettings.c_str(),
            &m_endpoint,
            &errRec.ptr);
        if (FAILED(hr) || m_endpoint == nullptr)
        {
            const std::string detail = utf8::FromWide(errRec.ptr);
            Teardown();
            return Result<NetworkConfig>::Fail(
                ErrorCode::NetworkFailed,
                "HcnCreateEndpoint failed: " + FormatHResult(hr) + (detail.empty() ? "" : (" - " + detail)),
                static_cast<uint32_t>(hr));
        }
    }

    // 3. Query endpoint properties (IP, prefix, gateway, MAC, DNS).
    CoTaskWstr propsJson;
    {
        CoTaskWstr errRec;
        const HRESULT hr = api.HcnQueryEndpointProperties(m_endpoint, nullptr, &propsJson.ptr, &errRec.ptr);
        if (FAILED(hr) || propsJson.ptr == nullptr)
        {
            const std::string detail = utf8::FromWide(errRec.ptr);
            m_config.endpointId = endpointGuid; // ensure Teardown deletes endpoint
            Teardown();
            return Result<NetworkConfig>::Fail(
                ErrorCode::NetworkFailed,
                "HcnQueryEndpointProperties failed: " + FormatHResult(hr) + (detail.empty() ? "" : (" - " + detail)),
                static_cast<uint32_t>(hr));
        }
    }

    const std::string propsUtf8 = utf8::FromWide(propsJson.ptr);
    auto parsed = ParseHnsEndpointProperties(propsUtf8, kPortableNatNetworkId);
    if (!parsed)
    {
        m_config.endpointId = endpointGuid;
        Teardown();
        return Result<NetworkConfig>::Fail(
            ErrorCode::NetworkFailed,
            "Failed to parse HNS endpoint properties JSON");
    }

    if (parsed->endpointId.IsZero())
    {
        parsed->endpointId = endpointGuid;
        parsed->interfaceGuid = endpointGuid;
    }

    // Append up to 2 host IPv4 DNS servers (max 3 total in Linux /etc/resolv.conf) as fallback behind the NAT gateway.
    for (const auto& hostDns : CollectHostIpv4DnsServers(3))
    {
        if (parsed->dnsServers.size() >= 3)
        {
            break;
        }
        if (std::find(parsed->dnsServers.begin(), parsed->dnsServers.end(), hostDns) == parsed->dnsServers.end())
        {
            parsed->dnsServers.push_back(hostDns);
        }
    }

    m_config = std::move(*parsed);
    m_active = true;
    return Result<NetworkConfig>::Success(m_config);
}

void NatNetworking::Teardown() noexcept
{
    const auto& api = GetHcsApi();

    if (m_endpoint != nullptr && api.HcnCloseEndpoint != nullptr)
    {
        api.HcnCloseEndpoint(m_endpoint);
        m_endpoint = nullptr;
    }

    if (!m_config.endpointId.IsZero() && api.HcnDeleteEndpoint != nullptr)
    {
        CoTaskWstr errRec;
        const GUID epGuid = m_config.endpointId.ToNativeGuid<GUID>();
        api.HcnDeleteEndpoint(epGuid, &errRec.ptr);
    }

    if (m_network != nullptr && api.HcnCloseNetwork != nullptr)
    {
        api.HcnCloseNetwork(m_network);
        m_network = nullptr;
    }

    m_config = NetworkConfig{};
    m_active = false;
}

#else

NatNetworking::~NatNetworking() = default;

Result<NetworkConfig> NatNetworking::Initialize()
{
    return Result<NetworkConfig>::Fail(ErrorCode::FeatureUnavailable, "HNS NAT networking is only available on Windows");
}

void NatNetworking::Teardown() noexcept
{
    m_config = NetworkConfig{};
    m_active = false;
}

#endif // _WIN32

} // namespace wsl::portable::vm
