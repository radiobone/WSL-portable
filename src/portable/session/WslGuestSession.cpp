// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "WslGuestSession.h"
#include "../common/StringUtils.h"
#include "../common/Utf8.h"

#include "../third_party/nlohmann/json.hpp"
#include "../vm/QemuPortableVm.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
#include <iterator>
#include <random>
#include <sstream>
#include <system_error>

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
#include <bcrypt.h>
#include <iphlpapi.h>
#endif

namespace wsl::portable::session {

namespace {

constexpr auto kDistroExitTimeout = std::chrono::seconds(5);

#if defined(_WIN32)
std::string QueryComputerName(COMPUTER_NAME_FORMAT format)
{
    wchar_t buf[256]{};
    DWORD len = static_cast<DWORD>(std::size(buf));
    return GetComputerNameExW(format, buf, &len) ? utf8::FromWide({buf, len}) : std::string{};
}
#endif

std::string GetHostComputerName()
{
#if defined(_WIN32)
    auto name = QueryComputerName(ComputerNameDnsHostname);
    if (!name.empty())
    {
        return name;
    }
#endif
    return "wsl-portable";
}

std::string GetHostDomainName()
{
#if defined(_WIN32)
    return QueryComputerName(ComputerNameDnsDomain);
#else
    return {};
#endif
}

std::string GetHostUserProfile()
{
#if defined(_WIN32)
    return utf8::GetEnvironment(L"USERPROFILE");
#else
    return {};
#endif
}

std::string ReadWindowsHostsFile()
{
#if defined(_WIN32)
    wchar_t sysRoot[MAX_PATH]{};
    const UINT len = GetSystemDirectoryW(sysRoot, MAX_PATH);
    if (len > 0 && len < MAX_PATH)
    {
        const std::filesystem::path hostsPath = std::filesystem::path(std::wstring(sysRoot, len)) / L"drivers" / L"etc" / L"hosts";
        std::ifstream ifs(hostsPath, std::ios::binary);
        if (ifs.is_open())
        {
            std::ostringstream ss;
            ss << ifs.rdbuf();
            std::string content = ss.str();
            if (content.size() <= 1024u * 1024u) // 1 MiB safety cap
            {
                return content;
            }
        }
    }
#endif
    return {};
}

uint32_t EnumerateFixedDrivesBitmap() noexcept
{
#if defined(_WIN32)
    const DWORD logical = GetLogicalDrives();
    uint32_t bitmap = 0;
    for (uint32_t i = 0; i < 26; ++i)
    {
        if ((logical & (1u << i)) == 0)
        {
            continue;
        }
        wchar_t root[4] = {static_cast<wchar_t>(L'A' + i), L':', L'\\', L'\0'};
        if (GetDriveTypeW(root) == DRIVE_FIXED)
        {
            bitmap |= (1u << i);
        }
    }
    return bitmap;
#else
    return 0;
#endif
}

std::string DetectHostTimezone()
{
#if defined(_WIN32)
    DYNAMIC_TIME_ZONE_INFORMATION tz{};
    if (GetDynamicTimeZoneInformation(&tz) != TIME_ZONE_ID_INVALID)
    {
        // Map common Windows TimeZoneKeyName values to IANA names, fallback to UTC.
        const std::wstring key(tz.TimeZoneKeyName);
        static const std::pair<const wchar_t*, const char*> kCommonTz[] = {
            {L"UTC", "UTC"},
            {L"GMT Standard Time", "Europe/London"},
            {L"Greenwich Standard Time", "Etc/GMT"},
            {L"Eastern Standard Time", "America/New_York"},
            {L"Central Standard Time", "America/Chicago"},
            {L"Mountain Standard Time", "America/Denver"},
            {L"Pacific Standard Time", "America/Los_Angeles"},
            {L"Alaskan Standard Time", "America/Anchorage"},
            {L"Hawaiian Standard Time", "Pacific/Honolulu"},
            {L"US Mountain Standard Time", "America/Phoenix"},
            {L"Atlantic Standard Time", "America/Halifax"},
            {L"W. Europe Standard Time", "Europe/Berlin"},
            {L"Central Europe Standard Time", "Europe/Budapest"},
            {L"Romance Standard Time", "Europe/Paris"},
            {L"Central European Standard Time", "Europe/Warsaw"},
            {L"E. Europe Standard Time", "Europe/Chisinau"},
            {L"FLE Standard Time", "Europe/Kyiv"},
            {L"GTB Standard Time", "Europe/Bucharest"},
            {L"Russian Standard Time", "Europe/Moscow"},
            {L"India Standard Time", "Asia/Kolkata"},
            {L"China Standard Time", "Asia/Shanghai"},
            {L"Tokyo Standard Time", "Asia/Tokyo"},
            {L"Korea Standard Time", "Asia/Seoul"},
            {L"Singapore Standard Time", "Asia/Singapore"},
            {L"Taipei Standard Time", "Asia/Taipei"},
            {L"AUS Eastern Standard Time", "Australia/Sydney"},
            {L"New Zealand Standard Time", "Pacific/Auckland"},
            {L"E. South America Standard Time", "America/Sao_Paulo"},
        };
        for (const auto& [winName, ianaName] : kCommonTz)
        {
            if (key == winName)
            {
                return ianaName;
            }
        }
    }
#endif
    return "UTC";
}

std::vector<uint8_t> GenerateBootEntropy(size_t numBytes)
{
    std::vector<uint8_t> entropy(numBytes, 0);
#if defined(_WIN32)
    if (BCryptGenRandom(
            nullptr,
            entropy.data(),
            static_cast<ULONG>(entropy.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
    {
        return entropy;
    }
#endif
    std::random_device rd;
    for (size_t i = 0; i < entropy.size(); ++i)
    {
        entropy[i] = static_cast<uint8_t>(rd() & 0xFFu);
    }
    return entropy;
}

std::vector<std::string> CollectHostDnsServersFallback()
{
    std::vector<std::string> servers;
#if defined(_WIN32)
    ULONG bufSize = 16384;
    std::vector<uint8_t> buffer(bufSize);
    auto* adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
    ULONG rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, adapters, &bufSize);
    if (rc == ERROR_BUFFER_OVERFLOW)
    {
        buffer.resize(bufSize);
        adapters = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
        rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, nullptr, adapters, &bufSize);
    }
    if (rc == NO_ERROR)
    {
        for (auto* a = adapters; a != nullptr; a = a->Next)
        {
            if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            {
                continue;
            }
            for (auto* dns = a->FirstDnsServerAddress; dns != nullptr; dns = dns->Next)
            {
                if (dns->Address.lpSockaddr == nullptr || dns->Address.lpSockaddr->sa_family != AF_INET)
                {
                    continue;
                }
                const auto* sin = reinterpret_cast<const sockaddr_in*>(dns->Address.lpSockaddr);
                char ipStr[INET_ADDRSTRLEN]{};
                if (inet_ntop(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr)) != nullptr)
                {
                    const std::string s(ipStr);
                    if (std::find(servers.begin(), servers.end(), s) == servers.end())
                    {
                        servers.push_back(s);
                    }
                    if (servers.size() >= 3)
                    {
                        return servers;
                    }
                }
            }
        }
    }
#endif
    return servers;
}

proto::LX_MINI_INIT_MEMORY_RECLAIM_MODE MapMemoryReclaim(MemoryReclaimMode mode) noexcept
{
    switch (mode)
    {
    case MemoryReclaimMode::Gradual:
        return proto::LxMiniInitMemoryReclaimModeGradual;
    case MemoryReclaimMode::DropCache:
        return proto::LxMiniInitMemoryReclaimModeDropCache;
    case MemoryReclaimMode::Disabled:
    default:
        return proto::LxMiniInitMemoryReclaimModeDisabled;
    }
}

} // namespace

// ============================================================================
// Pure Cross-Platform Helpers
// ============================================================================

std::string TranslateWindowsPathToWslPath(std::string_view path)
{
    if (path.empty())
    {
        return {};
    }
    if (path[0] == '/' || path[0] == '~')
    {
        return std::string(path);
    }

    // Strip optional extended-length prefix `\\?\`
    if (path.size() >= 4 && path.substr(0, 4) == R"(\\?\)")
    {
        path.remove_prefix(4);
    }

    // Standard Windows drive path: `C:\foo\bar` or `C:/foo/bar` or `C:`
    if (path.size() >= 2 && std::isalpha(static_cast<unsigned char>(path[0])) && path[1] == ':')
    {
        const char driveLower = static_cast<char>(std::tolower(static_cast<unsigned char>(path[0])));
        std::string out = "/mnt/";
        out.push_back(driveLower);

        std::string_view rest = path.substr(2);
        while (!rest.empty() && (rest.front() == '\\' || rest.front() == '/'))
        {
            rest.remove_prefix(1);
        }
        if (!rest.empty())
        {
            out.push_back('/');
            for (char c : rest)
            {
                out.push_back(c == '\\' ? '/' : c);
            }
            while (out.size() > 6 && out.back() == '/')
            {
                out.pop_back();
            }
        }
        return out;
    }

    return {};
}

std::string BuildGnsInterfaceConfigJson(const NetworkConfig& net)
{
    const proto::Guid& id = !net.interfaceGuid.IsZero() ? net.interfaceGuid : net.endpointId;
    nlohmann::json j = nlohmann::json::object();
    j["ID"] = id.ToString(true);
    j["IPAddress"] = net.ipAddress;
    j["PrefixLength"] = net.prefixLength;
    j["GatewayAddress"] = net.gatewayAddress;
    j["MacAddress"] = net.macAddress;
    j["PortFriendlyName"] = "eth0";
    return j.dump();
}

std::string BuildGnsDefaultRouteJson(const NetworkConfig& net)
{
    nlohmann::json settings = nlohmann::json::object();
    settings["DestinationPrefix"] = "0.0.0.0/0";
    settings["Family"] = kWindowsAfInet; // Windows AF_INET == 2
    settings["NextHop"] = net.gatewayAddress;
    settings["Metric"] = 0;
    settings["SitePrefixLength"] = 0;

    nlohmann::json j = nlohmann::json::object();
    j["RequestType"] = "Add";
    j["ResourceType"] = "Route";
    j["Settings"] = std::move(settings);
    return j.dump();
}

std::string BuildGnsDnsUpdateJson(const NetworkConfig& net)
{
    std::string serverList;
    std::vector<std::string> servers = net.dnsServers;
    if (servers.empty())
    {
        servers = CollectHostDnsServersFallback();
    }
    if (servers.empty() && !net.gatewayAddress.empty())
    {
        servers.push_back(net.gatewayAddress);
        servers.push_back("1.1.1.1");
    }

    for (size_t i = 0; i < servers.size(); ++i)
    {
        if (i > 0)
        {
            serverList.push_back(',');
        }
        serverList += servers[i];
    }

    nlohmann::json settings = nlohmann::json::object();
    settings["Domain"] = "";
    settings["Options"] = std::string(proto::kResolvConfFullHeader);
    settings["Search"] = net.dnsSuffix;
    settings["ServerList"] = serverList;

    nlohmann::json j = nlohmann::json::object();
    j["RequestType"] = "Update";
    j["ResourceType"] = "DNS";
    j["Settings"] = std::move(settings);
    return j.dump();
}

std::vector<std::string> BuildMergedLinuxEnvironment(
    const std::vector<std::string>& distroDefaultEnv,
    const std::vector<std::string>& extraEnv)
{
    std::vector<std::string> merged = distroDefaultEnv.empty() ? DefaultLinuxEnvironment() : distroDefaultEnv;

    auto setOrAppend = [&](std::string_view entry) {
        const size_t eq = entry.find('=');
        if (eq == std::string_view::npos || eq == 0)
        {
            return;
        }
        const std::string_view key = entry.substr(0, eq);
        for (auto& existing : merged)
        {
            if (existing.size() > eq && existing[eq] == '=' &&
                std::string_view(existing).substr(0, eq) == key)
            {
                existing = std::string(entry);
                return;
            }
        }
        merged.emplace_back(entry);
    };

    setOrAppend("WSL_PORTABLE=1");
    for (const auto& e : extraEnv)
    {
        setOrAppend(e);
    }
    return merged;
}

// ============================================================================
// WslGuestSession
// ============================================================================

WslGuestSession::WslGuestSession(
    std::unique_ptr<IPortableVm> vm,
    PortablePaths paths,
    PortableConfig config,
    DistroStore* distroStore,
    bool isElevated)
    : m_vm(std::move(vm)),
      m_paths(std::move(paths)),
      m_config(std::move(config)),
      m_distroStore(distroStore),
      m_isElevated(isElevated)
{
}

WslGuestSession::~WslGuestSession()
{
    (void)ShutdownVm(false);
}

proto::Guid WslGuestSession::GetVmId() const noexcept
{
    return m_vm != nullptr ? m_vm->GetVmId() : proto::Guid{};
}

std::string WslGuestSession::GuestKernelVersion() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_guestKernelVersion;
}

std::string WslGuestSession::GetBackendName() const
{
    return m_vm != nullptr ? m_vm->BackendName() : std::string("none");
}

ClientTransportInfo WslGuestSession::GetClientTransportInfo() const
{
    return m_vm != nullptr ? m_vm->GetClientTransportInfo() : ClientTransportInfo{};
}

void WslGuestSession::SetQemuRuntimeOverrides(
    std::string qemuExePath,
    std::string qemuFirmwareDir,
    std::string portableInitrdPath,
    std::string posixPlan9Root)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_qemuExeOverride = std::move(qemuExePath);
    m_qemuFirmwareDirOverride = std::move(qemuFirmwareDir);
    m_portableInitrdOverride = std::move(portableInitrdPath);
    m_posixPlan9Root = std::move(posixPlan9Root);
}

Result<NativeSocket> WslGuestSession::ConnectHvSocket(uint32_t guestPort, uint32_t timeoutMs)
{
    return MakeSocketConnector(timeoutMs)(guestPort);
}

GuestSocketConnector WslGuestSession::MakeSocketConnector(uint32_t timeoutMs) const
{
    // Detached relay and interop workers can outlive the session. Hold the VM only during a connect.
    return [backend = std::weak_ptr{m_vm}, timeoutMs](uint32_t port) {
        const auto vm = backend.lock();
        if (!vm || !vm->IsRunning())
        {
            return Result<NativeSocket>::Fail(ErrorCode::NotRunning, "Portable VM is not running");
        }
        return vm->ConnectHvSocket(port, timeoutMs);
    };
}

Result<void> WslGuestSession::SendGnsTransactionLocked(std::span<const uint8_t> requestBytes, std::string_view opName)
{
    std::vector<uint8_t> replyBuf;
    auto txRes = m_gnsChannel.Transaction(requestBytes, replyBuf, kDefaultChannelTimeoutMs);
    if (!txRes.Ok())
    {
        return Result<void>::Fail(
            ErrorCode::NetworkFailed,
            "GNS transaction '" + std::string(opName) + "' failed: " + txRes.Error().message,
            txRes.Error().osError);
    }

    proto::MessageReader reader(replyBuf);
    const auto* gnsResult = reader.As<proto::LX_GNS_RESULT>();
    if (gnsResult == nullptr || gnsResult->Header.MessageType != proto::LxGnsMessageResult)
    {
        return Result<void>::Fail(
            ErrorCode::ProtocolError,
            "Unexpected GNS response type for '" + std::string(opName) + "'");
    }
    if (gnsResult->Result != 0)
    {
        std::string detail;
        if (auto tail = reader.ReadTailString(offsetof(proto::LX_GNS_RESULT, Buffer)); tail && !tail->empty())
        {
            detail = " (" + std::string(*tail) + ")";
        }
        return Result<void>::Fail(
            ErrorCode::NetworkFailed,
            "GNS '" + std::string(opName) + "' returned error " + std::to_string(gnsResult->Result) + detail);
    }
    return Result<void>::Success();
}

bool WslGuestSession::ConfigureGnsNatLocked(bool isQemuBackend)
{
    NetworkConfig net = m_vm->GetNetworkConfig();
    auto notify = [&](std::string_view json, std::string_view operation) {
        proto::MessageWriter<proto::LX_GNS_NOTIFICATION> writer;
        writer->AdapterId = !net.interfaceGuid.IsZero() ? net.interfaceGuid : net.endpointId;
        writer.WriteString(json);
        return SendGnsTransactionLocked(writer.Span(), operation);
    };

    if (isQemuBackend)
    {
        // portable_init has already configured the SLIRP interface and route.
        // A failed DNS update must not disable its working NAT connection.
        if (m_config.networkingMode != PortableNetworkingMode::Nat)
        {
            return false;
        }
        if (net.dnsServers.empty())
        {
            net.dnsServers = CollectHostDnsServersFallback();
        }
        if (std::find(net.dnsServers.begin(), net.dnsServers.end(), "10.0.2.3") == net.dnsServers.end())
        {
            net.dnsServers.push_back("10.0.2.3");
        }
        (void)notify(BuildGnsDnsUpdateJson(net), "DnsUpdate");
        return true;
    }

    // HCS needs the full GNS handshake. Fall back to offline boot on any failure.
    if (net.mode != PortableNetworkingMode::Nat || net.ipAddress.empty())
    {
        return false;
    }
    proto::MessageWriter<proto::LX_GNS_INTERFACE_CONFIGURATION> iface;
    iface.WriteString(BuildGnsInterfaceConfigJson(net));
    if (!SendGnsTransactionLocked(iface.Span(), "InterfaceConfiguration").Ok())
    {
        return false;
    }
    if (!net.gatewayAddress.empty() && !notify(BuildGnsDefaultRouteJson(net), "DefaultRoute").Ok())
    {
        return false;
    }
    return notify(BuildGnsDnsUpdateJson(net), "DnsUpdate").Ok();
}

Result<void> WslGuestSession::EnsureVmStarted()
{
    std::lock_guard lifecycle(m_lifecycleMutex);
    if (m_vm == nullptr)
    {
        return Result<void>::Fail(ErrorCode::InternalError, "IPortableVm backend is null");
    }
    if (m_vmStarted)
    {
        if (m_vm->IsRunning())
        {
            return Result<void>::Success();
        }
        // An unexpected VM exit leaves its worker threads and channels to be reaped.
        if (auto stopped = StopVmLocked(/*force=*/true); !stopped)
        {
            return stopped;
        }
    }

    std::unique_lock lock(m_mutex);
    const bool isQemuBackend = m_vm->BackendName().starts_with("qemu");

    std::error_code ec;
    const std::filesystem::path kernelPath =
        m_config.kernel.has_value() ? *m_config.kernel : m_paths.ResolveKernel().path;

    // Partial overrides still need discovery against this session's sidecar paths.
    std::string qemuExe;
    std::string qemuFwDir;
    std::string portableInitrd;
    if (isQemuBackend && (m_qemuExeOverride.empty() || m_portableInitrdOverride.empty()))
    {
        if (!vm::HasQemuRuntime(m_paths, qemuExe, qemuFwDir, portableInitrd) && m_portableInitrdOverride.empty())
        {
            if (const auto fallback = m_paths.ResolvePortableInitrd(); fallback.exists)
            {
                portableInitrd = utf8::FromPath(fallback.path);
            }
        }
    }

    const auto& selectedInitrd = m_portableInitrdOverride.empty() ? portableInitrd : m_portableInitrdOverride;
    const std::filesystem::path initrdPath =
        isQemuBackend ? std::filesystem::path(selectedInitrd) : m_paths.ResolveInitrd().path;

    if (!std::filesystem::is_regular_file(kernelPath, ec))
    {
        return Result<void>::Fail(
            ErrorCode::NotFound,
            "Linux kernel image not found at '" + utf8::FromPath(kernelPath) + "'");
    }
    if (!std::filesystem::is_regular_file(initrdPath, ec))
    {
        return Result<void>::Fail(
            ErrorCode::NotFound,
            "Linux initrd image not found at '" + utf8::FromPath(initrdPath) + "'");
    }

    VmConfig vmCfg = VmConfig::FromPortableConfig(m_config, m_paths, kernelPath, initrdPath);
    if (isQemuBackend)
    {
        vmCfg.qemuExePath = m_qemuExeOverride.empty() ? std::move(qemuExe) : m_qemuExeOverride;
        vmCfg.qemuFirmwareDir = m_qemuFirmwareDirOverride.empty() ? std::move(qemuFwDir) : m_qemuFirmwareDirOverride;
        vmCfg.portableInitrdPath = utf8::FromPath(initrdPath);
        vmCfg.posixPlan9Root = m_posixPlan9Root;
    }
    const uint32_t bootTimeout = vmCfg.bootTimeoutMs;

    auto startRes = m_vm->Start(vmCfg);
    if (!startRes.Ok())
    {
        return startRes;
    }

    auto failBoot = [&](ErrorCode code, std::string message, uint32_t osError = 0) {
        lock.unlock();
        (void)StopVmLocked(/*force=*/true);
        return Result<void>::Fail(code, std::move(message), osError);
    };

    auto acceptChannel = [&](Channel& channel, const char* name, const char* description) {
        auto socket = m_vm->AcceptHvSocket(proto::kUtilityVmInitPort, bootTimeout);
        if (!socket.Ok())
        {
            return failBoot(
                ErrorCode::VmBootFailed,
                "Failed waiting for " + std::string(description) + " on port 50000: " + socket.Error().message,
                socket.Error().osError);
        }
        channel = Channel(socket.Value(), name);
        return Result<void>::Success();
    };

    // Both connections must be accepted before reading GuestCapabilities (PROTOCOL_SPEC.md §3.1).
    if (auto result = acceptChannel(m_miniInitChannel, "mini_init", "mini_init connection (#1)"); !result.Ok())
    {
        return result;
    }
    if (auto result = acceptChannel(m_notifyChannel, "notify", "notify connection (#2)"); !result.Ok())
    {
        return result;
    }

    // Receive LX_INIT_GUEST_CAPABILITIES (non-tx, Id=1, Step=0) on m_miniInitChannel.
    {
        std::vector<uint8_t> capsBuf;
        auto capsRes = m_miniInitChannel.ReceiveMessage(capsBuf, bootTimeout);
        if (!capsRes.Ok())
        {
            return failBoot(
                ErrorCode::VmBootFailed,
                "Failed receiving LX_INIT_GUEST_CAPABILITIES: " + capsRes.Error().message);
        }
        proto::MessageReader reader(capsBuf);
        const auto* caps = reader.As<proto::LX_INIT_GUEST_CAPABILITIES>();
        if (caps == nullptr || caps->Header.MessageType != proto::LxMiniInitMessageGuestCapabilities)
        {
            return failBoot(ErrorCode::ProtocolError, "Invalid LX_INIT_GUEST_CAPABILITIES message");
        }
        if (auto kver = reader.ReadTailString(offsetof(proto::LX_INIT_GUEST_CAPABILITIES, Buffer)))
        {
            m_guestKernelVersion = std::string(*kver);
        }
    }

    // Send LX_MINI_INIT_EARLY_CONFIG_MESSAGE (Tx, Id=0, Step=1, no reply).
    // Strictly enforces no-system.vhd invariants (PROTOCOL_SPEC.md Section 10).
    {
        proto::MessageWriter<proto::LX_MINI_INIT_EARLY_CONFIG_MESSAGE> early;
        early->SwapLun = proto::kInvalidDeviceId;
        early->SystemDistroDeviceType = proto::LxMiniInitMountDeviceTypeInvalid;
        early->SystemDistroDeviceId = proto::kInvalidDeviceId;
        early->MemoryReclaimMode = MapMemoryReclaim(m_config.autoMemoryReclaim);
        early->DnsTunnelingIpAddress = 0;
        early->EnableDebugShell = false;
        early->EnableDnsTunneling = false;
        early->EnableSafeMode = false;
        early->DefaultKernel = true;
        early->IsolateDistroCgroup = true;
        early->KernelModulesDeviceId = proto::kInvalidDeviceId;
        early.WriteString(early->HostnameOffset, GetHostComputerName());
        early.WriteString(early->KernelModulesListOffset, "");

        auto sendRes = m_miniInitChannel.SendTransactionOnly(early.Span(), bootTimeout);
        if (!sendRes.Ok())
        {
            return failBoot(
                ErrorCode::VmBootFailed,
                "Failed sending LX_MINI_INIT_EARLY_CONFIG_MESSAGE: " + sendRes.Error().message);
        }
    }

    // The guest connects GNS even when networkingMode == None.
    if (auto result = acceptChannel(m_gnsChannel, "gns", "GNS connection (#3)"); !result.Ok())
    {
        return result;
    }

    const bool natActive = ConfigureGnsNatLocked(isQemuBackend);

    // Send LX_MINI_INIT_CONFIG_MESSAGE (Tx, Id=1, Step=1, no reply) with 4096 bytes of entropy.
    {
        const auto entropy = GenerateBootEntropy(proto::kBootEntropySize);
        proto::MessageWriter<proto::LX_MINI_INIT_CONFIG_MESSAGE> initCfg;
        initCfg->EntropySize = static_cast<int32_t>(entropy.size());
        initCfg.WriteBytes(initCfg->EntropyOffset, entropy);
        initCfg->EnableGuiApps = false;
        initCfg->MountGpuShares = false;
        initCfg->EnableInboxGpuLibs = false;
        initCfg->NetworkingConfiguration.NetworkingMode =
            natActive ? proto::LxMiniInitNetworkingModeNat : proto::LxMiniInitNetworkingModeNone;
        initCfg->NetworkingConfiguration.PortTrackerType =
            m_config.localhostForwarding ? proto::LxMiniInitPortTrackerTypeRelay : proto::LxMiniInitPortTrackerTypeNone;
        initCfg->NetworkingConfiguration.EphemeralPortRangeStart = 0;
        initCfg->NetworkingConfiguration.EphemeralPortRangeEnd = 0;
        initCfg->NetworkingConfiguration.EnableDhcpClient = false; // Mandatory without system.vhd!
        initCfg->NetworkingConfiguration.DisableIpv6 = false;
        initCfg->NetworkingConfiguration.DhcpTimeout = 0;

        auto sendRes = m_miniInitChannel.SendTransactionOnly(initCfg.Span(), bootTimeout);
        if (!sendRes.Ok())
        {
            return failBoot(
                ErrorCode::VmBootFailed,
                "Failed sending LX_MINI_INIT_CONFIG_MESSAGE: " + sendRes.Error().message);
        }
    }

    if (m_config.localhostForwarding)
    {
        Channel localhost;
        if (auto result = acceptChannel(localhost, "localhost", "localhost relay connection (#4)"); !result.Ok())
        {
            return result;
        }

        m_localhostRelay = std::make_unique<LocalhostRelay>(std::move(localhost), MakeSocketConnector());
        m_localhostRelay->Start();
    }

    // No distro can start before the handshake succeeds.
    m_notifyThread = std::thread([this]() { NotifyLoop(); });
    m_vmStarted = true;
    return Result<void>::Success();
}

uint32_t WslGuestSession::AllocateScsiLunLocked() const
{
    for (uint32_t lun = 0; lun < 64; ++lun)
    {
        if (std::none_of(m_runningDistros.begin(), m_runningDistros.end(), [lun](const auto& entry) {
                return entry.second->info.scsiLun == lun;
            }))
        {
            return lun;
        }
    }
    return proto::kInvalidDeviceId;
}

Result<RunningDistroInfo> WslGuestSession::EnsureDistroStarted(std::string_view distroName)
{
    auto vmRes = EnsureVmStarted();
    if (!vmRes.Ok())
    {
        return Result<RunningDistroInfo>::Fail(vmRes.Error());
    }

    std::unique_lock<std::mutex> lock(m_mutex);
    if (m_distroStore == nullptr)
    {
        return Result<RunningDistroInfo>::Fail(ErrorCode::InternalError, "DistroStore is null");
    }

    const std::optional<DistroRecord> record =
        distroName.empty() ? m_distroStore->FindDefault() : m_distroStore->FindByName(distroName);
    if (!record.has_value())
    {
        return Result<RunningDistroInfo>::Fail(
            ErrorCode::NotFound,
            distroName.empty()
                ? "No default WSL Portable distribution is registered"
                : "Distribution '" + std::string(distroName) + "' is not registered");
    }

    const std::string key = ToLowerAscii(record->name);
    // Teardown releases m_mutex while waiting for ChildExit. Keep the VHD reserved until detach.
    if (!m_distroExitCv.wait_for(lock, kDistroExitTimeout, [&] {
            const auto it = m_runningDistros.find(key);
            return it == m_runningDistros.end() || !it->second->terminating;
        }))
    {
        return Result<RunningDistroInfo>::Fail(
            ErrorCode::Timeout, "Timed out waiting for '" + record->name + "' to stop");
    }
    if (!m_vmStarted)
    {
        return Result<RunningDistroInfo>::Fail(ErrorCode::NotRunning, "Portable VM is not running");
    }
    if (auto it = m_runningDistros.find(key); it != m_runningDistros.end())
    {
        if (it->second->info.isRunning)
        {
            return Result<RunningDistroInfo>::Success(it->second->info);
        }
        // Reap a spontaneous ChildExit or retry a previously failed detach.
        if (auto stopped = TerminateDistroLocked(lock, key, /*force=*/true); !stopped)
        {
            return Result<RunningDistroInfo>::Fail(stopped.Error());
        }
    }

    const std::filesystem::path vhdxPath = record->ResolveVhdxPath(m_paths.dataDir);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(vhdxPath, ec))
    {
        return Result<RunningDistroInfo>::Fail(
            ErrorCode::NotFound,
            "Distribution VHDX not found at '" + utf8::FromPath(vhdxPath) + "'");
    }

    const uint32_t lun = AllocateScsiLunLocked();
    if (lun == proto::kInvalidDeviceId)
    {
        return Result<RunningDistroInfo>::Fail(ErrorCode::InternalError, "No free SCSI LUN available (max 64)");
    }

    // Hot-attach ext4.vhdx to SCSI controller 0 at `lun`.
    auto attachRes = m_vm->AttachScsiVhdx(lun, vhdxPath, /*readOnly=*/false);
    if (!attachRes.Ok())
    {
        return Result<RunningDistroInfo>::Fail(attachRes.Error());
    }

    // Reserve the LUN until detach succeeds. Only a connected session is listed as running.
    auto state = std::make_shared<RunningDistroState>();
    state->instanceId = GenerateRandomGuid();
    auto& info = state->info;
    info.name = record->name;
    info.guid = record->guid;
    info.scsiLun = lun;
    m_runningDistros.emplace(key, state);

    // Send LX_MINI_INIT_MESSAGE (LaunchInit, Tx Step=1, no reply on miniInitChannel).
    {
        proto::MessageWriter<proto::LX_MINI_INIT_MESSAGE> launch;
        launch->MountDeviceType = proto::LxMiniInitMountDeviceTypeLun;
        launch->DeviceId = lun;
        launch.WriteString(launch->FsTypeOffset, "ext4");
        launch.WriteString(launch->MountOptionsOffset, "discard,errors=remount-ro,data=ordered");
        launch.WriteString(launch->VmIdOffset, m_vm->GetVmId().ToString(true));
        launch.WriteString(launch->DistributionNameOffset, record->name);
        launch.WriteString(launch->SharedMemoryRootOffset, "");
        launch.WriteString(launch->InstallPathOffset, utf8::FromPath(m_paths.exeDir));
        launch.WriteString(launch->UserProfileOffset, GetHostUserProfile());
        launch->Flags = proto::LxMiniInitMessageFlagNone;
        launch->ConnectPort = 0;
        launch->InstanceId = state->instanceId;

        auto sendRes = m_miniInitChannel.SendTransactionOnly(launch.Span(), kDefaultChannelTimeoutMs);
        if (!sendRes.Ok())
        {
            (void)DetachDistroDiskLocked(key, *state);
            return Result<RunningDistroInfo>::Fail(
                ErrorCode::VmBootFailed,
                "Failed sending LaunchInit for '" + record->name + "': " + sendRes.Error().message);
        }
    }

    Channel pendingInit;
    NativeSocket distroInteropSock = kInvalidSocket;
    auto failStart = [&](ErrorCode code, std::string message, uint32_t osError = 0) {
        CloseNativeSocket(distroInteropSock);
        pendingInit.Close();
        (void)TerminateDistroLocked(lock, key, /*force=*/false);
        return Result<RunningDistroInfo>::Fail(code, std::move(message), osError);
    };

    // Accept #5: distro initChannel on port 50000.
    auto accept5 = m_vm->AcceptHvSocket(proto::kUtilityVmInitPort, kDefaultChannelTimeoutMs);
    if (!accept5.Ok())
    {
        return failStart(
            ErrorCode::VmBootFailed,
            "Failed accepting distro /init connection for '" + record->name + "': " + accept5.Error().message,
            accept5.Error().osError);
    }
    pendingInit = Channel(accept5.Value(), "init-" + record->name);

    // Receive LX_MINI_INIT_CREATE_INSTANCE_RESULT (non-tx, Id=1, Step=0).
    {
        std::vector<uint8_t> resBuf;
        auto rx = pendingInit.ReceiveMessage(resBuf, kDefaultChannelTimeoutMs);
        if (!rx.Ok())
        {
            return failStart(
                ErrorCode::VmBootFailed,
                "Failed receiving CreateInstanceResult for '" + record->name + "': " + rx.Error().message);
        }
        proto::MessageReader reader(resBuf);
        const auto* instRes = reader.As<proto::LX_MINI_INIT_CREATE_INSTANCE_RESULT>();
        if (instRes == nullptr || instRes->Header.MessageType != proto::LxMiniInitMessageCreateInstanceResult)
        {
            return failStart(ErrorCode::ProtocolError, "Invalid CreateInstanceResult message");
        }
        if (instRes->Result != 0)
        {
            return failStart(
                ErrorCode::VmBootFailed,
                "Guest failed to launch distro '" + record->name + "' (step=" +
                    std::to_string(static_cast<uint32_t>(instRes->FailureStep)) +
                    ", errno=" + std::to_string(instRes->Result) + ")");
        }
    }
    state->initChannel = std::move(pendingInit);

    // Send LX_INIT_CONFIGURATION_INFORMATION (Tx, Id=0, Step=1) -> receive response (Id=0, Step=2).
    const bool isQemuBackend = m_vm->BackendName().starts_with("qemu");
    const bool enableDrvFs = m_config.drvfs && ((record->flags & proto::kDistroFlagEnableDriveMounting) != 0);
    uint32_t drivesBitmap = enableDrvFs ? EnumerateFixedDrivesBitmap() : 0;
#if !defined(_WIN32)
    if (enableDrvFs && drivesBitmap == 0 && !m_posixPlan9Root.empty())
    {
        // Expose C: (/mnt/c) backed by m_posixPlan9Root for live macOS/Linux QEMU DrvFs tests.
        drivesBitmap = (1u << 2);
    }
#endif
    // Under zero-admin QEMU, in-process Plan9Server always serves on port 50002 (NonElevated).
    const proto::LX_INIT_DRVFS_MOUNT drvfsMount =
        enableDrvFs
            ? ((!isQemuBackend && m_isElevated) ? proto::LxInitDrvfsMountElevated : proto::LxInitDrvfsMountNonElevated)
            : proto::LxInitDrvfsMountNone;

    {
        proto::MessageWriter<proto::LX_INIT_CONFIGURATION_INFORMATION> cfgMsg;
        cfgMsg.WriteString(cfgMsg->HostnameOffset, GetHostComputerName());
        cfgMsg.WriteString(cfgMsg->DomainnameOffset, GetHostDomainName());
        cfgMsg.WriteString(cfgMsg->WindowsHostsOffset, ReadWindowsHostsFile());
        cfgMsg.WriteString(cfgMsg->DistributionNameOffset, record->name);
        cfgMsg.WriteString(cfgMsg->Plan9SocketOffset, "");
        cfgMsg.WriteString(cfgMsg->TimezoneOffset, DetectHostTimezone());
        cfgMsg->DrvFsVolumesBitmap = drivesBitmap;
        cfgMsg->DrvFsDefaultOwner = record->defaultUid;
        cfgMsg->FeatureFlags = proto::LxInitFeatureDisable9pServer; // No system.vhd / VirtioFS / guest 9P server
        cfgMsg->DrvfsMount = drvfsMount;

        std::vector<uint8_t> replyBuf;
        auto txRes = state->initChannel.Transaction(cfgMsg.Span(), replyBuf, kDefaultChannelTimeoutMs);
        if (!txRes.Ok())
        {
            return failStart(
                ErrorCode::VmBootFailed,
                "Distro configuration handshake failed: " + txRes.Error().message);
        }

        proto::MessageReader reader(replyBuf);
        const auto* resp = reader.As<proto::LX_INIT_CONFIGURATION_INFORMATION_RESPONSE>();
        if (resp == nullptr || resp->Header.MessageType != proto::LxInitMessageInitializeResponse)
        {
            return failStart(ErrorCode::ProtocolError, "Invalid LX_INIT_CONFIGURATION_INFORMATION_RESPONSE");
        }
        info.defaultUid = resp->DefaultUid;
        info.interopPort = resp->InteropPort;
        info.plan9Port = resp->Plan9Port;
        info.systemdEnabled = resp->SystemdEnabled;
    }

    // CRITICAL (src/linux/init/config.cpp:970-980 & WslCoreInstance.cpp:442-466):
    // Guest distro /init synchronously blocks in UtilAcceptVsock(InteropPort, 10000ms) IMMEDIATELY
    // after sending LX_INIT_CONFIGURATION_INFORMATION_RESPONSE, before servicing LX_INIT_CREATE_SESSION.
    // Connect interopPort right now so boot never stalls for 10s!
    if (info.interopPort != proto::kUtilityVmInvalidPort)
    {
        auto interopSockRes = m_vm->ConnectHvSocket(info.interopPort, kDefaultChannelTimeoutMs);
        if (interopSockRes.Ok())
        {
            distroInteropSock = interopSockRes.Value();
            if ((record->flags & proto::kDistroFlagEnableInterop) == 0)
            {
                // Unblock guest accept immediately when interop is disabled for this distro.
                CloseNativeSocket(distroInteropSock);
            }
        }
    }

    // Create session leader: LX_INIT_CREATE_SESSION (ConsoleId=0, Tx Step=1 -> Response Step=2).
    uint32_t sessionPort = proto::kUtilityVmInvalidPort;
    {
        proto::LX_INIT_CREATE_SESSION req{};
        req.ConsoleId = proto::kNoConsole;

        std::vector<uint8_t> replyBuf;
        auto txRes = state->initChannel.TransactionStruct(req, replyBuf, kDefaultChannelTimeoutMs);
        if (!txRes.Ok())
        {
            return failStart(ErrorCode::VmBootFailed, "LX_INIT_CREATE_SESSION failed: " + txRes.Error().message);
        }

        proto::MessageReader reader(replyBuf);
        const auto* resp = reader.As<proto::LX_INIT_CREATE_SESSION_RESPONSE>();
        if (resp == nullptr || resp->Header.MessageType != proto::LxInitMessageCreateSessionResponse ||
            resp->Port == 0 || resp->Port == proto::kUtilityVmInvalidPort)
        {
            return failStart(ErrorCode::ProtocolError, "Invalid LX_INIT_CREATE_SESSION_RESPONSE");
        }
        sessionPort = resp->Port;
    }

    // Connect HvSocket to sessionPort.
    auto sessionSockRes = m_vm->ConnectHvSocket(sessionPort, kDefaultChannelTimeoutMs);
    if (!sessionSockRes.Ok())
    {
        return failStart(
            ErrorCode::VmBootFailed,
            "Failed connecting session leader HvSocket port " + std::to_string(sessionPort) + ": " +
                sessionSockRes.Error().message);
    }

    state->distroFlags = record->flags;
    state->defaultEnvironment = record->defaultEnvironment;
    state->sessionChannel = Channel(sessionSockRes.Value(), "session-" + record->name);
    info.isRunning = true;

    // Attach already-connected distro interop listener for detached Linux processes calling Windows .exes.
    if (distroInteropSock != kInvalidSocket)
    {
        state->interopHandler = std::make_unique<NtInteropHandler>();
        state->interopHandler->StartDistroListener(distroInteropSock, MakeSocketConnector());
    }

    return Result<RunningDistroInfo>::Success(info);
}

Result<LaunchedProcessPort> WslGuestSession::LaunchProcessGetPort(const LaunchOptions& options)
{
    auto distroRes = EnsureDistroStarted(options.distroName.value_or(std::string{}));
    if (!distroRes.Ok())
    {
        return Result<LaunchedProcessPort>::Fail(distroRes.Error());
    }

    std::lock_guard<std::mutex> lock(m_mutex);
    const std::string key = ToLowerAscii(distroRes.Value().name);
    auto it = m_runningDistros.find(key);
    if (it == m_runningDistros.end() || !it->second->info.isRunning)
    {
        return Result<LaunchedProcessPort>::Fail(ErrorCode::NotRunning, "Distribution is no longer running");
    }

    RunningDistroState& distro = *it->second;

    std::string linuxCwd;
    if (options.workingDirectory.has_value() && !options.workingDirectory->empty())
    {
        linuxCwd = TranslateWindowsPathToWslPath(*options.workingDirectory);
    }

    const bool interopAllowed =
        options.enableInterop && ((distro.distroFlags & proto::kDistroFlagEnableInterop) != 0);
    const bool appendNtPath =
        interopAllowed && ((distro.distroFlags & proto::kDistroFlagAppendNtPath) != 0);

    int32_t flags = proto::LxInitCreateProcessFlagsNone;
    if (options.isStdInConsole) flags |= proto::LxInitCreateProcessFlagsStdInConsole;
    if (options.isStdOutConsole) flags |= proto::LxInitCreateProcessFlagsStdOutConsole;
    if (options.isStdErrConsole) flags |= proto::LxInitCreateProcessFlagsStdErrConsole;
    if (options.elevated || m_isElevated) flags |= proto::LxInitCreateProcessFlagsElevated;
    if (interopAllowed) flags |= proto::LxInitCreateProcessFlagsInteropEnabled;
    // CRITICAL: NEVER set LxInitCreateProcessFlagAllowOOBE (0x20) in portable mode!

    const auto envList = BuildMergedLinuxEnvironment(distro.defaultEnvironment, options.extraEnvironment);

    proto::MessageWriter<proto::LX_INIT_CREATE_PROCESS_UTILITY_VM> req;
    req.WriteString(req->FilenameOffset, options.filename.value_or(std::string{}));
    req.WriteString(req->CurrentWorkingDirectoryOffset, linuxCwd);
    req.WriteStringArray(req->CommandLineOffset, options.arguments);
    req.WriteStringArray(req->EnvironmentOffset, envList);
    req.WriteStringArray(req->NtEnvironmentOffset, options.translateEnvironment ? options.ntEnvironment : std::vector<std::string>{});
    req.WriteString(req->NtPathOffset, appendNtPath ? options.ntPath : std::string{});
    req->ShellOptions = options.isLoginShell ? proto::ShellOptionsLogin : proto::ShellOptionsNone;
    req.WriteString(req->UsernameOffset, options.user.value_or(std::string{}));
    req->DefaultUid = distro.info.defaultUid;
    req->Flags = flags;
    req->Rows = options.rows > 0 ? options.rows : 30;
    req->Columns = options.columns > 0 ? options.columns : 120;

    std::vector<uint8_t> replyBuf;
    auto txRes = distro.sessionChannel.Transaction(req.Span(), replyBuf, kDefaultChannelTimeoutMs);
    if (!txRes.Ok())
    {
        return Result<LaunchedProcessPort>::Fail(
            ErrorCode::ProtocolError,
            "LX_INIT_CREATE_PROCESS_UTILITY_VM failed: " + txRes.Error().message);
    }

    proto::MessageReader reader(replyBuf);
    const auto* resp = reader.As<proto::RESULT_MESSAGE<uint32_t>>();
    if (resp == nullptr || resp->Header.MessageType != proto::LxMessageResultUint32 ||
        resp->Result == 0 || resp->Result == proto::kUtilityVmInvalidPort)
    {
        return Result<LaunchedProcessPort>::Fail(
            ErrorCode::ProtocolError, "Guest returned invalid process relay port");
    }

    const ClientTransportInfo transport = m_vm->GetClientTransportInfo();
    LaunchedProcessPort out{};
    out.vmId = m_vm->GetVmId();
    out.instanceId = distro.instanceId;
    out.processPort = resp->Result;
    out.distroName = distro.info.name;
    out.transportMode = transport.mode;
    out.bridgePort = transport.bridgePort;
    out.bridgeToken = transport.bridgeToken;
    return Result<LaunchedProcessPort>::Success(std::move(out));
}

Result<ProcessChannels> WslGuestSession::LaunchProcess(const LaunchOptions& options)
{
    auto portRes = LaunchProcessGetPort(options);
    if (!portRes.Ok())
    {
        return Result<ProcessChannels>::Fail(portRes.Error());
    }

    const auto& process = portRes.Value();
    size_t failedSocket = 0;
    auto channels = ConnectProcessChannels(process.instanceId, process.processPort, MakeSocketConnector(), failedSocket);
    if (!channels.Ok())
    {
        return Result<ProcessChannels>::Fail(
            ErrorCode::IoError,
            "Failed connecting process HvSocket [" + std::to_string(failedSocket) + "] to port " +
                std::to_string(process.processPort) + ": " + channels.Error().message);
    }
    return channels;
}

Result<void> WslGuestSession::TerminateDistro(std::string_view distroName, bool force)
{
    std::unique_lock<std::mutex> lock(m_mutex);
    return TerminateDistroLocked(lock, ToLowerAscii(distroName), force);
}

Result<void> WslGuestSession::TerminateDistroLocked(std::unique_lock<std::mutex>& lock, const std::string& key, bool force)
{
    auto it = m_runningDistros.find(key);
    if (it == m_runningDistros.end())
    {
        return Result<void>::Success();
    }

    const auto distro = it->second;
    auto removed = [&] {
        const auto current = m_runningDistros.find(key);
        return current == m_runningDistros.end() || current->second != distro;
    };
    if (distro->terminating)
    {
        // A simultaneous forced shutdown can leave the disk to the VM backend.
        if (force)
        {
            return Result<void>::Success();
        }
        m_distroExitCv.wait_for(lock, kDistroExitTimeout, [&] { return removed() || !distro->terminating; });
        // The owner already ejected this disk. Retry only if its host detach failed.
        return removed() || distro->terminating ? Result<void>::Success() : DetachDistroDiskLocked(key, *distro);
    }

    distro->terminating = true;

    // Only a confirmed, live /init can terminate and send a ChildExit notification.
    const bool hasChild = !distro->exitedNotified && distro->initChannel.IsOpen();
    if (hasChild)
    {
        proto::LX_INIT_TERMINATE_INSTANCE term{};
        term.Force = force;
        std::vector<uint8_t> reply;
        (void)distro->initChannel.TransactionStruct(term, reply, 5000);
    }

    if (distro->interopHandler)
    {
        distro->interopHandler->StopDistroListener();
    }
    distro->sessionChannel.Close();
    distro->initChannel.Close();
    distro->info.isRunning = false;

    if (hasChild && !force)
    {
        m_distroExitCv.wait_for(lock, kDistroExitTimeout, [&] { return distro->exitedNotified || removed(); });
        if (removed())
        {
            return Result<void>::Success(); // A simultaneous VM shutdown removed the instance.
        }
    }

    // Eject the guest device before detaching the host disk.
    if (m_miniInitChannel.IsOpen())
    {
        proto::EJECT_VHD_MESSAGE eject{};
        eject.Lun = distro->info.scsiLun;
        std::vector<uint8_t> ejectReply;
        (void)m_miniInitChannel.TransactionStruct(eject, ejectReply, 5000);
    }

    return DetachDistroDiskLocked(key, *distro);
}

Result<void> WslGuestSession::DetachDistroDiskLocked(const std::string& key, RunningDistroState& distro)
{
    auto result = m_vm->IsRunning() ? m_vm->DetachScsiVhdx(distro.info.scsiLun) : Result<void>::Success();
    if (result)
    {
        m_runningDistros.erase(key);
    }
    else
    {
        // The backend still owns this slot. Keep it reserved, but allow a retry.
        distro.terminating = false;
    }
    m_distroExitCv.notify_all();
    return result;
}

Result<void> WslGuestSession::ShutdownVm(bool force)
{
    std::lock_guard lifecycle(m_lifecycleMutex);
    if (!m_vm || (!m_vmStarted && !m_vm->IsRunning()))
    {
        return Result<void>::Success();
    }
    return StopVmLocked(force);
}

Result<void> WslGuestSession::StopVmLocked(bool force)
{
    std::unique_lock lock(m_mutex);
    m_vmStarted = false;
    if (m_vm->IsRunning())
    {
        // Termination can release the lock, so only keep a snapshot of the keys.
        std::vector<std::string> keys;
        keys.reserve(m_runningDistros.size());
        for (const auto& [key, state] : m_runningDistros)
        {
            keys.push_back(key);
        }
        for (const auto& key : keys)
        {
            (void)TerminateDistroLocked(lock, key, force);
        }
    }

    m_runningDistros.clear();
    m_distroExitCv.notify_all();
    lock.unlock();

    // The lifecycle lock keeps new boots out while workers exit without m_mutex.
    m_localhostRelay.reset();
    m_gnsChannel.Close();
    m_miniInitChannel.Close(); // Triggers mini_init's sync() and power-off.
    m_notifyChannel.Close();
    if (m_notifyThread.joinable())
    {
        m_notifyThread.join();
    }
    return m_vm->Shutdown(force);
}

std::vector<RunningDistroInfo> WslGuestSession::ListRunningDistros() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<RunningDistroInfo> out;
    out.reserve(m_runningDistros.size());
    for (const auto& [key, state] : m_runningDistros)
    {
        if (state->info.isRunning)
        {
            out.push_back(state->info);
        }
    }
    return out;
}

void WslGuestSession::NotifyLoop()
{
    std::vector<uint8_t> buf;
    for (;;)
    {
        // m_notifyChannel sends raw LX_MINI_INIT_CHILD_EXIT_MESSAGE (Id=0, Step=0).
        auto rx = m_notifyChannel.ReceiveRawOrClosed(buf, kInfiniteTimeout);
        if (!rx.Ok() || !rx.Value())
        {
            break;
        }
        proto::MessageReader reader(buf);
        const auto* exitMsg = reader.As<proto::LX_MINI_INIT_CHILD_EXIT_MESSAGE>();
        if (exitMsg == nullptr || exitMsg->Header.MessageType != proto::LxMiniInitMessageChildExit)
        {
            continue;
        }

        std::lock_guard<std::mutex> lock(m_mutex);
        for (auto& [key, state] : m_runningDistros)
        {
            if (state->instanceId == exitMsg->InstanceId)
            {
                state->exitedNotified = true;
                state->info.isRunning = false;
                m_distroExitCv.notify_all();
                break;
            }
        }
    }
}

} // namespace wsl::portable::session
