// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "Channel.h"
#include "LocalhostRelay.h"
#include "NtInterop.h"
#include "../common/DistroStore.h"
#include "../common/Interfaces.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"
#include "../common/WslProtocolTypes.h"

#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace wsl::portable::session {

struct LaunchedProcessPort
{
    proto::Guid vmId{};
    proto::Guid instanceId{};
    uint32_t processPort = proto::kUtilityVmInvalidPort;
    std::string distroName;
    std::string transportMode = "hvsocket"; // "hvsocket" or "tcp-bridge"
    uint16_t bridgePort = 0;
    uint64_t bridgeToken = 0;
};

// Pure cross-platform helpers (host-testable).
std::string TranslateWindowsPathToWslPath(std::string_view path);
std::string BuildGnsInterfaceConfigJson(const NetworkConfig& net);
std::string BuildGnsDefaultRouteJson(const NetworkConfig& net);
std::string BuildGnsDnsUpdateJson(const NetworkConfig& net);
std::vector<std::string> BuildMergedLinuxEnvironment(
    const std::vector<std::string>& distroDefaultEnv,
    const std::vector<std::string>& extraEnv);

// Implements ISessionHost by driving IPortableVm through the exact WSL2 port 50000
// mini_init -> notify -> GNS -> InitialConfig -> localhost -> distro /init handshake.
class WslGuestSession final : public ISessionHost
{
public:
    WslGuestSession(
        std::unique_ptr<IPortableVm> vm,
        PortablePaths paths,
        PortableConfig config,
        DistroStore* distroStore,
        bool isElevated);

    ~WslGuestSession() override;

    WslGuestSession(const WslGuestSession&) = delete;
    WslGuestSession& operator=(const WslGuestSession&) = delete;

    Result<void> EnsureVmStarted() override;
    Result<RunningDistroInfo> EnsureDistroStarted(std::string_view distroName = {}) override;
    Result<ProcessChannels> LaunchProcess(const LaunchOptions& options) override;
    Result<void> TerminateDistro(std::string_view distroName, bool force = false) override;
    Result<void> ShutdownVm(bool force = false) override;
    std::vector<RunningDistroInfo> ListRunningDistros() const override;

    // Launches a process inside the guest and returns the ephemeral HvSocket process port
    // without connecting the 5 process sockets yet (used by SessionMux for secondary terminals).
    Result<LaunchedProcessPort> LaunchProcessGetPort(const LaunchOptions& options);

    // Connects outbound to an ephemeral guest HvSocket port on the active VM.
    Result<NativeSocket> ConnectHvSocket(uint32_t guestPort, uint32_t timeoutMs = kDefaultChannelTimeoutMs);
    GuestSocketConnector MakeSocketConnector(uint32_t timeoutMs = kDefaultChannelTimeoutMs) const;

    proto::Guid GetVmId() const noexcept;
    std::string GuestKernelVersion() const;
    std::string GetBackendName() const;
    ClientTransportInfo GetClientTransportInfo() const;

    // Optional overrides for zero-admin QEMU runtime paths (e.g. custom paths or macOS live E2E tests).
    void SetQemuRuntimeOverrides(
        std::string qemuExePath,
        std::string qemuFirmwareDir,
        std::string portableInitrdPath,
        std::string posixPlan9Root = {});

private:
    struct RunningDistroState
    {
        RunningDistroInfo info{};
        proto::Guid instanceId{};
        uint32_t distroFlags = proto::kDistroFlagsDefaultWsl2;
        std::vector<std::string> defaultEnvironment;
        Channel initChannel;
        Channel sessionChannel;
        std::unique_ptr<NtInteropHandler> interopHandler;
        bool exitedNotified = false;
        bool terminating = false;
    };

    bool ConfigureGnsNatLocked(bool isQemuBackend);
    Result<void> SendGnsTransactionLocked(std::span<const uint8_t> requestBytes, std::string_view opName);
    uint32_t AllocateScsiLunLocked() const;
    Result<void> TerminateDistroLocked(std::unique_lock<std::mutex>& lock, const std::string& key, bool force);
    Result<void> DetachDistroDiskLocked(const std::string& key, RunningDistroState& distro);
    Result<void> StopVmLocked(bool force);
    void NotifyLoop();

    std::shared_ptr<IPortableVm> m_vm;
    PortablePaths m_paths;
    PortableConfig m_config;
    DistroStore* m_distroStore = nullptr;
    bool m_isElevated = false;

    // Serialize boot and teardown even while m_mutex is released for ChildExit or a thread join.
    std::mutex m_lifecycleMutex;
    mutable std::mutex m_mutex;
    std::condition_variable m_distroExitCv;
    bool m_vmStarted = false;
    std::string m_guestKernelVersion;

    Channel m_miniInitChannel;
    Channel m_gnsChannel;
    Channel m_notifyChannel;
    std::thread m_notifyThread;
    std::unique_ptr<LocalhostRelay> m_localhostRelay;

    // Keyed by lowercase distro name.
    std::unordered_map<std::string, std::shared_ptr<RunningDistroState>> m_runningDistros;

    std::string m_qemuExeOverride;
    std::string m_qemuFirmwareDirOverride;
    std::string m_portableInitrdOverride;
    std::string m_posixPlan9Root;
};

} // namespace wsl::portable::session
