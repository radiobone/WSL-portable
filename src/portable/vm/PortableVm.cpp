// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "PortableVm.h"

#include "../common/DistroStore.h"
#include "../common/Utf8.h"
#include "HvSocket.h"
#include "HcsApi.h"
#include "HcsSchema.h"
#include "NatNetworking.h"

#include <atomic>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

namespace wsl::portable::vm {

#if defined(_WIN32)

namespace {

struct SharedEvent
{
    HANDLE handle = nullptr;
    explicit SharedEvent(HANDLE h) noexcept : handle(h)
    {
    }
    ~SharedEvent()
    {
        if (handle)
        {
            CloseHandle(handle);
        }
    }
    void Signal() noexcept
    {
        if (handle)
        {
            SetEvent(handle);
        }
    }
};

struct HcsOpGuard
{
    HcsOperationHandle handle = GetHcsApi().HcsCreateOperation(nullptr, nullptr);
    HcsOpGuard() = default;
    HcsOpGuard(const HcsOpGuard&) = delete;
    HcsOpGuard& operator=(const HcsOpGuard&) = delete;
    ~HcsOpGuard()
    {
        if (handle)
        {
            const auto& api = GetHcsApi();
            if (api.HcsCloseOperation)
            {
                api.HcsCloseOperation(handle);
            }
        }
    }
};

Result<std::string> WaitHcsOp(HcsOperationHandle op, DWORD timeoutMs, std::string_view opName)
{
    const auto& api = GetHcsApi();
    CoTaskWstr resultDoc;
    const HRESULT hr = api.HcsWaitForOperationResult(op, timeoutMs, &resultDoc.ptr);
    const std::string doc = utf8::FromWide(resultDoc.ptr);
    if (FAILED(hr))
    {
        ErrorCode code = ErrorCode::VmBootFailed;
        const uint32_t uhr = static_cast<uint32_t>(hr);
        if (uhr == static_cast<uint32_t>(E_ACCESSDENIED))
        {
            code = ErrorCode::AccessDenied;
        }
        else if (uhr == kHcsEHyperVNotInstalled)
        {
            code = ErrorCode::FeatureUnavailable;
        }
        else if (uhr == static_cast<uint32_t>(HRESULT_FROM_WIN32(ERROR_TIMEOUT)))
        {
            code = ErrorCode::Timeout;
        }
        return Result<std::string>::Fail(
            code,
            std::string(opName) + " failed: " + FormatHResult(hr) + (doc.empty() ? "" : (" - " + doc)),
            uhr);
    }
    return Result<std::string>::Success(doc);
}

class HcsPortableVm final : public IPortableVm
{
public:
    HcsPortableVm() = default;
    ~HcsPortableVm() override
    {
        Shutdown(true);
    }

    Result<void> Start(const VmConfig& config) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_running.load())
        {
            return Result<void>::Fail(ErrorCode::AlreadyExists, "Portable VM is already running");
        }

        const auto& api = GetHcsApi();
        if (!api.HasComputeCore())
        {
            return Result<void>::Fail(
                ErrorCode::FeatureUnavailable,
                "Host Compute Service (computecore.dll) is unavailable. Enable 'Virtual Machine Platform'.");
        }

        if (!IsCurrentProcessElevated())
        {
            return Result<void>::Fail(
                ErrorCode::ElevationRequired,
                "Administrator privileges (UAC elevation) are required to create a WSL2 HCS VM.");
        }

        // Normalize paths to absolute before passing to vmcompute.exe (whose CWD is System32).
        VmConfig absConfig = config;
        absConfig.kernelPath = detail::ToAbsolutePath(config.kernelPath);
        absConfig.initrdPath = detail::ToAbsolutePath(config.initrdPath);

        std::error_code ec;
        if (!std::filesystem::is_regular_file(absConfig.kernelPath, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound,
                "Kernel image not found: " + utf8::FromPathStrict(absConfig.kernelPath));
        }
        if (!std::filesystem::is_regular_file(absConfig.initrdPath, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound,
                "Initrd image not found: " + utf8::FromPathStrict(absConfig.initrdPath));
        }

        if (auto wsa = EnsureWinsockInitialized(); !wsa)
        {
            return wsa;
        }

        HANDLE rawEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!rawEv)
        {
            return Result<void>::Fail(
                ErrorCode::InternalError,
                "CreateEventW failed for VM lifecycle event",
                static_cast<uint32_t>(GetLastError()));
        }
        {
            std::lock_guard<std::mutex> evLock(m_eventMutex);
            m_exitEvent = std::make_shared<SharedEvent>(rawEv);
        }

        m_vmExited.store(false);
        m_runtimeId = GenerateRandomGuid();
        m_vmIdWide = utf8::ToWide(m_runtimeId.ToString(false));
        m_networkConfig = NetworkConfig{};

        auto rollback = [&]() {
            CleanupLocked(true);
        };

        // 1. Grant VM worker process read access to kernel and initrd (best-effort; files may already inherit).
        GrantAccessTrackedLocked(absConfig.kernelPath, /*required=*/false);
        GrantAccessTrackedLocked(absConfig.initrdPath, /*required=*/false);

        // 2. Initialize HNS NAT networking if requested (gracefully degrade to None on failure).
        if (absConfig.networkingMode == PortableNetworkingMode::Nat)
        {
            auto natRes = m_nat.Initialize();
            if (natRes.Ok())
            {
                m_networkConfig = natRes.Value();
            }
        }

        // 3. Build HCS CreateComputeSystem JSON and create the VM.
        HcsCreateVmOptions createOpts{};
        createOpts.config = absConfig;
        createOpts.windowsBuild = QueryWindowsBuildNumber();
        createOpts.userSid = QueryCurrentUserSid();

        const std::wstring createJson = utf8::ToWide(BuildCreateComputeSystemJson(createOpts));
        {
            HcsOpGuard op;
            if (!op.handle)
            {
                rollback();
                return Result<void>::Fail(ErrorCode::InternalError, "HcsCreateOperation failed");
            }

            const HRESULT hr = api.HcsCreateComputeSystem(
                m_vmIdWide.c_str(),
                createJson.c_str(),
                op.handle,
                nullptr,
                &m_system);
            if (FAILED(hr) || !m_system)
            {
                rollback();
                return Result<void>::Fail(
                    static_cast<uint32_t>(hr) == kHcsEHyperVNotInstalled ? ErrorCode::FeatureUnavailable
                                                                         : ErrorCode::VmBootFailed,
                    "HcsCreateComputeSystem failed: " + FormatHResult(hr),
                    static_cast<uint32_t>(hr));
            }

            auto waitRes = WaitHcsOp(op.handle, config.bootTimeoutMs, "HcsCreateComputeSystem");
            if (!waitRes)
            {
                rollback();
                return Result<void>::Fail(waitRes.Error());
            }
        }

        // 4. Register HCS lifecycle callback for exit/crash detection.
        if (api.HcsSetComputeSystemCallback)
        {
            api.HcsSetComputeSystemCallback(m_system, 0, this, &HcsPortableVm::OnHcsEvent);
        }

        // 5. Query exact HCS RuntimeId for AF_HYPERV SOCKADDR_HV.VmId.
        {
            HcsOpGuard op;
            if (op.handle && SUCCEEDED(api.HcsGetComputeSystemProperties(m_system, op.handle, nullptr)))
            {
                auto propsRes = WaitHcsOp(op.handle, 10000, "HcsGetComputeSystemProperties");
                if (propsRes)
                {
                    if (auto parsedId = ParseHcsRuntimeId(propsRes.Value()))
                    {
                        m_runtimeId = *parsedId;
                    }
                }
            }
        }

        // 6. CRITICAL: Bind & listen on AF_HYPERV port 50000 BEFORE HcsStartComputeSystem
        //    so mini_init never races trying to connect on boot (PROTOCOL_SPEC.md §3.1).
        {
            auto initListener = std::make_shared<HvSocketListener>();
            if (auto listenRes = initListener->Listen(m_runtimeId, proto::kUtilityVmInitPort); !listenRes)
            {
                rollback();
                return listenRes;
            }
            m_listeners.emplace(proto::kUtilityVmInitPort, std::move(initListener));
        }

        // 7. Start the utility VM.
        {
            HcsOpGuard op;
            if (!op.handle)
            {
                rollback();
                return Result<void>::Fail(ErrorCode::InternalError, "HcsCreateOperation failed for Start");
            }
            const HRESULT hr = api.HcsStartComputeSystem(m_system, op.handle, nullptr);
            if (FAILED(hr))
            {
                rollback();
                return Result<void>::Fail(
                    ErrorCode::VmBootFailed,
                    "HcsStartComputeSystem failed: " + FormatHResult(hr),
                    static_cast<uint32_t>(hr));
            }
            auto waitRes = WaitHcsOp(op.handle, config.bootTimeoutMs, "HcsStartComputeSystem");
            if (!waitRes)
            {
                rollback();
                return Result<void>::Fail(waitRes.Error());
            }
        }

        // 8. Hot-attach the HNS NAT vNIC to the running VM (matches NatNetworking.cpp:458-466).
        if (m_nat.IsActive() && !m_networkConfig.endpointId.IsZero())
        {
            auto nicRes = AttachNetworkAdapterLocked(m_networkConfig.endpointId, m_networkConfig.macAddress);
            if (!nicRes)
            {
                // Degrade gracefully to offline networking instead of aborting VM boot.
                m_nat.Teardown();
                m_networkConfig = NetworkConfig{};
            }
        }

        // 9. Register HCS built-in Plan9 DrvFs shares (zero COM, PROTOCOL_SPEC.md §7.2).
        //    Use distinct share Names per port while keeping AccessName="drvfs" on both.
        if (absConfig.drvfs)
        {
            AddPlan9DrvFsShareLocked(proto::kUtilityVmPlan9DrvFsPort, "drvfs");
            AddPlan9DrvFsShareLocked(proto::kUtilityVmPlan9DrvFsAdminPort, "drvfs-admin");
        }

        m_running.store(true);
        return Result<void>::Success();
    }

    bool IsRunning() const noexcept override
    {
        return m_running.load();
    }

    proto::Guid GetVmId() const noexcept override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_runtimeId;
    }

    NetworkConfig GetNetworkConfig() const override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_networkConfig;
    }

    Result<void> StartHvSocketListener(uint32_t hostPort) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_system)
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "VM is not running");
        }
        if (m_listeners.find(hostPort) != m_listeners.end())
        {
            return Result<void>::Success();
        }
        auto listener = std::make_shared<HvSocketListener>();
        auto res = listener->Listen(m_runtimeId, hostPort);
        if (!res)
        {
            return res;
        }
        m_listeners.emplace(hostPort, std::move(listener));
        return Result<void>::Success();
    }

    Result<NativeSocket> AcceptHvSocket(uint32_t hostPort, uint32_t timeoutMs) override
    {
        std::shared_ptr<HvSocketListener> listener;
        std::shared_ptr<SharedEvent> exitEv;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            auto it = m_listeners.find(hostPort);
            if (it == m_listeners.end())
            {
                return Result<NativeSocket>::Fail(
                    ErrorCode::NotFound,
                    "No HvSocket listener bound on host port " + std::to_string(hostPort));
            }
            listener = it->second;
            exitEv = m_exitEvent;
        }
        // Accept outside m_mutex while holding shared ownership of listener + exit event.
        return listener->Accept(timeoutMs, exitEv ? exitEv->handle : nullptr);
    }

    Result<NativeSocket> ConnectHvSocket(uint32_t guestPort, uint32_t timeoutMs) override
    {
        proto::Guid vmId{};
        std::shared_ptr<SharedEvent> exitEv;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (!m_running.load())
            {
                return Result<NativeSocket>::Fail(ErrorCode::NotRunning, "VM is not running");
            }
            vmId = m_runtimeId;
            exitEv = m_exitEvent;
        }
        return HvSocketConnect(vmId, guestPort, timeoutMs, exitEv ? exitEv->handle : nullptr);
    }

    Result<void> AttachScsiVhdx(uint32_t lun, const std::filesystem::path& vhdxPath, bool readOnly) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_running.load() || !m_system)
        {
            return Result<void>::Fail(ErrorCode::NotRunning, "VM is not running");
        }
        if (lun >= 64u)
        {
            return Result<void>::Fail(ErrorCode::InvalidArgument, "SCSI LUN out of range (0..63)");
        }

        const std::filesystem::path absVhdx = detail::ToAbsolutePath(vhdxPath);
        std::error_code ec;
        if (!std::filesystem::is_regular_file(absVhdx, ec))
        {
            return Result<void>::Fail(
                ErrorCode::NotFound,
                "VHDX file not found: " + utf8::FromPathStrict(absVhdx));
        }

        // Matches hcs.cpp:160-192: grant VM SID access up front for RW mounts, retry on E_ACCESSDENIED for RO.
        if (!readOnly)
        {
            auto grantRes = GrantAccessTrackedLocked(absVhdx, /*required=*/true);
            if (!grantRes)
            {
                return grantRes;
            }
        }

        const std::string utf8Path = utf8::FromPathStrict(absVhdx);
        const std::wstring attachJson = utf8::ToWide(BuildScsiAttachJson(lun, utf8Path, readOnly));
        auto modRes = ModifyComputeSystemLocked(attachJson, nullptr, "AttachScsiVhdx");
        if (!modRes && readOnly && modRes.Error().code == ErrorCode::AccessDenied)
        {
            if (auto grantRes = GrantAccessTrackedLocked(absVhdx, /*required=*/true); !grantRes)
            {
                return grantRes;
            }
            modRes = ModifyComputeSystemLocked(attachJson, nullptr, "AttachScsiVhdx");
        }
        if (!modRes)
        {
            return modRes;
        }

        m_attachedDisks[lun] = absVhdx;
        return Result<void>::Success();
    }

    Result<void> DetachScsiVhdx(uint32_t lun) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_system)
        {
            return Result<void>::Success();
        }

        const std::wstring detachJson = utf8::ToWide(BuildScsiDetachJson(lun));
        auto res = ModifyComputeSystemLocked(detachJson, nullptr, "DetachScsiVhdx");

        auto it = m_attachedDisks.find(lun);
        if (it != m_attachedDisks.end())
        {
            RevokeAccessLocked(it->second);
            m_grantedFiles.erase(it->second);
            m_attachedDisks.erase(it);
        }
        return res;
    }

    Result<void> Shutdown(bool force) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        CleanupLocked(force);
        return Result<void>::Success();
    }

private:
    static void CALLBACK OnHcsEvent(HcsEvent* event, void* context)
    {
        auto* self = static_cast<HcsPortableVm*>(context);
        if (!self || !event)
        {
            return;
        }
        if (event->Type == kHcsEventSystemExited || event->Type == kHcsEventServiceDisconnect)
        {
            self->m_vmExited.store(true);
            self->m_running.store(false);
            std::shared_ptr<SharedEvent> ev;
            {
                std::lock_guard<std::mutex> lock(self->m_eventMutex);
                ev = self->m_exitEvent;
            }
            if (ev)
            {
                ev->Signal();
            }
        }
    }

    Result<void> ModifyComputeSystemLocked(const std::wstring& json, HANDLE identity, std::string_view opName)
    {
        const auto& api = GetHcsApi();
        HcsOpGuard op;
        if (!op.handle)
        {
            return Result<void>::Fail(ErrorCode::InternalError, "HcsCreateOperation failed");
        }
        const HRESULT hr = api.HcsModifyComputeSystem(m_system, op.handle, json.c_str(), identity);
        if (FAILED(hr))
        {
            return Result<void>::Fail(
                static_cast<uint32_t>(hr) == static_cast<uint32_t>(E_ACCESSDENIED) ? ErrorCode::AccessDenied
                                                                                   : ErrorCode::VmBootFailed,
                std::string(opName) + " failed: " + FormatHResult(hr),
                static_cast<uint32_t>(hr));
        }
        auto waitRes = WaitHcsOp(op.handle, 30000, opName);
        if (!waitRes)
        {
            return Result<void>::Fail(waitRes.Error());
        }
        return Result<void>::Success();
    }

    Result<void> AttachNetworkAdapterLocked(const proto::Guid& endpointId, std::string_view macAddress)
    {
        const std::wstring json = utf8::ToWide(BuildNetworkAdapterAddJson(endpointId, macAddress));
        for (int attempt = 1; ; ++attempt)
        {
            auto res = ModifyComputeSystemLocked(json, nullptr, "AttachNetworkAdapter");
            if (res || res.Error().osError == kHcnEEndpointAlreadyAttached)
            {
                return Result<void>::Success();
            }
            if (attempt == 5)
            {
                return res;
            }
            Sleep(150);
        }
    }

    void AddPlan9DrvFsShareLocked(uint32_t port, std::string_view shareName)
    {
        // Pass current user's token + UseShareRootIdentity (0x70) FIRST (matching hcs.cpp:107-110)
        // so HCS serves C:\Users\<user> under the user's identity rather than NT VIRTUAL MACHINE\<VmId>.
        HANDLE token = nullptr;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, &token))
        {
            const std::wstring jsonWithToken = utf8::ToWide(
                BuildPlan9ShareAddJson(port, /*useShareRootIdentity=*/true, shareName, proto::kDrvFsShareName));
            auto res = ModifyComputeSystemLocked(jsonWithToken, token, "AddPlan9ShareWithToken");
            CloseHandle(token);
            if (res)
            {
                return;
            }
        }

        // Best-effort fallback without identity token (0x60) if the host rejected token delegation.
        const std::wstring jsonNoToken = utf8::ToWide(
            BuildPlan9ShareAddJson(port, /*useShareRootIdentity=*/false, shareName, proto::kDrvFsShareName));
        ModifyComputeSystemLocked(jsonNoToken, nullptr, "AddPlan9Share");
    }

    Result<void> GrantAccessTrackedLocked(const std::filesystem::path& filePath, bool required)
    {
        const auto& api = GetHcsApi();
        const HRESULT hr = api.HcsGrantVmAccess(m_vmIdWide.c_str(), filePath.c_str());
        if (SUCCEEDED(hr))
        {
            m_grantedFiles.insert(filePath);
            return Result<void>::Success();
        }
        if (!required)
        {
            return Result<void>::Success();
        }
        return Result<void>::Fail(
            ErrorCode::AccessDenied,
            "HcsGrantVmAccess failed for '" + utf8::FromPathStrict(filePath) + "': " + FormatHResult(hr),
            static_cast<uint32_t>(hr));
    }

    void RevokeAccessLocked(const std::filesystem::path& filePath) noexcept
    {
        const auto& api = GetHcsApi();
        if (api.HcsRevokeVmAccess && !m_vmIdWide.empty())
        {
            api.HcsRevokeVmAccess(m_vmIdWide.c_str(), filePath.c_str());
        }
    }

    void CleanupLocked(bool force) noexcept
    {
        m_running.store(false);
        {
            std::lock_guard<std::mutex> evLock(m_eventMutex);
            if (m_exitEvent)
            {
                m_exitEvent->Signal();
            }
        }

        const auto& api = GetHcsApi();
        if (m_system)
        {
            const auto stopAndWait = [&](auto operation, DWORD timeoutMs) {
                if (!operation)
                {
                    return false;
                }
                HcsOpGuard op;
                if (!op.handle)
                {
                    return false;
                }
                HRESULT hr = operation(m_system, op.handle, nullptr);
                if (SUCCEEDED(hr))
                {
                    CoTaskWstr doc;
                    hr = api.HcsWaitForOperationResult(op.handle, timeoutMs, &doc.ptr);
                }
                return SUCCEEDED(hr) || static_cast<uint32_t>(hr) == kHcsESystemAlreadyStopped;
            };

            if (!m_vmExited.load() && (force || !stopAndWait(api.HcsShutDownComputeSystem, 8000)))
            {
                stopAndWait(api.HcsTerminateComputeSystem, 10000);
            }

            if (api.HcsCloseComputeSystem)
            {
                api.HcsCloseComputeSystem(m_system);
            }
            m_system = nullptr;
        }

        // Drop our listener references; signaling m_exitEvent above already unblocks any
        // active Accept() call, and the socket closes when the last shared_ptr releases.
        m_listeners.clear();

        // Every granted path (kernel, initrd, attached VHDXs) is tracked once in m_grantedFiles.
        m_attachedDisks.clear();
        for (const auto& path : m_grantedFiles)
        {
            RevokeAccessLocked(path);
        }
        m_grantedFiles.clear();

        m_nat.Teardown();
        m_networkConfig = NetworkConfig{};

        {
            std::lock_guard<std::mutex> evLock(m_eventMutex);
            m_exitEvent.reset();
        }
    }

    mutable std::mutex m_mutex;
    mutable std::mutex m_eventMutex;
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_vmExited{false};
    HcsSystemHandle m_system = nullptr;
    std::shared_ptr<SharedEvent> m_exitEvent;
    proto::Guid m_runtimeId{};
    std::wstring m_vmIdWide;
    NatNetworking m_nat;
    NetworkConfig m_networkConfig{};
    std::unordered_map<uint32_t, std::shared_ptr<HvSocketListener>> m_listeners;
    std::map<uint32_t, std::filesystem::path> m_attachedDisks;
    std::set<std::filesystem::path> m_grantedFiles;
};

} // namespace

std::unique_ptr<wsl::portable::IPortableVm> CreatePortableVm()
{
    return std::make_unique<HcsPortableVm>();
}

#else

namespace {

class StubPortableVm final : public IPortableVm
{
public:
    Result<void> Start(const VmConfig&) override
    {
        return Result<void>::Fail(ErrorCode::FeatureUnavailable, "HCS VM backend is only available on Windows");
    }
    bool IsRunning() const noexcept override { return false; }
    proto::Guid GetVmId() const noexcept override { return {}; }
    NetworkConfig GetNetworkConfig() const override { return {}; }
    Result<void> StartHvSocketListener(uint32_t) override
    {
        return Result<void>::Fail(ErrorCode::FeatureUnavailable, "HCS VM backend is only available on Windows");
    }
    Result<NativeSocket> AcceptHvSocket(uint32_t, uint32_t) override
    {
        return Result<NativeSocket>::Fail(ErrorCode::FeatureUnavailable, "HCS VM backend is only available on Windows");
    }
    Result<NativeSocket> ConnectHvSocket(uint32_t, uint32_t) override
    {
        return Result<NativeSocket>::Fail(ErrorCode::FeatureUnavailable, "HCS VM backend is only available on Windows");
    }
    Result<void> AttachScsiVhdx(uint32_t, const std::filesystem::path&, bool) override
    {
        return Result<void>::Fail(ErrorCode::FeatureUnavailable, "HCS VM backend is only available on Windows");
    }
    Result<void> DetachScsiVhdx(uint32_t) override { return Result<void>::Success(); }
    Result<void> Shutdown(bool) override { return Result<void>::Success(); }
};

} // namespace

std::unique_ptr<wsl::portable::IPortableVm> CreatePortableVm()
{
    return std::make_unique<StubPortableVm>();
}

#endif // _WIN32

} // namespace wsl::portable::vm
