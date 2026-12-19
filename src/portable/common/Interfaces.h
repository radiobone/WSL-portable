// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "PortableConfig.h"
#include "PortablePaths.h"
#include "WslProtocolTypes.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wsl::portable {

// ============================================================================
// Result / Error Types (zero HRESULT / WIL / exception coupling across modules)
// ============================================================================

enum class ErrorCode : uint32_t
{
    Ok = 0,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    AccessDenied,
    ElevationRequired,
    FeatureUnavailable,
    IoError,
    CorruptPayload,
    VmBootFailed,
    NetworkFailed,
    ProtocolError,
    Timeout,
    NotRunning,
    Cancelled,
    InternalError,
};

struct PortableError
{
    ErrorCode code = ErrorCode::Ok;
    std::string message;
    uint32_t osError = 0; // Optional Win32 / WSA / HRESULT / errno code

    bool IsOk() const noexcept
    {
        return code == ErrorCode::Ok;
    }
};

template <typename T>
class Result
{
public:
    static Result Success(T value)
    {
        return Result(std::move(value));
    }

    static Result Fail(ErrorCode code, std::string message, uint32_t osError = 0)
    {
        return Result(PortableError{code, std::move(message), osError});
    }

    static Result Fail(PortableError error)
    {
        return Result(std::move(error));
    }

    bool Ok() const noexcept
    {
        return m_error.IsOk() && m_value.has_value();
    }

    explicit operator bool() const noexcept
    {
        return Ok();
    }

    T& Value() &
    {
        return *m_value;
    }

    const T& Value() const&
    {
        return *m_value;
    }

    T&& Value() &&
    {
        return std::move(*m_value);
    }

    const PortableError& Error() const noexcept
    {
        return m_error;
    }

private:
    explicit Result(T value) : m_value(std::move(value))
    {
    }

    explicit Result(PortableError error) : m_error(std::move(error))
    {
    }

    std::optional<T> m_value;
    PortableError m_error{};
};

template <>
class Result<void>
{
public:
    static Result Success()
    {
        return Result{};
    }

    static Result Fail(ErrorCode code, std::string message, uint32_t osError = 0)
    {
        return Result(PortableError{code, std::move(message), osError});
    }

    static Result Fail(PortableError error)
    {
        return Result(std::move(error));
    }

    bool Ok() const noexcept
    {
        return m_error.IsOk();
    }

    explicit operator bool() const noexcept
    {
        return Ok();
    }

    const PortableError& Error() const noexcept
    {
        return m_error;
    }

private:
    Result() = default;
    explicit Result(PortableError error) : m_error(std::move(error))
    {
    }

    PortableError m_error{};
};

// ============================================================================
// Socket Handle Type (matches WinSock SOCKET on 64-bit Windows without <winsock2.h>)
// ============================================================================

using NativeSocket = uintptr_t;
inline constexpr NativeSocket kInvalidSocket = ~static_cast<uintptr_t>(0);

// ============================================================================
// VM Configuration & Network Configuration Contracts (common <-> vm)
// ============================================================================

struct VmConfig
{
    std::filesystem::path kernelPath;
    std::filesystem::path initrdPath;
    std::filesystem::path dataDir;

    uint64_t memoryBytes = 4ull * 1024 * 1024 * 1024;
    uint32_t processors = 2;
    PortableNetworkingMode networkingMode = PortableNetworkingMode::Nat;
    bool drvfs = true;
    bool debugConsole = false;
    std::string kernelCommandLine;
    uint32_t bootTimeoutMs = 30000;

    // Optional zero-admin user-mode QEMU runtime paths (unused by HCS backend).
    std::string qemuExePath;
    std::string qemuFirmwareDir;
    std::string portableInitrdPath;
    std::string posixPlan9Root; // Optional POSIX root directory for macOS/Linux Plan9 tests.

    static VmConfig FromPortableConfig(
        const PortableConfig& cfg,
        const PortablePaths& paths,
        std::filesystem::path resolvedKernel,
        std::filesystem::path resolvedInitrd)
    {
        VmConfig out{};
        out.kernelPath = std::move(resolvedKernel);
        out.initrdPath = std::move(resolvedInitrd);
        out.dataDir = paths.dataDir;
        out.memoryBytes = cfg.memoryBytes;
        out.processors = cfg.processors;
        out.networkingMode = cfg.networkingMode;
        out.drvfs = cfg.drvfs;
        out.debugConsole = cfg.debugConsole;
        out.kernelCommandLine = cfg.kernelCommandLine;
        return out;
    }
};

struct ClientTransportInfo
{
    std::string mode = "hvsocket"; // "hvsocket" (HCS) or "tcp-bridge" (zero-admin QEMU)
    uint16_t bridgePort = 0;       // 127.0.0.1:<bridgePort> when mode == "tcp-bridge"
    uint64_t bridgeToken = 0;      // 64-bit per-VM session auth token when mode == "tcp-bridge"
};

struct NetworkConfig
{
    PortableNetworkingMode mode = PortableNetworkingMode::None;
    proto::Guid networkId{};
    proto::Guid endpointId{};
    proto::Guid interfaceGuid{};
    std::string ipAddress;
    uint8_t prefixLength = 20;
    std::string gatewayAddress;
    std::string macAddress;
    std::vector<std::string> dnsServers;
    std::string dnsSuffix;
};

// Implemented by Wave 2 `vm-backend` (e.g. HcsPortableVm).
// Note: Start() must bind the host HvSocket listener on port 50000 (kUtilityVmInitPort)
// BEFORE starting the VM so mini_init never races on boot.
class IPortableVm
{
public:
    virtual ~IPortableVm() = default;

    virtual Result<void> Start(const VmConfig& config) = 0;
    virtual bool IsRunning() const noexcept = 0;
    virtual proto::Guid GetVmId() const noexcept = 0;
    virtual NetworkConfig GetNetworkConfig() const = 0;

    // Human-readable active backend tag ("hcs", "qemu-whpx", "qemu-tcg").
    virtual std::string BackendName() const
    {
        return "hcs";
    }

    // Secondary-terminal connection metadata (AF_HYPERV vs loopback TCP bridge).
    virtual ClientTransportInfo GetClientTransportInfo() const
    {
        return {};
    }

    // Binds & listens on an additional host AF_HYPERV port (e.g. 50002/50003 for DrvFs 9P).
    virtual Result<void> StartHvSocketListener(uint32_t hostPort) = 0;

    // Accepts an inbound guest AF_HYPERV connection on `hostPort` (typically 50000).
    virtual Result<NativeSocket> AcceptHvSocket(uint32_t hostPort, uint32_t timeoutMs = 30000) = 0;

    // Connects outbound to a guest-listening ephemeral AF_HYPERV port.
    virtual Result<NativeSocket> ConnectHvSocket(uint32_t guestPort, uint32_t timeoutMs = 30000) = 0;

    // Hot-attaches / detaches a VHDX file on SCSI controller 0 at `lun`.
    virtual Result<void> AttachScsiVhdx(uint32_t lun, const std::filesystem::path& vhdxPath, bool readOnly = false) = 0;
    virtual Result<void> DetachScsiVhdx(uint32_t lun) = 0;

    virtual Result<void> Shutdown(bool force = false) = 0;
};

// ============================================================================
// Session & Process Launch Contracts (vm <-> session <-> terminal-cli)
// ============================================================================

struct LaunchOptions
{
    std::optional<std::string> distroName;
    std::optional<std::string> user;
    std::optional<std::string> workingDirectory;
    std::optional<std::string> filename; // Empty => default login shell
    std::vector<std::string> arguments;
    std::vector<std::string> extraEnvironment;
    std::string ntPath;
    std::vector<std::string> ntEnvironment;

    bool isLoginShell = true;
    bool enableInterop = true;
    bool translateEnvironment = true;
    bool isStdInConsole = true;
    bool isStdOutConsole = true;
    bool isStdErrConsole = true;
    bool elevated = false;
    uint16_t columns = 120;
    uint16_t rows = 30;
};

struct ProcessChannels
{
    proto::Guid instanceId{};
    NativeSocket stdIn = kInvalidSocket;
    NativeSocket stdOut = kInvalidSocket;
    NativeSocket stdErr = kInvalidSocket;
    NativeSocket control = kInvalidSocket;
    NativeSocket interop = kInvalidSocket;
};

struct RunningDistroInfo
{
    std::string name;
    proto::Guid guid{};
    uint32_t scsiLun = 0;
    uint32_t defaultUid = 0;
    uint32_t interopPort = proto::kUtilityVmInvalidPort;
    uint32_t plan9Port = proto::kUtilityVmInvalidPort;
    bool systemdEnabled = false;
    bool isRunning = false;
};

// Implemented by Wave 2 `session` / `terminal-cli` coordinator.
class ISessionHost
{
public:
    virtual ~ISessionHost() = default;

    virtual Result<void> EnsureVmStarted() = 0;
    virtual Result<RunningDistroInfo> EnsureDistroStarted(std::string_view distroName = {}) = 0;
    virtual Result<ProcessChannels> LaunchProcess(const LaunchOptions& options) = 0;
    virtual Result<void> TerminateDistro(std::string_view distroName, bool force = false) = 0;
    virtual Result<void> ShutdownVm(bool force = false) = 0;
    virtual std::vector<RunningDistroInfo> ListRunningDistros() const = 0;
};

} // namespace wsl::portable
