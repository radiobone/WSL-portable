// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable::vm::qemu_internal {

struct QemuLaunchSpec
{
    VmConfig config{};
    std::string qemuExe;
    std::string firmwareDir;
    std::string initrdPath;
    uint16_t bridgePort = 0;
    uint64_t bridgeToken = 0;
    uint16_t qmpPort = 0;
    bool forceTcg = false;
#if defined(_WIN32)
    bool windowsHost = true;
    bool linuxHost = false;
#elif defined(__linux__)
    bool windowsHost = false;
    bool linuxHost = true;
#else
    bool windowsHost = false;
    bool linuxHost = false;
#endif
};

struct QmpMessage
{
    bool isGreeting = false;
    bool isReturn = false;
    bool isError = false;
    bool isEvent = false;
    std::string errorClass;
    std::string errorDesc;
    std::string eventName;
    std::string eventDeviceId;
    std::string enabledAccel;
};

class ILoopbackBridge
{
public:
    virtual ~ILoopbackBridge() = default;

    virtual Result<void> Start() = 0;
    virtual void Stop() noexcept = 0;
    virtual void NotifyVmExited() noexcept = 0;
    virtual void ResetVmExited() noexcept = 0;

    virtual uint16_t Port() const noexcept = 0;
    virtual uint64_t Token() const noexcept = 0;
    virtual bool IsControlConnected() const noexcept = 0;

    virtual void AllowHostPort(uint32_t hostPort) = 0;
    virtual Result<NativeSocket> AcceptHostPort(uint32_t hostPort, uint32_t timeoutMs) = 0;
    virtual Result<NativeSocket> ConnectGuestPort(uint32_t guestPort, uint32_t timeoutMs) = 0;
};

std::string FormatTokenHex64(uint64_t token);
std::string QuoteWindowsArg(std::string_view arg);
std::vector<std::string> BuildQemuArgv(const QemuLaunchSpec& spec);
std::string BuildQmpCapabilitiesJson();
std::string BuildQmpQueryAcceleratorsJson();
std::string BuildQmpBlockdevAddJson(uint32_t lun, std::string_view vhdxPath, bool readOnly);
std::string BuildQmpDeviceAddScsiJson(uint32_t lun);
std::string BuildQmpDeviceDelScsiJson(uint32_t lun);
std::string BuildQmpBlockdevDelJson(uint32_t lun);
std::string BuildQmpQuitJson();
std::optional<QmpMessage> ParseQmpMessage(std::string_view line);
bool DetectWhpxFallbackFromLogs(std::string_view logs);
std::unique_ptr<ILoopbackBridge> CreateLoopbackBridgeForTest(
    std::function<void(NativeSocket)> plan9Handler = {});

} // namespace wsl::portable::vm::qemu_internal
