// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable {

enum class PortableNetworkingMode
{
    None = 0,
    Nat = 1,
};

enum class MemoryReclaimMode
{
    Disabled = 0,
    Gradual = 1,
    DropCache = 2,
};

enum class VmBackendMode : uint8_t
{
    Auto = 0, // Zero-admin QEMU user-mode backend by default (never prompts UAC)
    User = 1, // Strictly zero-admin QEMU user-mode backend (WHPX -> TCG fallback)
    Hcs = 2,  // Native Windows HCS backend (opt-in; requires Admin + VirtualMachinePlatform)
};

struct HostHardwareInfo
{
    uint64_t totalMemoryBytes = 8ull * 1024 * 1024 * 1024;
    uint32_t logicalProcessors = 4;
};

HostHardwareInfo DetectHostHardware() noexcept;

struct PortableConfig
{
    uint64_t memoryBytes = 4ull * 1024 * 1024 * 1024;
    uint32_t processors = 2;
    PortableNetworkingMode networkingMode = PortableNetworkingMode::Nat;
    bool localhostForwarding = true;
    bool drvfs = true;
    bool debugConsole = false;
    bool dnsTunneling = false;
    std::optional<std::filesystem::path> kernel;
    std::string kernelCommandLine;
    uint64_t swapBytes = 0;
    uint32_t vmIdleTimeoutMs = 60000;
    MemoryReclaimMode autoMemoryReclaim = MemoryReclaimMode::Disabled;
    VmBackendMode backend = VmBackendMode::Auto;

    // Non-fatal warnings encountered while parsing an INI file.
    std::vector<std::string> warnings;

    static PortableConfig Defaults(const HostHardwareInfo& hw = DetectHostHardware()) noexcept;
    static PortableConfig Parse(std::string_view iniContent, const HostHardwareInfo& hw = DetectHostHardware());
    static PortableConfig LoadFromFile(const std::filesystem::path& path, const HostHardwareInfo& hw = DetectHostHardware());

    std::string Serialize() const;
    bool WriteIfMissing(const std::filesystem::path& path, std::string* errorOut = nullptr) const;
};

// Utility parsers exposed for unit tests and CLI reuse.
std::optional<uint64_t> ParseByteSize(std::string_view text) noexcept;
std::optional<bool> ParseBool(std::string_view text) noexcept;
std::string_view ToString(PortableNetworkingMode mode) noexcept;
std::string_view ToString(MemoryReclaimMode mode) noexcept;
std::string_view ToString(VmBackendMode mode) noexcept;
std::optional<VmBackendMode> ParseBackendMode(std::string_view text) noexcept;

} // namespace wsl::portable
