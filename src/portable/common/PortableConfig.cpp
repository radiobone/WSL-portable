// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "PortableConfig.h"
#include "StringUtils.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <limits>
#include <sstream>
#include <thread>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <sys/sysctl.h>
#elif defined(__linux__)
#include <unistd.h>
#endif

namespace wsl::portable {

namespace {

constexpr uint64_t kKiB = 1024ull;
constexpr uint64_t kMiB = 1024ull * kKiB;
constexpr uint64_t kGiB = 1024ull * kMiB;
constexpr uint64_t kTiB = 1024ull * kGiB;

constexpr uint64_t kMinMemoryBytes = 512ull * kMiB;
constexpr uint64_t kMaxDefaultMemoryBytes = 8ull * kGiB;
constexpr uint64_t kMemoryAlignBytes = 2ull * kMiB;

std::string_view Trim(std::string_view sv) noexcept
{
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())))
    {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())))
    {
        sv.remove_suffix(1);
    }
    return sv;
}

std::string_view StripQuotes(std::string_view sv) noexcept
{
    if (sv.size() >= 2 && ((sv.front() == '"' && sv.back() == '"') || (sv.front() == '\'' && sv.back() == '\'')))
    {
        sv.remove_prefix(1);
        sv.remove_suffix(1);
    }
    return sv;
}

uint64_t AlignDown(uint64_t value, uint64_t align) noexcept
{
    return (value / align) * align;
}

} // namespace

HostHardwareInfo DetectHostHardware() noexcept
{
    HostHardwareInfo info{};

    unsigned int cpus = std::thread::hardware_concurrency();
    if (cpus > 0)
    {
        info.logicalProcessors = cpus;
    }

#if defined(_WIN32)
    MEMORYSTATUSEX mem{};
    mem.dwLength = sizeof(mem);
    if (GlobalMemoryStatusEx(&mem) && mem.ullTotalPhys > 0)
    {
        info.totalMemoryBytes = mem.ullTotalPhys;
    }
#elif defined(__APPLE__)
    uint64_t memSize = 0;
    size_t len = sizeof(memSize);
    if (sysctlbyname("hw.memsize", &memSize, &len, nullptr, 0) == 0 && memSize > 0)
    {
        info.totalMemoryBytes = memSize;
    }
#elif defined(__linux__)
    long pages = sysconf(_SC_PHYS_PAGES);
    long pageSize = sysconf(_SC_PAGE_SIZE);
    if (pages > 0 && pageSize > 0)
    {
        info.totalMemoryBytes = static_cast<uint64_t>(pages) * static_cast<uint64_t>(pageSize);
    }
#endif

    return info;
}

std::optional<uint64_t> ParseByteSize(std::string_view text) noexcept
{
    text = Trim(text);
    if (text.empty())
    {
        return std::nullopt;
    }

    uint64_t value = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (ec != std::errc{})
    {
        return std::nullopt;
    }

    const std::string suffix = ToLowerAscii(Trim(text.substr(ptr - text.data())));
    if (suffix.empty() || suffix == "b")
    {
        return value;
    }

    uint64_t multiplier;
    if (suffix == "k" || suffix == "kb" || suffix == "kib")
    {
        multiplier = kKiB;
    }
    else if (suffix == "m" || suffix == "mb" || suffix == "mib")
    {
        multiplier = kMiB;
    }
    else if (suffix == "g" || suffix == "gb" || suffix == "gib")
    {
        multiplier = kGiB;
    }
    else if (suffix == "t" || suffix == "tb" || suffix == "tib")
    {
        multiplier = kTiB;
    }
    else
    {
        return std::nullopt;
    }

    if (value > std::numeric_limits<uint64_t>::max() / multiplier)
    {
        return std::nullopt;
    }
    return value * multiplier;
}

std::optional<bool> ParseBool(std::string_view text) noexcept
{
    const std::string lower = ToLowerAscii(Trim(text));
    if (lower == "true" || lower == "1" || lower == "yes" || lower == "on")
    {
        return true;
    }
    if (lower == "false" || lower == "0" || lower == "no" || lower == "off")
    {
        return false;
    }
    return std::nullopt;
}

std::string_view ToString(PortableNetworkingMode mode) noexcept
{
    switch (mode)
    {
    case PortableNetworkingMode::None:
        return "none";
    case PortableNetworkingMode::Nat:
        return "nat";
    }
    return "nat";
}

std::string_view ToString(MemoryReclaimMode mode) noexcept
{
    switch (mode)
    {
    case MemoryReclaimMode::Disabled:
        return "disabled";
    case MemoryReclaimMode::Gradual:
        return "gradual";
    case MemoryReclaimMode::DropCache:
        return "dropcache";
    }
    return "disabled";
}

std::string_view ToString(VmBackendMode mode) noexcept
{
    switch (mode)
    {
    case VmBackendMode::Auto:
        return "auto";
    case VmBackendMode::User:
        return "user";
    case VmBackendMode::Hcs:
        return "hcs";
    }
    return "auto";
}

std::optional<VmBackendMode> ParseBackendMode(std::string_view text) noexcept
{
    const std::string lower = ToLowerAscii(Trim(text));
    if (lower == "auto")
    {
        return VmBackendMode::Auto;
    }
    if (lower == "user" || lower == "qemu")
    {
        return VmBackendMode::User;
    }
    if (lower == "hcs")
    {
        return VmBackendMode::Hcs;
    }
    return std::nullopt;
}

PortableConfig PortableConfig::Defaults(const HostHardwareInfo& hw) noexcept
{
    PortableConfig cfg{};

    // 50% of host RAM, capped at 8 GiB, floored at 512 MiB, aligned down to 2 MiB.
    const uint64_t halfRam = std::clamp(hw.totalMemoryBytes / 2, kMinMemoryBytes, kMaxDefaultMemoryBytes);
    cfg.memoryBytes = AlignDown(halfRam, kMemoryAlignBytes);
    cfg.processors = std::max(1u, hw.logicalProcessors / 2u);
    return cfg;
}

PortableConfig PortableConfig::Parse(std::string_view iniContent, const HostHardwareInfo& hw)
{
    PortableConfig cfg = Defaults(hw);

    // Strip optional UTF-8 BOM.
    if (iniContent.starts_with("\xEF\xBB\xBF"))
    {
        iniContent.remove_prefix(3);
    }

    bool activeSection = true; // Global keys default to [wsl2].
    size_t lineNumber = 0;
    const auto warn = [&](const std::string& message) {
        cfg.warnings.push_back("Line " + std::to_string(lineNumber) + ": " + message);
    };

    while (!iniContent.empty())
    {
        ++lineNumber;
        const size_t end = iniContent.find('\n');
        const auto line = Trim(iniContent.substr(0, end));
        iniContent.remove_prefix(end == std::string_view::npos ? iniContent.size() : end + 1);
        if (line.empty() || line.front() == '#' || line.front() == ';')
        {
            continue;
        }

        if (line.front() == '[' && line.back() == ']')
        {
            const auto section = ToLowerAscii(Trim(line.substr(1, line.size() - 2)));
            activeSection = section == "wsl2" || section == "portable" || section == "experimental";
            continue;
        }

        const size_t eq = line.find('=');
        if (eq == std::string_view::npos)
        {
            warn("expected key=value");
            continue;
        }

        if (!activeSection)
        {
            continue;
        }

        const std::string key = ToLowerAscii(Trim(line.substr(0, eq)));
        std::string_view rawVal = Trim(line.substr(eq + 1));

        // Strip trailing inline comments when not quoted.
        if (!rawVal.empty() && rawVal.front() != '"' && rawVal.front() != '\'')
        {
            rawVal = Trim(rawVal.substr(0, std::min(rawVal.find(" #"), rawVal.find(" ;"))));
        }
        const auto val = StripQuotes(rawVal);
        const auto readBool = [&](bool& field, const char* name) {
            if (auto value = ParseBool(val))
            {
                field = *value;
            }
            else
            {
                warn(std::string("invalid ") + name + " value");
            }
        };

        if (key == "memory")
        {
            if (auto bytes = ParseByteSize(val); bytes && *bytes >= kMinMemoryBytes)
            {
                const uint64_t capped = hw.totalMemoryBytes ? std::min(*bytes, hw.totalMemoryBytes) : *bytes;
                cfg.memoryBytes = std::max(kMinMemoryBytes, AlignDown(capped, kMemoryAlignBytes));
            }
            else
            {
                warn("invalid memory value '" + std::string(val) + "'");
            }
        }
        else if (key == "processors")
        {
            uint32_t count = 0;
            const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), count);
            if (ec == std::errc{} && ptr == val.data() + val.size() && count >= 1)
            {
                cfg.processors = std::min(count, std::max(1u, hw.logicalProcessors));
            }
            else
            {
                warn("invalid processors value '" + std::string(val) + "'");
            }
        }
        else if (key == "networkingmode")
        {
            const std::string mode = ToLowerAscii(val);
            if (mode == "nat")
            {
                cfg.networkingMode = PortableNetworkingMode::Nat;
            }
            else if (mode == "none")
            {
                cfg.networkingMode = PortableNetworkingMode::None;
            }
            else
            {
                warn("unsupported networkingMode '" + std::string(val) + "' (supported: nat, none)");
            }
        }
        else if (key == "localhostforwarding")
        {
            readBool(cfg.localhostForwarding, "localhostForwarding");
        }
        else if (key == "drvfs")
        {
            readBool(cfg.drvfs, "drvfs");
        }
        else if (key == "debugconsole")
        {
            readBool(cfg.debugConsole, "debugConsole");
        }
        else if (key == "dnstunneling")
        {
            readBool(cfg.dnsTunneling, "dnsTunneling");
        }
        else if (key == "kernel")
        {
            if (!val.empty())
            {
                // Support standard .wslconfig double-backslash escaping (e.g. C:\\path\\kernel).
                std::string unescaped;
                unescaped.reserve(val.size());
                for (size_t i = 0; i < val.size(); ++i)
                {
                    if (val[i] == '\\' && i + 1 < val.size() && val[i + 1] == '\\')
                    {
                        ++i;
                    }
                    unescaped.push_back(val[i]);
                }
                cfg.kernel = std::filesystem::path(unescaped);
            }
            else
            {
                cfg.kernel.reset();
            }
        }
        else if (key == "kernelcommandline")
        {
            cfg.kernelCommandLine = val;
        }
        else if (key == "swap")
        {
            if (auto bytes = ParseByteSize(val))
            {
                cfg.swapBytes = *bytes;
            }
            else
            {
                warn("invalid swap value '" + std::string(val) + "'");
            }
        }
        else if (key == "vmidletimeout")
        {
            uint32_t ms = 0;
            const auto [ptr, ec] = std::from_chars(val.data(), val.data() + val.size(), ms);
            if (ec == std::errc{} && ptr == val.data() + val.size())
            {
                cfg.vmIdleTimeoutMs = ms;
            }
            else
            {
                warn("invalid vmIdleTimeout value");
            }
        }
        else if (key == "automemoryreclaim")
        {
            const std::string mode = ToLowerAscii(val);
            if (mode == "disabled")
            {
                cfg.autoMemoryReclaim = MemoryReclaimMode::Disabled;
            }
            else if (mode == "gradual")
            {
                cfg.autoMemoryReclaim = MemoryReclaimMode::Gradual;
            }
            else if (mode == "dropcache")
            {
                cfg.autoMemoryReclaim = MemoryReclaimMode::DropCache;
            }
            else
            {
                warn("invalid autoMemoryReclaim value");
            }
        }
        else if (key == "backend")
        {
            if (auto b = ParseBackendMode(val))
            {
                cfg.backend = *b;
            }
            else
            {
                warn("invalid backend value '" + std::string(val) + "' (supported: auto, user, hcs)");
            }
        }
        else
        {
            warn("unrecognized key '" + key + "'");
        }
    }

    return cfg;
}

PortableConfig PortableConfig::LoadFromFile(const std::filesystem::path& path, const HostHardwareInfo& hw)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open())
    {
        return Defaults(hw);
    }

    std::ostringstream ss;
    ss << ifs.rdbuf();
    return Parse(ss.str(), hw);
}

std::string PortableConfig::Serialize() const
{
    std::ostringstream out;
    out << "# WSL Portable configuration\n";
    out << "[wsl2]\n";
    out << "memory=" << (memoryBytes / kMiB) << "MB\n";
    out << "processors=" << processors << "\n";
    out << "networkingMode=" << ToString(networkingMode) << "\n";
    out << "localhostForwarding=" << (localhostForwarding ? "true" : "false") << "\n";
    out << "drvfs=" << (drvfs ? "true" : "false") << "\n";
    out << "debugConsole=" << (debugConsole ? "true" : "false") << "\n";
    out << "swap=" << (swapBytes == 0 ? std::string("0") : (std::to_string(swapBytes / kMiB) + "MB")) << "\n";
    out << "vmIdleTimeout=" << vmIdleTimeoutMs << "\n";
    out << "backend=" << ToString(backend) << "\n";
    if (kernel && !kernel->empty())
    {
        out << "kernel=" << kernel->string() << "\n";
    }
    if (!kernelCommandLine.empty())
    {
        out << "kernelCommandLine=" << kernelCommandLine << "\n";
    }
    if (autoMemoryReclaim != MemoryReclaimMode::Disabled)
    {
        out << "autoMemoryReclaim=" << ToString(autoMemoryReclaim) << "\n";
    }
    return out.str();
}

bool PortableConfig::WriteIfMissing(const std::filesystem::path& path, std::string* errorOut) const
{
    std::error_code ec;
    if (std::filesystem::exists(path, ec))
    {
        return true;
    }

    if (path.has_parent_path())
    {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec)
        {
            if (errorOut)
            {
                *errorOut = "Failed to create config directory: " + ec.message();
            }
            return false;
        }
    }

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open())
    {
        if (errorOut)
        {
            *errorOut = "Failed to write config file: " + path.string();
        }
        return false;
    }

    const std::string text = Serialize();
    ofs.write(text.data(), static_cast<std::streamsize>(text.size()));
    ofs.flush();
    if (!ofs.good())
    {
        if (errorOut)
        {
            *errorOut = "I/O error writing config file: " + path.string();
        }
        return false;
    }
    return true;
}

} // namespace wsl::portable
