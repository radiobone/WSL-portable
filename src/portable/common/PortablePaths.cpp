// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "PortablePaths.h"
#include "Sha256.h"
#include "Utf8.h"

#include <atomic>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <system_error>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(__APPLE__)
#include <mach-o/dyld.h>
#include <unistd.h>
#else
#include <unistd.h>
#endif

namespace wsl::portable {

namespace {

std::string GetEnvString(const char* name)
{
#if defined(_WIN32)
    return utf8::GetEnvironment(utf8::ToWide(name).c_str());
#else
    const char* value = std::getenv(name);
    return value ? value : "";
#endif
}

std::filesystem::path GetDefaultLocalAppData()
{
#if defined(_WIN32)
    if (auto localAppData = GetEnvString("LOCALAPPDATA"); !localAppData.empty())
    {
        return utf8::ToPath(localAppData);
    }
    if (auto userProfile = GetEnvString("USERPROFILE"); !userProfile.empty())
    {
        return utf8::ToPath(userProfile) / "AppData" / "Local";
    }
#else
    if (auto xdg = GetEnvString("XDG_DATA_HOME"); !xdg.empty())
    {
        return std::filesystem::path(xdg);
    }
    if (auto home = GetEnvString("HOME"); !home.empty())
    {
        return std::filesystem::path(home) / ".local" / "share";
    }
#endif
    std::error_code ec;
    auto tmp = std::filesystem::temp_directory_path(ec);
    return ec ? std::filesystem::path(".") : tmp;
}

uint64_t CurrentPid() noexcept
{
#if defined(_WIN32)
    return static_cast<uint64_t>(GetCurrentProcessId());
#else
    return static_cast<uint64_t>(getpid());
#endif
}

bool ProbeWritableInDir(const std::filesystem::path& dir)
{
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec))
    {
        return false;
    }

    const auto probeFile = dir / (".wsl-portable-write-probe-" + std::to_string(CurrentPid()));
    std::ofstream ofs(probeFile, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open())
    {
        return false;
    }
    ofs.put('1');
    ofs.flush();
    const bool writable = ofs.good();
    ofs.close();
    std::filesystem::remove(probeFile, ec);
    return writable;
}

} // namespace

std::filesystem::path SiblingTempPath(const std::filesystem::path& target, uint64_t sequence)
{
    auto tmp = target;
    tmp += ".tmp." + std::to_string(CurrentPid()) + "." + std::to_string(sequence);
    return tmp;
}

bool CommitTempFile(const std::filesystem::path& tmp, const std::filesystem::path& target, std::string* errorOut)
{
#if defined(_WIN32)
    if (MoveFileExW(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        return true;
    }
    const auto error = GetLastError();
    constexpr auto message = "MoveFileExW failed with Win32 error ";
#else
    if (std::rename(tmp.c_str(), target.c_str()) == 0)
    {
        return true;
    }
    const auto error = errno;
    constexpr auto message = "rename() failed with errno ";
#endif
    std::error_code ec;
    std::filesystem::remove(tmp, ec);
    if (errorOut)
    {
        *errorOut = message + std::to_string(error);
    }
    return false;
}

bool AtomicWriteFile(const std::filesystem::path& targetPath, std::string_view content, std::string* errorOut)
{
    std::error_code ec;
    if (targetPath.has_parent_path())
    {
        std::filesystem::create_directories(targetPath.parent_path(), ec);
        if (ec)
        {
            if (errorOut)
            {
                *errorOut = "Failed to create directory for '" + targetPath.string() + "': " + ec.message();
            }
            return false;
        }
    }

    // Keep metadata suffixes independent of the number of extracted payload files.
    static std::atomic<uint64_t> sequence{0};
    const auto tmpPath = SiblingTempPath(targetPath, sequence++);
    {
        std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
        if (!ofs.is_open())
        {
            if (errorOut)
            {
                *errorOut = "Failed to open temporary file '" + tmpPath.string() + "'";
            }
            return false;
        }
        if (!content.empty())
        {
            ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        }
        ofs.flush();
        if (!ofs.good())
        {
            ofs.close();
            std::filesystem::remove(tmpPath, ec);
            if (errorOut)
            {
                *errorOut = "Failed to write temporary file '" + tmpPath.string() + "'";
            }
            return false;
        }
    }

    return CommitTempFile(tmpPath, targetPath, errorOut);
}

std::filesystem::path GetCurrentExecutablePath()
{
#if defined(_WIN32)
    std::wstring buf(MAX_PATH, L'\0');
    for (;;)
    {
        DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0)
        {
            return {};
        }
        if (len < buf.size() - 1)
        {
            buf.resize(len);
            return std::filesystem::path(std::move(buf));
        }
        if (buf.size() >= 32768)
        {
            return std::filesystem::path(buf.substr(0, len));
        }
        buf.resize(buf.size() * 2);
    }
#elif defined(__APPLE__)
    uint32_t size = 0;
    _NSGetExecutablePath(nullptr, &size);
    if (size == 0)
    {
        return {};
    }
    std::string buf(size, '\0');
    if (_NSGetExecutablePath(buf.data(), &size) != 0)
    {
        return {};
    }
    std::error_code ec;
    auto canonical = std::filesystem::weakly_canonical(std::filesystem::path(buf.c_str()), ec);
    return ec ? std::filesystem::path(buf.c_str()) : canonical;
#else
    std::error_code ec;
    auto p = std::filesystem::read_symlink("/proc/self/exe", ec);
    return ec ? std::filesystem::path{} : p;
#endif
}

bool IsDirectoryWritable(const std::filesystem::path& dir)
{
    std::error_code ec;
    // Probe the parent if the target directory doesn't exist yet.
    return ProbeWritableInDir(std::filesystem::exists(dir, ec) ? dir : dir.parent_path());
}

std::string SanitizeDistroDirName(std::string_view name)
{
    std::string out;
    out.reserve(name.size());
    for (size_t i = 0; i < name.size(); ++i)
    {
        const unsigned char c = static_cast<unsigned char>(name[i]);
        // Never allow consecutive dots ("..") anywhere in a directory name.
        if (c == '.' && i + 1 < name.size() && name[i + 1] == '.')
        {
            while (i + 1 < name.size() && name[i + 1] == '.')
            {
                ++i;
            }
        }
        else if (std::isalnum(c) || c == '-' || c == '_' || c == '.')
        {
            out.push_back(static_cast<char>(c));
            continue;
        }
        if (!out.empty() && out.back() != '_')
        {
            out.push_back('_');
        }
    }

    const auto first = out.find_first_not_of("._ ");
    if (first == std::string::npos)
    {
        return "default";
    }
    out.resize(out.find_last_not_of("._ ") + 1);
    out.erase(0, first);
    return out;
}

std::string ComputeInstanceHash(const std::filesystem::path& dataDir)
{
    std::error_code ec;
    auto canonical = std::filesystem::weakly_canonical(dataDir, ec);
    if (ec)
    {
        canonical = dataDir.lexically_normal();
    }

    std::string normalized = utf8::FromPath(canonical);
    // Normalize path separators and strip trailing slash so pipe/mutex names match
    // regardless of trailing slash or separator style.
    for (char& ch : normalized)
    {
        if (ch == '\\')
        {
            ch = '/';
        }
#if defined(_WIN32)
        if (ch >= 'A' && ch <= 'Z')
        {
            ch = static_cast<char>(ch - 'A' + 'a');
        }
#endif
    }
    while (normalized.size() > 1 && normalized.back() == '/')
    {
        normalized.pop_back();
    }

    const auto digest = Sha256::Hash(normalized);
    return Sha256::ToHex(digest).substr(0, 16);
}

ResolvedAsset PortablePaths::ResolveRuntimeAsset(std::string_view fileName) const
{
    std::error_code ec;
    std::filesystem::path relName;
    while (!fileName.empty())
    {
        const auto slash = fileName.find('/');
        const auto segment = fileName.substr(0, slash);
        if (!segment.empty())
        {
            relName /= std::filesystem::path(segment);
        }
        fileName.remove_prefix(slash == std::string_view::npos ? fileName.size() : slash + 1);
    }

    const std::filesystem::path sidecarCandidates[3] = {
        exeDir / relName,
        exeDir / "runtime" / relName,
        exeDir / "tools" / relName,
    };

    for (const auto& candidate : sidecarCandidates)
    {
        if (std::filesystem::is_regular_file(candidate, ec))
        {
            return ResolvedAsset{candidate, /*isSidecar=*/true, /*exists=*/true};
        }
    }

    const auto managed = runtimeDir / relName;
    const bool exists = std::filesystem::is_regular_file(managed, ec);
    return ResolvedAsset{managed, /*isSidecar=*/false, exists};
}

ResolvedAsset PortablePaths::ResolveKernel() const
{
    return ResolveRuntimeAsset("kernel");
}

ResolvedAsset PortablePaths::ResolveInitrd() const
{
    return ResolveRuntimeAsset("initrd.img");
}

ResolvedAsset PortablePaths::ResolvePortableInitrd() const
{
    return ResolveRuntimeAsset("initrd-portable.img");
}

ResolvedAsset PortablePaths::ResolveQemuBinary() const
{
#if defined(_WIN32)
    return ResolveRuntimeAsset("qemu/qemu-system-x86_64.exe");
#else
    return ResolveRuntimeAsset("qemu/qemu-system-x86_64");
#endif
}

std::filesystem::path PortablePaths::DistroDir(std::string_view distroName) const
{
    return distrosDir / SanitizeDistroDirName(distroName);
}

std::filesystem::path PortablePaths::DistroVhdxPath(std::string_view distroName, std::string_view vhdFileName) const
{
    return DistroDir(distroName) / std::filesystem::path(vhdFileName);
}

bool PortablePaths::EnsureDirectories(std::string* errorOut) const
{
    const std::filesystem::path dirs[4] = {dataDir, runtimeDir, distrosDir, tmpDir};
    for (const auto& dir : dirs)
    {
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (ec)
        {
            if (errorOut)
            {
                *errorOut = "Failed to create directory '" + utf8::FromPath(dir) + "': " + ec.message();
            }
            return false;
        }
    }
    return true;
}

PortablePaths ResolvePortablePaths(const PathResolveOptions& options)
{
    PortablePaths result{};
    result.exePath = options.exePathOverride ? *options.exePathOverride : GetCurrentExecutablePath();
    result.exeDir = result.exePath.has_parent_path() ? result.exePath.parent_path() : std::filesystem::current_path();

    // CLI and environment overrides take precedence over the writable directory beside the executable.
    if (options.dataDirOverride && !options.dataDirOverride->empty())
    {
        result.dataDir = *options.dataDirOverride;
    }
    else if (auto envDir = options.envDataDirOverride ? *options.envDataDirOverride : GetEnvString("WSL_PORTABLE_DATA");
             !envDir.empty())
    {
        result.dataDir = utf8::ToPath(envDir);
    }
    else
    {
        const auto besideExe = result.exeDir / "wsl-portable-data";
        if (options.isWritableOverride ? options.isWritableOverride(besideExe) : IsDirectoryWritable(besideExe))
        {
            result.dataDir = besideExe;
        }
        else
        {
            const auto localBase = options.localAppDataOverride ? *options.localAppDataOverride : GetDefaultLocalAppData();
            result.dataDir = localBase / "wsl-portable";
            result.usedFallbackDataDir = true;
        }
    }

    result.runtimeDir = result.dataDir / "runtime";
    result.distrosDir = result.dataDir / "distros";
    result.tmpDir = result.dataDir / "tmp";
    result.distrosJsonPath = result.dataDir / "distros.json";
    result.payloadManifestPath = result.runtimeDir / ".payload-manifest.json";

    // Sidecar config next to the executable overrides <dataDir>/wslconfig.ini if present.
    std::error_code ec;
    const auto sidecarIni = result.exeDir / "wslconfig.ini";
    const auto sidecarDot = result.exeDir / ".wslconfig";
    if (std::filesystem::is_regular_file(sidecarIni, ec))
    {
        result.configPath = sidecarIni;
    }
    else if (std::filesystem::is_regular_file(sidecarDot, ec))
    {
        result.configPath = sidecarDot;
    }
    else
    {
        result.configPath = result.dataDir / "wslconfig.ini";
    }

    result.instanceHash = ComputeInstanceHash(result.dataDir);
    result.pipeName = R"(\\.\pipe\wsl-portable-)" + result.instanceHash;
    result.mutexName = R"(Local\wsl-portable-)" + result.instanceHash;
    return result;
}

} // namespace wsl::portable
