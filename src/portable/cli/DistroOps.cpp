// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "DistroOps.h"

#include "../common/StringUtils.h"
#include "../common/Utf8.h"
#include "../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <fstream>
#include <iomanip>
#include <set>
#include <sstream>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace wsl::portable::cli {

namespace {

bool IsRunning(std::string_view name, const std::vector<RunningDistroInfo>& running)
{
    return std::any_of(running.begin(), running.end(), [name](const auto& distro) {
        return distro.isRunning && EqualsIgnoreCase(distro.name, name);
    });
}

bool IsVhdExtension(const std::filesystem::path& p)
{
    const std::string ext = ToLowerAscii(utf8::FromPath(p.extension()));
    return ext == ".vhdx" || ext == ".vhd";
}

bool IsPathStrictlyInside(const std::filesystem::path& candidate, const std::filesystem::path& parentDir)
{
    std::error_code ec1, ec2;
    const auto child = std::filesystem::weakly_canonical(candidate, ec1);
    const auto parent = std::filesystem::weakly_canonical(parentDir, ec2);
    if (ec1 || ec2)
    {
        return false;
    }
    auto sameComponent = [](const auto& a, const auto& b) {
#if defined(_WIN32)
        return EqualsIgnoreCase(utf8::FromPath(a), utf8::FromPath(b));
#else
        return a == b;
#endif
    };
    // Require every parent component to match and at least one more component in the child.
    const auto [p, c] = std::mismatch(parent.begin(), parent.end(), child.begin(), child.end(), sameComponent);
    return p == parent.end() && c != child.end();
}

std::string MakePortableBasePath(const std::filesystem::path& dir, const std::filesystem::path& dataDir)
{
    std::error_code ec;
    const auto absDir = std::filesystem::weakly_canonical(dir, ec);
    const auto absData = std::filesystem::weakly_canonical(dataDir, ec);
    if (!ec && IsPathStrictlyInside(absDir, absData))
    {
        const auto rel = std::filesystem::relative(absDir, absData, ec);
        if (!ec && !rel.empty())
        {
            return utf8::FromPath(rel);
        }
    }
    return utf8::FromPath(absDir.empty() ? dir : absDir);
}

bool CopyFileAtomically(
    const std::filesystem::path& src,
    const std::filesystem::path& dst,
    std::string& errOut)
{
    std::error_code ec;
    if (dst.has_parent_path())
    {
        std::filesystem::create_directories(dst.parent_path(), ec);
        if (ec)
        {
            errOut = "Failed to create destination directory '" + utf8::FromPath(dst.parent_path()) + "': " + ec.message();
            return false;
        }
    }

    std::filesystem::path tmp = dst;
    tmp += ".copy.tmp";
    std::filesystem::remove(tmp, ec);
    ec.clear();

    std::filesystem::copy_file(src, tmp, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec)
    {
        std::filesystem::remove(tmp, ec);
        errOut = "Failed to copy '" + utf8::FromPath(src) + "' to '" + utf8::FromPath(dst) + "': " + ec.message();
        return false;
    }

#if defined(_WIN32)
    if (!MoveFileExW(tmp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        const DWORD winErr = GetLastError();
        std::filesystem::remove(tmp, ec);
        errOut = "Failed to place destination file (Win32 error " + std::to_string(winErr) + ")";
        return false;
    }
#else
    std::filesystem::rename(tmp, dst, ec);
    if (ec)
    {
        std::filesystem::remove(tmp, ec);
        errOut = "Failed to rename destination file: " + ec.message();
        return false;
    }
#endif
    return true;
}

// A null install location registers the source in place. Only copied images may be rolled back.
int ImportVhd(
    std::string_view distroName,
    const std::filesystem::path& filePath,
    const std::filesystem::path* installLocation,
    const PortablePaths& paths,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err)
{
    std::error_code ec;
    const auto absolute = std::filesystem::absolute(filePath, ec);
    const auto& src = ec ? filePath : absolute;
    if (!std::filesystem::is_regular_file(src, ec))
    {
        err << (installLocation ? "Error: Source VHDX file not found: '" : "Error: VHDX file not found: '")
            << utf8::FromPath(src) << "'\n";
        return 1;
    }

    const auto extension = ToLowerAscii(utf8::FromPath(src.extension()));
    if (extension == ".vhdx")
    {
        std::ifstream file(src, std::ios::binary);
        if (!file.is_open())
        {
            err << "Error: Cannot open file '" << utf8::FromPath(src) << "'\n";
            return 1;
        }
        char magic[8]{};
        if (!file.read(magic, sizeof(magic)) || std::string_view(magic, sizeof(magic)) != "vhdxfile")
        {
            err << "Error: File '" << utf8::FromPath(src) << "' does not have a valid VHDX header ('vhdxfile')\n";
            return 1;
        }
    }
    else if (extension != ".vhd")
    {
        err << (installLocation ? "Error: Expected a .vhdx or .vhd file for --import --vhd (got '"
                               : "Error: --import-in-place requires a .vhdx or .vhd file (got '")
            << utf8::FromPath(src) << "').\n";
        return 1;
    }

    DistroRecord rec{};
    rec.name = distroName;
    std::string msg;
    std::filesystem::path copiedImage;
    if (installLocation)
    {
        // Reject duplicate names before overwriting any destination disk.
        if (store.FindByName(distroName))
        {
            err << "Error: Distribution '" << distroName << "' is already registered.\n";
            return 1;
        }

        const auto installAbs = std::filesystem::absolute(*installLocation, ec);
        const auto& installDir = ec ? *installLocation : installAbs;
        copiedImage = installDir / rec.vhdFileName;
        if (!CopyFileAtomically(src, copiedImage, msg))
        {
            err << "Error: " << msg << "\n";
            return 1;
        }
        rec.basePath = MakePortableBasePath(installDir, paths.dataDir);
    }
    else
    {
        rec.basePath = MakePortableBasePath(src.parent_path(), paths.dataDir);
        rec.vhdFileName = utf8::FromPath(src.filename());
    }

    if (!store.Register(std::move(rec), /*makeDefault=*/false, &msg))
    {
        if (installLocation)
        {
            std::filesystem::remove(copiedImage, ec);
        }
        err << "Error: " << msg << "\n";
        return 1;
    }
    if (!store.Save(&msg))
    {
        err << "Error saving distro store: " << msg << "\n";
        return 1;
    }
    if (installLocation)
    {
        out << "Import in progress, this may take a few minutes.\n";
    }
    out << "The operation completed successfully.\n";
    return 0;
}

} // namespace

std::vector<OnlineDistroEntry> ParseDistributionInfoJson(std::string_view jsonContent)
{
    std::vector<OnlineDistroEntry> entries;
    std::set<std::string> seen;

    auto addEntries = [&](const nlohmann::json& items) {
        if (!items.is_array())
        {
            return;
        }
        for (const auto& item : items)
        {
            if (!item.is_object())
            {
                continue;
            }
            auto name = item.value("Name", std::string{});
            auto friendly = item.value("FriendlyName", std::string{});
            if (!name.empty() && seen.insert(ToLowerAscii(name)).second)
            {
                entries.push_back({std::move(name), std::move(friendly)});
            }
        }
    };

    try
    {
        const auto root = nlohmann::json::parse(jsonContent);
        if (auto modern = root.find("ModernDistributions"); modern != root.end() && modern->is_object())
        {
            for (const auto& family : *modern)
            {
                addEntries(family);
            }
        }
        if (auto legacy = root.find("Distributions"); legacy != root.end())
        {
            addEntries(*legacy);
        }
    }
    catch (...)
    {
        // Return any valid entries parsed so far (or empty on corrupt JSON).
    }

    return entries;
}

std::vector<OnlineDistroEntry> LoadOnlineDistros(const PortablePaths& paths)
{
    const std::filesystem::path candidates[] = {
        paths.exeDir / "distributions" / "DistributionInfo.json",
        paths.exeDir / "DistributionInfo.json",
        paths.dataDir / "DistributionInfo.json",
        std::filesystem::path("distributions") / "DistributionInfo.json",
    };

    for (const auto& cand : candidates)
    {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(cand, ec))
        {
            continue;
        }
        std::ifstream ifs(cand, std::ios::binary);
        if (!ifs.is_open())
        {
            continue;
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        auto parsed = ParseDistributionInfoJson(ss.str());
        if (!parsed.empty())
        {
            return parsed;
        }
    }

    // Built-in fallback catalog when offline / DistributionInfo.json is not adjacent.
    return {
        {"Alpine", "Alpine Linux (bundled in wsl-portable.exe)"},
        {"Ubuntu", "Ubuntu"},
        {"Ubuntu-24.04", "Ubuntu 24.04 LTS"},
        {"Debian", "Debian GNU/Linux"},
        {"kali-linux", "Kali Linux Rolling"},
        {"FedoraLinux-45", "Fedora Linux 45"},
        {"archlinux", "Arch Linux"},
        {"openSUSE-Tumbleweed", "openSUSE Tumbleweed"},
        {"AlmaLinux-10", "AlmaLinux OS 10"},
    };
}

int RunListDistros(
    const ParsedCli& cli,
    const PortablePaths& paths,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::ostream& out,
    std::ostream& err)
{
    (void)err;
    if (cli.list.online)
    {
        const auto online = LoadOnlineDistros(paths);
        out << "The following is a list of valid distributions that can be used with WSL:\n";
        out << "Use 'wsl-portable.exe --import <Name> <Dir> <File.vhdx> --vhd' to add extra VHDX images.\n\n";
        out << std::left << std::setw(28) << "NAME" << "FRIENDLY NAME\n";
        for (const auto& entry : online)
        {
            out << std::left << std::setw(28) << entry.name << entry.friendlyName << "\n";
        }
        return 0;
    }

    // Store the names in display order with the default distribution first.
    std::vector<std::string_view> names;
    const auto& defaultName = store.DefaultDistroName();
    size_t nameWidth = 10;
    for (const auto& rec : store.List())
    {
        if (cli.list.running && !IsRunning(rec.name, running))
        {
            continue;
        }
        if (EqualsIgnoreCase(rec.name, defaultName))
        {
            names.insert(names.begin(), rec.name);
        }
        else
        {
            names.push_back(rec.name);
        }
        nameWidth = std::max(nameWidth, rec.name.size() + 2);
    }

    if (names.empty())
    {
        if (!cli.list.quiet)
        {
            out << (cli.list.running ? "There are no running distributions.\n"
                                     : "WSL Portable has no registered distributions.\n");
        }
        return 0;
    }

    if (cli.list.verbose && !cli.list.quiet)
    {
        out << "  " << std::left << std::setw(static_cast<int>(nameWidth)) << "NAME"
            << std::setw(16) << "STATE" << "VERSION\n";
        for (auto name : names)
        {
            const bool isDef = EqualsIgnoreCase(name, defaultName);
            const char* state = IsRunning(name, running) ? "Running" : "Stopped";
            out << (isDef ? "* " : "  ")
                << std::left << std::setw(static_cast<int>(nameWidth)) << name
                << std::setw(16) << state
                << "2\n";
        }
        return 0;
    }

    if (!cli.list.quiet)
    {
        out << "WSL Portable Distributions:\n";
    }
    for (auto name : names)
    {
        out << name;
        if (!cli.list.quiet && EqualsIgnoreCase(name, defaultName))
        {
            out << " (Default)";
        }
        out << "\n";
    }
    return 0;
}

int RunSetDefaultDistro(
    std::string_view distroName,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err)
{
    std::string msg;
    if (!store.SetDefault(distroName, &msg))
    {
        err << "Error: " << msg << "\n";
        return 1;
    }
    if (!store.Save(&msg))
    {
        err << "Error saving distro store: " << msg << "\n";
        return 1;
    }
    out << "The operation completed successfully.\n";
    return 0;
}

int RunUnregisterDistro(
    std::string_view distroName,
    const PortablePaths& paths,
    DistroStore& store,
    const std::function<void(std::string_view)>& terminateIfRunning,
    std::ostream& out,
    std::ostream& err)
{
    const auto existing = store.FindByName(distroName);
    if (!existing.has_value())
    {
        err << "Error: Distribution '" << distroName << "' is not registered.\n";
        return 1;
    }

    if (terminateIfRunning)
    {
        terminateIfRunning(existing->name);
    }

    std::string msg;
    if (!store.Unregister(existing->name, &msg))
    {
        err << "Error: " << msg << "\n";
        return 1;
    }
    if (!store.Save(&msg))
    {
        err << "Error saving distro store: " << msg << "\n";
        return 1;
    }

    // Only delete disk data if it is managed inside <dataDir>/distros/.
    // Never delete external user directories registered via --import-in-place!
    const std::filesystem::path baseDir = existing->ResolveBasePath(paths.dataDir);
    if (IsPathStrictlyInside(baseDir, paths.distrosDir))
    {
        std::error_code ec;
        std::filesystem::remove_all(baseDir, ec);
    }

    out << "Unregistering.\nThe operation completed successfully.\n";
    return 0;
}

int RunImportInPlaceDistro(
    std::string_view distroName,
    const std::filesystem::path& vhdxPath,
    const PortablePaths& paths,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err)
{
    return ImportVhd(distroName, vhdxPath, nullptr, paths, store, out, err);
}

int RunImportDistro(
    const ImportFlags& flags,
    const PortablePaths& paths,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err)
{
    if (!flags.isVhd)
    {
        err << "Error: WSL Portable --import requires a VHDX image with '--vhd'.\n"
            << "Usage: wsl-portable.exe --import <Distro> <InstallLocation> <FileName.vhdx> --vhd\n";
        return 1;
    }

    return ImportVhd(flags.distroName, flags.filePath, &flags.installLocation, paths, store, out, err);
}

int RunExportDistro(
    const ExportFlags& flags,
    const PortablePaths& paths,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::ostream& out,
    std::ostream& err)
{
    if (!flags.isVhd && !IsVhdExtension(flags.filePath))
    {
        err << "Error: WSL Portable --export requires VHDX format ('--vhd' or '.vhdx' destination).\n"
            << "Usage: wsl-portable.exe --export <Distro> <FileName.vhdx> --vhd\n";
        return 1;
    }

    const auto rec = store.FindByName(flags.distroName);
    if (!rec.has_value())
    {
        err << "Error: Distribution '" << flags.distroName << "' is not registered.\n";
        return 1;
    }

    if (IsRunning(rec->name, running))
    {
        err << "Error: Distribution '" << rec->name
            << "' is currently running. Run 'wsl-portable.exe --terminate " << rec->name
            << "' before exporting.\n";
        return 1;
    }

    const std::filesystem::path srcVhdx = rec->ResolveVhdxPath(paths.dataDir);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(srcVhdx, ec))
    {
        err << "Error: Distribution VHDX not found at '" << utf8::FromPath(srcVhdx) << "'\n";
        return 1;
    }

    std::string copyErr;
    if (!CopyFileAtomically(srcVhdx, flags.filePath, copyErr))
    {
        err << "Error: " << copyErr << "\n";
        return 1;
    }

    out << "Export in progress, this may take a few minutes.\nThe operation completed successfully.\n";
    return 0;
}

int RunPrintStatus(
    const PortablePaths& paths,
    const PortableConfig& config,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::string_view guestKernelVersion,
    std::ostream& out,
    std::string_view activeBackend)
{
    const auto def = store.FindDefault();
    const auto kernel = paths.ResolveKernel();
    const auto initrd = paths.ResolveInitrd();
    const auto portableInitrd = paths.ResolvePortableInitrd();
    const auto qemuBin = paths.ResolveQemuBinary();

    auto assetStatus = [](const ResolvedAsset& a) -> const char* {
        if (!a.exists)
        {
            return " (not extracted)";
        }
        return a.isSidecar ? " (sidecar)" : " (ready)";
    };

    out << "Default Distribution: " << (def.has_value() ? def->name : "(none)") << "\n";
    out << "Default Version: 2\n";
    out << "Configured Backend: " << ToString(config.backend) << "\n";
    if (!activeBackend.empty())
    {
        out << "Active Backend: " << activeBackend << "\n";
    }
    out << "Data Directory: " << utf8::FromPath(paths.dataDir)
        << (paths.usedFallbackDataDir ? " (fallback)" : "") << "\n";
    out << "Config File: " << utf8::FromPath(paths.configPath) << "\n";
    out << "Networking Mode: " << ToString(config.networkingMode) << "\n";
    out << "Localhost Forwarding: " << (config.localhostForwarding ? "enabled" : "disabled") << "\n";
    out << "DrvFs (/mnt/*): " << (config.drvfs ? "enabled" : "disabled") << "\n";
    out << "Kernel: " << utf8::FromPath(config.kernel.has_value() ? *config.kernel : kernel.path)
        << assetStatus(kernel) << "\n";
    out << "Portable Initrd (user): " << utf8::FromPath(portableInitrd.path)
        << assetStatus(portableInitrd) << "\n";
    out << "QEMU Runtime (user): " << utf8::FromPath(qemuBin.path)
        << assetStatus(qemuBin) << "\n";
    out << "HCS Initrd (hcs): " << utf8::FromPath(initrd.path)
        << assetStatus(initrd) << "\n";
    out << "VM State: " << (running.empty() ? "Stopped" : "Running") << "\n";
    if (!guestKernelVersion.empty())
    {
        out << "Guest Kernel: " << guestKernelVersion << "\n";
    }
    out << "Registered Distributions: " << store.List().size()
        << " (Running: " << running.size() << ")\n";
    return 0;
}

} // namespace wsl::portable::cli
