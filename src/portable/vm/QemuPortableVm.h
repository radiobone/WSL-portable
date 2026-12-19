// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/PortablePaths.h"
#include "../common/Utf8.h"

#include <filesystem>
#include <memory>
#include <string>

namespace wsl::portable::vm {

// Factory creating the zero-admin user-mode QEMU IPortableVm implementation
// (uses WHPX when available on Windows with automatic TCG fallback; works on POSIX for live E2E tests).
std::unique_ptr<wsl::portable::IPortableVm> CreateQemuPortableVm();

// Resolves bundled or sidecar zero-admin QEMU runtime assets:
//   - qemu-system-x86_64(.exe)
//   - firmware directory containing bios-256k.bin + linuxboot_dma.bin
//   - portable guest initrd (initrd-portable.img)
// Returns true iff all required runtime assets exist on disk.
inline bool HasQemuRuntime(
    const wsl::portable::PortablePaths& paths,
    std::string& qemuExeOut,
    std::string& firmwareDirOut,
    std::string& initrdOut)
{
    qemuExeOut.clear();
    firmwareDirOut.clear();
    initrdOut.clear();

    const auto initrd = paths.ResolvePortableInitrd();
    if (!initrd.exists)
    {
        return false;
    }

    const auto qemuExe = paths.ResolveQemuBinary();
#if defined(_WIN32)
    const auto bios = paths.ResolveRuntimeAsset("qemu/bios-256k.bin");
    const auto linuxBoot = paths.ResolveRuntimeAsset("qemu/linuxboot_dma.bin");
    if (!qemuExe.exists || !bios.exists || !linuxBoot.exists)
    {
        return false;
    }
    const auto& qemuPath = qemuExe.path;
    const auto fwDir = bios.path.parent_path();
#else
    std::error_code ec;
    std::filesystem::path qemuPath;
    if (qemuExe.exists)
    {
        qemuPath = qemuExe.path;
    }
    else
    {
        const std::filesystem::path candidates[] = {
            "/opt/homebrew/bin/qemu-system-x86_64",
            "/usr/local/bin/qemu-system-x86_64",
            "/usr/bin/qemu-system-x86_64",
        };
        for (const auto& c : candidates)
        {
            if (std::filesystem::is_regular_file(c, ec))
            {
                qemuPath = c;
                break;
            }
        }
    }
    if (qemuPath.empty())
    {
        return false;
    }

    std::filesystem::path fwDir;
    if (const auto bios = paths.ResolveRuntimeAsset("qemu/bios-256k.bin"); bios.exists)
    {
        fwDir = bios.path.parent_path();
    }
    else
    {
        const std::filesystem::path fwCandidates[] = {
            "/opt/homebrew/share/qemu",
            "/usr/local/share/qemu",
            "/usr/share/qemu",
            "/usr/share/seabios",
        };
        for (const auto& d : fwCandidates)
        {
            if (std::filesystem::is_regular_file(d / "bios-256k.bin", ec))
            {
                fwDir = d;
                break;
            }
        }
    }
#endif

    qemuExeOut = utf8::FromPathStrict(qemuPath);
    firmwareDirOut = utf8::FromPathStrict(fwDir);
    initrdOut = utf8::FromPathStrict(initrd.path);
    return true;
}

} // namespace wsl::portable::vm
