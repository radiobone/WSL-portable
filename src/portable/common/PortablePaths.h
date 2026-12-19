// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace wsl::portable {

struct ResolvedAsset
{
    std::filesystem::path path;
    bool isSidecar = false;
    bool exists = false;
};

struct PathResolveOptions
{
    // Highest priority: explicit --data-dir CLI override.
    std::optional<std::filesystem::path> dataDirOverride;

    // Optional overrides primarily for deterministic host unit testing.
    std::optional<std::filesystem::path> exePathOverride;
    std::optional<std::string> envDataDirOverride;
    std::optional<std::filesystem::path> localAppDataOverride;
    // Custom writability check for `<exe_dir>` / `<exe_dir>/wsl-portable-data`.
    std::function<bool(const std::filesystem::path&)> isWritableOverride;
};

struct PortablePaths
{
    std::filesystem::path exePath;
    std::filesystem::path exeDir;
    std::filesystem::path dataDir;
    std::filesystem::path runtimeDir;
    std::filesystem::path distrosDir;
    std::filesystem::path tmpDir;
    std::filesystem::path distrosJsonPath;
    std::filesystem::path configPath;
    std::filesystem::path payloadManifestPath;

    // Lowercase 16-hex-char identifier derived from SHA-256 of canonicalized dataDir.
    std::string instanceHash;
    // Windows named pipe and local mutex names scoped to this portable data directory.
    std::string pipeName;
    std::string mutexName;

    // True if dataDir fell back to %LOCALAPPDATA%\wsl-portable (exeDir was not writable).
    bool usedFallbackDataDir = false;

    // Sidecar-first asset lookup: checks <exeDir>/<file>, <exeDir>/runtime/<file>,
    // <exeDir>/tools/<file> before <dataDir>/runtime/<file>. Supports nested relative paths
    // such as "qemu/qemu-system-x86_64.exe" or "initrd-portable.img".
    ResolvedAsset ResolveKernel() const;
    ResolvedAsset ResolveInitrd() const;
    ResolvedAsset ResolvePortableInitrd() const;
    ResolvedAsset ResolveQemuBinary() const;
    ResolvedAsset ResolveRuntimeAsset(std::string_view fileName) const;

    // Resolves <dataDir>/distros/<sanitizedName> and <dataDir>/distros/<sanitizedName>/ext4.vhdx.
    std::filesystem::path DistroDir(std::string_view distroName) const;
    std::filesystem::path DistroVhdxPath(std::string_view distroName, std::string_view vhdFileName = "ext4.vhdx") const;

    // Creates dataDir, runtimeDir, distrosDir, and tmpDir if missing.
    bool EnsureDirectories(std::string* errorOut = nullptr) const;
};

// A unique sibling keeps the write and atomic replacement on the same volume.
// CommitTempFile consumes the temporary file, including on replacement failure.
std::filesystem::path SiblingTempPath(const std::filesystem::path& target, uint64_t sequence);
bool CommitTempFile(const std::filesystem::path& tmp, const std::filesystem::path& target, std::string* errorOut);

// Atomically writes UTF-8/binary content to `targetPath` via a sibling temp file + atomic replace.
bool AtomicWriteFile(const std::filesystem::path& targetPath, std::string_view content, std::string* errorOut = nullptr);

std::filesystem::path GetCurrentExecutablePath();
bool IsDirectoryWritable(const std::filesystem::path& dir);
std::string SanitizeDistroDirName(std::string_view name);
std::string ComputeInstanceHash(const std::filesystem::path& dataDir);

PortablePaths ResolvePortablePaths(const PathResolveOptions& options = {});

} // namespace wsl::portable
