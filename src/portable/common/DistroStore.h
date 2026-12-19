// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "PortablePaths.h"
#include "WslProtocolTypes.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable {

struct DistroRecord
{
    proto::Guid guid{};
    std::string name;
    // Relative to portable dataDir (e.g. "distros/default") for full USB/folder portability,
    // or an absolute path if registered externally.
    std::string basePath;
    std::string vhdFileName = "ext4.vhdx";
    uint32_t defaultUid = 0;
    uint32_t flags = proto::kDistroFlagsDefaultWsl2;
    std::vector<std::string> defaultEnvironment;

    std::filesystem::path ResolveBasePath(const std::filesystem::path& dataDir) const;
    std::filesystem::path ResolveVhdxPath(const std::filesystem::path& dataDir) const;
};

std::vector<std::string> DefaultLinuxEnvironment();
proto::Guid GenerateRandomGuid();

class DistroStore
{
public:
    explicit DistroStore(std::filesystem::path jsonPath);

    const std::filesystem::path& Path() const noexcept
    {
        return m_jsonPath;
    }

    // Loads distros.json if present. Missing file is treated as an empty store (returns true).
    bool Load(std::string* errorOut = nullptr);

    // Atomically writes distros.json via temp file + replace.
    bool Save(std::string* errorOut = nullptr) const;

    // Ensures a default distro record exists (typically "Alpine" at "distros/default/ext4.vhdx").
    // Returns true if a new record was created.
    bool EnsureDefaultDistro(
        std::string_view name = "Alpine",
        std::string_view basePath = "distros/default",
        std::string_view vhdFileName = "ext4.vhdx",
        uint32_t defaultUid = 0);

    const std::vector<DistroRecord>& List() const noexcept
    {
        return m_distros;
    }

    const std::string& DefaultDistroName() const noexcept
    {
        return m_defaultDistro;
    }

    std::optional<DistroRecord> FindByName(std::string_view name) const;
    std::optional<DistroRecord> FindByGuid(const proto::Guid& guid) const;
    std::optional<DistroRecord> FindDefault() const;

    // Registers a new distribution. Fails if a distribution with the same name (case-insensitive) exists.
    bool Register(DistroRecord record, bool makeDefault = false, std::string* errorOut = nullptr);

    // Unregisters a distribution by name (case-insensitive). Updates defaultDistro if needed.
    bool Unregister(std::string_view name, std::string* errorOut = nullptr);

    bool SetDefault(std::string_view name, std::string* errorOut = nullptr);
    bool UpdateDefaultUid(std::string_view name, uint32_t uid, std::string* errorOut = nullptr);

private:
    std::filesystem::path m_jsonPath;
    std::string m_defaultDistro;
    std::vector<DistroRecord> m_distros;
};

} // namespace wsl::portable
