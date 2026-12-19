// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "DistroStore.h"
#include "StringUtils.h"

#include "../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <random>
#include <system_error>

namespace wsl::portable {

namespace {

// Keep lookups by reference inside the store. Public queries return snapshots.
auto FindDistro(auto& distros, std::string_view name)
{
    return std::find_if(distros.begin(), distros.end(), [name](const DistroRecord& distro) {
        return EqualsIgnoreCase(distro.name, name);
    });
}

bool DistroNotFound(std::string_view name, std::string* errorOut)
{
    if (errorOut)
    {
        *errorOut = "Distribution '" + std::string(name) + "' not found";
    }
    return false;
}

} // namespace

std::vector<std::string> DefaultLinuxEnvironment()
{
    return {
        "HOSTTYPE=x86_64",
        "LANG=en_US.UTF-8",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "TERM=xterm-256color",
    };
}

proto::Guid GenerateRandomGuid()
{
    std::random_device rd;
    const uint64_t timeSeed =
        static_cast<uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    std::seed_seq seq{rd(), rd(), static_cast<uint32_t>(timeSeed & 0xFFFFFFFFu), static_cast<uint32_t>(timeSeed >> 32)};
    std::mt19937_64 rng(seq);

    const uint64_t hi = rng();
    const uint64_t lo = rng();

    proto::Guid g{};
    g.Data1 = static_cast<uint32_t>(hi >> 32);
    g.Data2 = static_cast<uint16_t>((hi >> 16) & 0xFFFFu);
    g.Data3 = static_cast<uint16_t>((hi & 0x0FFFu) | 0x4000u); // RFC 4122 version 4
    for (int i = 0; i < 8; ++i)
    {
        g.Data4[i] = static_cast<uint8_t>((lo >> (56 - i * 8)) & 0xFFu);
    }
    g.Data4[0] = static_cast<uint8_t>((g.Data4[0] & 0x3Fu) | 0x80u); // RFC 4122 variant 1
    return g;
}

std::filesystem::path DistroRecord::ResolveBasePath(const std::filesystem::path& dataDir) const
{
    // operator/ preserves an absolute external registration.
    return dataDir / basePath;
}

std::filesystem::path DistroRecord::ResolveVhdxPath(const std::filesystem::path& dataDir) const
{
    return ResolveBasePath(dataDir) / (vhdFileName.empty() ? "ext4.vhdx" : vhdFileName);
}

DistroStore::DistroStore(std::filesystem::path jsonPath) : m_jsonPath(std::move(jsonPath))
{
}

bool DistroStore::Load(std::string* errorOut)
{
    m_distros.clear();
    m_defaultDistro.clear();

    std::error_code ec;
    if (!std::filesystem::exists(m_jsonPath, ec))
    {
        return true;
    }

    std::ifstream ifs(m_jsonPath, std::ios::binary);
    if (!ifs.is_open())
    {
        if (errorOut)
        {
            *errorOut = "Failed to open distro store '" + m_jsonPath.string() + "'";
        }
        return false;
    }

    nlohmann::json root;
    try
    {
        ifs >> root;
    }
    catch (const std::exception& ex)
    {
        if (errorOut)
        {
            *errorOut = std::string("Failed to parse distro store JSON: ") + ex.what();
        }
        return false;
    }

    if (!root.is_object())
    {
        if (errorOut)
        {
            *errorOut = "Invalid distro store JSON: root must be an object";
        }
        return false;
    }

    if (auto it = root.find("defaultDistro"); it != root.end() && it->is_string())
    {
        m_defaultDistro = it->get<std::string>();
    }

    if (auto entries = root.find("distros"); entries != root.end() && entries->is_array())
    {
        for (const auto& item : *entries)
        {
            if (!item.is_object())
            {
                continue;
            }

            DistroRecord rec{};
            rec.name = item.value("name", std::string{});
            if (rec.name.empty())
            {
                continue;
            }

            const auto guid = proto::Guid::FromString(item.value("guid", std::string{}));
            rec.guid = guid ? *guid : GenerateRandomGuid();
            rec.basePath = item.value("basePath", std::string{});
            rec.vhdFileName = item.value("vhdFileName", std::string("ext4.vhdx"));
            rec.defaultUid = item.value("defaultUid", 0u);
            rec.flags = item.value("flags", proto::kDistroFlagsDefaultWsl2);

            if (auto env = item.find("defaultEnvironment"); env != item.end() && env->is_array())
            {
                for (const auto& envItem : *env)
                {
                    if (envItem.is_string())
                    {
                        rec.defaultEnvironment.push_back(envItem.get<std::string>());
                    }
                }
            }
            if (rec.defaultEnvironment.empty())
            {
                rec.defaultEnvironment = DefaultLinuxEnvironment();
            }

            m_distros.push_back(std::move(rec));
        }
    }

    // If defaultDistro is unset or stale, fall back to the first registered distro.
    if (!m_distros.empty() && FindDistro(m_distros, m_defaultDistro) == m_distros.end())
    {
        m_defaultDistro = m_distros.front().name;
    }

    return true;
}

bool DistroStore::Save(std::string* errorOut) const
{
    auto entries = nlohmann::json::array();
    for (const auto& rec : m_distros)
    {
        entries.push_back({
            {"guid", rec.guid.ToString(true)},
            {"name", rec.name},
            {"basePath", rec.basePath},
            {"vhdFileName", rec.vhdFileName},
            {"defaultUid", rec.defaultUid},
            {"flags", rec.flags},
            {"defaultEnvironment", rec.defaultEnvironment},
        });
    }
    const nlohmann::json root{{"version", 1}, {"defaultDistro", m_defaultDistro}, {"distros", std::move(entries)}};
    return AtomicWriteFile(m_jsonPath, root.dump(2) + "\n", errorOut);
}

bool DistroStore::EnsureDefaultDistro(
    std::string_view name,
    std::string_view basePath,
    std::string_view vhdFileName,
    uint32_t defaultUid)
{
    if (!m_distros.empty())
    {
        if (m_defaultDistro.empty() || FindDistro(m_distros, m_defaultDistro) == m_distros.end())
        {
            m_defaultDistro = m_distros.front().name;
        }
        return false;
    }

    DistroRecord rec{};
    rec.guid = GenerateRandomGuid();
    rec.name = name;
    rec.basePath = basePath;
    rec.vhdFileName = vhdFileName;
    rec.defaultUid = defaultUid;
    rec.defaultEnvironment = DefaultLinuxEnvironment();

    m_distros.push_back(std::move(rec));
    m_defaultDistro = m_distros.back().name;
    return true;
}

std::optional<DistroRecord> DistroStore::FindByName(std::string_view name) const
{
    if (name.empty())
    {
        return std::nullopt;
    }
    const auto it = FindDistro(m_distros, name);
    return it == m_distros.end() ? std::nullopt : std::optional<DistroRecord>(*it);
}

std::optional<DistroRecord> DistroStore::FindByGuid(const proto::Guid& guid) const
{
    for (const auto& rec : m_distros)
    {
        if (rec.guid == guid)
        {
            return rec;
        }
    }
    return std::nullopt;
}

std::optional<DistroRecord> DistroStore::FindDefault() const
{
    if (auto found = FindByName(m_defaultDistro))
    {
        return found;
    }
    if (!m_distros.empty())
    {
        return m_distros.front();
    }
    return std::nullopt;
}

bool DistroStore::Register(DistroRecord record, bool makeDefault, std::string* errorOut)
{
    if (record.name.empty())
    {
        if (errorOut)
        {
            *errorOut = "Distribution name cannot be empty";
        }
        return false;
    }
    if (FindDistro(m_distros, record.name) != m_distros.end())
    {
        if (errorOut)
        {
            *errorOut = "Distribution '" + record.name + "' is already registered";
        }
        return false;
    }

    if (record.guid.IsZero())
    {
        record.guid = GenerateRandomGuid();
    }
    if (record.vhdFileName.empty())
    {
        record.vhdFileName = "ext4.vhdx";
    }
    if (record.defaultEnvironment.empty())
    {
        record.defaultEnvironment = DefaultLinuxEnvironment();
    }

    m_distros.push_back(std::move(record));
    if (makeDefault || m_defaultDistro.empty())
    {
        m_defaultDistro = m_distros.back().name;
    }
    return true;
}

bool DistroStore::Unregister(std::string_view name, std::string* errorOut)
{
    const auto it = FindDistro(m_distros, name);
    if (it == m_distros.end())
    {
        return DistroNotFound(name, errorOut);
    }
    const bool wasDefault = EqualsIgnoreCase(m_defaultDistro, it->name);
    m_distros.erase(it);
    if (wasDefault)
    {
        m_defaultDistro = m_distros.empty() ? std::string{} : m_distros.front().name;
    }
    return true;
}

bool DistroStore::SetDefault(std::string_view name, std::string* errorOut)
{
    const auto it = FindDistro(m_distros, name);
    if (name.empty() || it == m_distros.end())
    {
        return DistroNotFound(name, errorOut);
    }
    m_defaultDistro = it->name;
    return true;
}

bool DistroStore::UpdateDefaultUid(std::string_view name, uint32_t uid, std::string* errorOut)
{
    const auto it = FindDistro(m_distros, name);
    if (it == m_distros.end())
    {
        return DistroNotFound(name, errorOut);
    }
    it->defaultUid = uid;
    return true;
}

} // namespace wsl::portable
