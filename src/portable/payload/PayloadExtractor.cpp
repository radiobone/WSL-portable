// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "PayloadExtractor.h"

#include "../third_party/nlohmann/json.hpp"
#include "../third_party/zstd/zstd.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <fstream>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <system_error>

namespace wsl::portable::payload {

namespace {

constexpr size_t kStreamChunkSize = 128 * 1024;

struct ManifestRecord
{
    std::string sha256Hex;
    uint64_t size = 0;

    bool operator==(const ManifestRecord&) const = default;
};

using ManifestMap = std::map<std::string, ManifestRecord>;

ManifestMap LoadManifest(const std::filesystem::path& path)
{
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs)
    {
        return {};
    }

    try
    {
        nlohmann::json root;
        ifs >> root;
        const auto entries = root.find("entries");
        if (entries == root.end() || !entries->is_object())
        {
            return {};
        }

        ManifestMap map;
        for (auto it = entries->begin(); it != entries->end(); ++it)
        {
            if (!it->is_object())
            {
                continue;
            }
            ManifestRecord rec{it->value("sha256", std::string{}), it->value("size", 0ull)};
            if (rec.sha256Hex.size() == 2 * kSha256Size)
            {
                map.emplace(it.key(), std::move(rec));
            }
        }
        return map;
    }
    catch (...)
    {
        // A corrupt manifest must not cause any runtime files to be skipped.
        return {};
    }
}

void SaveManifest(const std::filesystem::path& path, const ManifestMap& map)
{
    nlohmann::json entries = nlohmann::json::object();
    for (const auto& [name, rec] : map)
    {
        entries[name] = {{"sha256", rec.sha256Hex}, {"size", rec.size}};
    }
    const nlohmann::json root{{"version", 1}, {"entries", std::move(entries)}};
    AtomicWriteFile(path, root.dump(2) + "\n");
}

Result<void> ExtractEntryToStream(
    std::ifstream& archive,
    uint64_t absoluteDataOffset,
    const ArchiveEntryInfo& entry,
    std::ofstream& out,
    const ExtractOptions& options)
{
    archive.clear();
    if (!archive.seekg(static_cast<std::streamoff>(absoluteDataOffset), std::ios::beg))
    {
        return Result<void>::Fail(ErrorCode::IoError, "Failed to seek to payload entry '" + entry.name + "'");
    }

    // InspectArchive has already checked the compression mode and raw entry sizes.
    std::unique_ptr<ZSTD_DStream, decltype(&ZSTD_freeDStream)> decoder(nullptr, ZSTD_freeDStream);
    std::vector<char> decoded;
    if (entry.compression == CompressionType::Zstd)
    {
        decoder.reset(ZSTD_createDStream());
        if (!decoder)
        {
            return Result<void>::Fail(ErrorCode::InternalError, "Failed to allocate ZSTD_DStream");
        }
        const size_t initRet = ZSTD_initDStream(decoder.get());
        if (ZSTD_isError(initRet))
        {
            return Result<void>::Fail(
                ErrorCode::InternalError,
                std::string("ZSTD_initDStream failed: ") + ZSTD_getErrorName(initRet));
        }
        decoded.resize(std::max(kStreamChunkSize, ZSTD_DStreamOutSize()));
    }

    Sha256 hasher;
    uint64_t totalWritten = 0;
    const auto writeChunk = [&](const char* data, size_t size) {
        if (!out.write(data, static_cast<std::streamsize>(size)))
        {
            return false;
        }
        hasher.Update(data, size);
        totalWritten += size;
        if (options.onProgress)
        {
            options.onProgress(entry.name, totalWritten, entry.uncompressedSize);
        }
        return true;
    };

    std::vector<char> buffer(kStreamChunkSize);
    uint64_t remaining = entry.compressedSize;
    size_t lastRet = decoder ? 1 : 0; // Even an empty zstd entry must contain a complete frame.
    while (remaining > 0)
    {
        const size_t count = static_cast<size_t>(std::min<uint64_t>(remaining, buffer.size()));
        if (!archive.read(buffer.data(), static_cast<std::streamsize>(count)))
        {
            return Result<void>::Fail(
                ErrorCode::CorruptPayload,
                std::string("Unexpected EOF reading ") + (decoder ? "zstd" : "raw") + " entry '" + entry.name + "'");
        }
        remaining -= count;

        if (!decoder)
        {
            if (!writeChunk(buffer.data(), count))
            {
                return Result<void>::Fail(ErrorCode::IoError, "I/O error writing extracted entry '" + entry.name + "'");
            }
            continue;
        }

        ZSTD_inBuffer input{buffer.data(), count, 0};
        while (input.pos < input.size)
        {
            ZSTD_outBuffer output{decoded.data(), decoded.size(), 0};
            lastRet = ZSTD_decompressStream(decoder.get(), &output, &input);
            if (ZSTD_isError(lastRet))
            {
                return Result<void>::Fail(
                    ErrorCode::CorruptPayload,
                    "Zstd decompression error for '" + entry.name + "': " + ZSTD_getErrorName(lastRet));
            }
            if (output.pos > entry.uncompressedSize - totalWritten)
            {
                return Result<void>::Fail(
                    ErrorCode::CorruptPayload,
                    "Decompressed size exceeds declared uncompressed_size for '" + entry.name + "'");
            }
            if (output.pos && !writeChunk(decoded.data(), output.pos))
            {
                return Result<void>::Fail(ErrorCode::IoError, "I/O error writing decompressed entry '" + entry.name + "'");
            }
        }
    }

    if (lastRet != 0)
    {
        return Result<void>::Fail(ErrorCode::CorruptPayload, "Truncated zstd frame in entry '" + entry.name + "'");
    }

    if (totalWritten != entry.uncompressedSize)
    {
        return Result<void>::Fail(
            ErrorCode::CorruptPayload,
            "Size mismatch for entry '" + entry.name + "': got " + std::to_string(totalWritten) +
                ", expected " + std::to_string(entry.uncompressedSize));
    }

    const Sha256Digest actualDigest = hasher.Finalize();
    if (actualDigest != entry.sha256)
    {
        return Result<void>::Fail(
            ErrorCode::CorruptPayload,
            "SHA-256 mismatch for entry '" + entry.name + "': got " + Sha256::ToHex(actualDigest) +
                ", expected " + Sha256::ToHex(entry.sha256));
    }

    if (!out.flush())
    {
        return Result<void>::Fail(ErrorCode::IoError, "Failed to flush extracted entry '" + entry.name + "'");
    }
    return Result<void>::Success();
}

Sha256Digest FooterDigest(std::span<const uint8_t> table, const uint8_t* footer)
{
    Sha256 hash;
    hash.Update(table);
    hash.Update(footer, kFooterHashedPrefixSize);
    return hash.Finalize();
}

} // namespace

Result<ArchiveInfo> PayloadExtractor::InspectArchive(const std::filesystem::path& archivePath)
{
    std::error_code ec;
    const uint64_t fileSize = std::filesystem::file_size(archivePath, ec);
    if (ec)
    {
        return Result<ArchiveInfo>::Fail(ErrorCode::NotFound, "Cannot stat archive '" + archivePath.string() + "': " + ec.message());
    }

    if (fileSize < sizeof(PayloadFooter))
    {
        return Result<ArchiveInfo>::Success({});
    }

    std::ifstream file(archivePath, std::ios::binary);
    if (!file)
    {
        return Result<ArchiveInfo>::Fail(ErrorCode::IoError, "Cannot open archive '" + archivePath.string() + "'");
    }

    uint8_t footerRaw[sizeof(PayloadFooter)]{};
    const uint64_t footerStart = fileSize - sizeof(PayloadFooter);
    file.seekg(static_cast<std::streamoff>(footerStart), std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(footerRaw), sizeof(footerRaw)))
    {
        return Result<ArchiveInfo>::Fail(ErrorCode::IoError, "Failed to read payload footer");
    }

    const PayloadFooter footer = DeserializeFooter(footerRaw);
    if (std::memcmp(footer.magic, kPayloadMagic.data(), kPayloadMagic.size()) != 0)
    {
        return Result<ArchiveInfo>::Success({});
    }

    const auto corrupt = [](std::string message) {
        return Result<ArchiveInfo>::Fail(ErrorCode::CorruptPayload, std::move(message));
    };
    if (footer.version != kPayloadVersion)
    {
        return corrupt("Unsupported payload version " + std::to_string(footer.version));
    }

    if (footer.entry_count == 0 || footer.entry_count > kMaxPayloadEntries)
    {
        return corrupt("Invalid payload entry_count " + std::to_string(footer.entry_count));
    }

    if (footer.payload_offset > footerStart || footer.payload_size != (footerStart - footer.payload_offset))
    {
        return corrupt("Payload offset/size out of bounds");
    }

    const size_t tableSize = footer.entry_count * sizeof(PayloadEntry);
    if (tableSize > footer.payload_size)
    {
        return corrupt("Entry table exceeds payload_size");
    }

    const uint64_t dataRegionSize = footer.payload_size - tableSize;
    std::vector<uint8_t> tableBytes(tableSize);
    file.seekg(static_cast<std::streamoff>(footerStart - tableSize), std::ios::beg);
    if (!file.read(reinterpret_cast<char*>(tableBytes.data()), static_cast<std::streamsize>(tableSize)))
    {
        return corrupt("Failed to read payload entry table");
    }

    ArchiveInfo info{};
    info.footerSha256 = std::to_array(footer.footer_sha256);
    if (FooterDigest(tableBytes, footerRaw) != info.footerSha256)
    {
        return corrupt("Payload footer SHA-256 verification failed");
    }

    info.hasPayload = true;
    info.version = footer.version;
    info.payloadOffset = footer.payload_offset;
    info.payloadSize = footer.payload_size;
    info.entries.reserve(footer.entry_count);

    std::set<std::string> seenNames;
    for (size_t offset = 0; offset < tableSize; offset += sizeof(PayloadEntry))
    {
        const auto rawEntry = DeserializeEntry(tableBytes.data() + offset);
        const auto nul = std::find(std::begin(rawEntry.name), std::end(rawEntry.name), '\0');
        if (nul == std::end(rawEntry.name))
        {
            return corrupt("Entry name is not NUL-terminated");
        }

        std::string name(rawEntry.name, nul);
        if (!IsSafeRelativeEntryPath(name))
        {
            return corrupt("Unsafe payload entry path '" + name + "'");
        }
        if (!seenNames.insert(name).second)
        {
            return corrupt("Duplicate payload entry '" + name + "'");
        }

        const auto compression = static_cast<CompressionType>(rawEntry.compression);
        if (compression != CompressionType::Raw && compression != CompressionType::Zstd)
        {
            return corrupt("Unsupported compression mode for '" + name + "'");
        }

        if (compression == CompressionType::Raw && rawEntry.compressed_size != rawEntry.uncompressed_size)
        {
            return corrupt("Raw entry '" + name + "' has mismatched compressed/uncompressed sizes");
        }

        if (rawEntry.data_offset > dataRegionSize || rawEntry.compressed_size > dataRegionSize - rawEntry.data_offset)
        {
            return corrupt("Entry '" + name + "' data range exceeds payload region");
        }

        info.entries.push_back({
            std::move(name),
            compression,
            rawEntry.flags,
            rawEntry.data_offset,
            rawEntry.compressed_size,
            rawEntry.uncompressed_size,
            std::to_array(rawEntry.sha256),
        });
    }

    return Result<ArchiveInfo>::Success(std::move(info));
}

bool IsSafeRelativeEntryPath(std::string_view path) noexcept
{
    if (path.size() >= kEntryNameSize || path.find_first_of(R"(\:*?"<>|)") != std::string_view::npos ||
        std::any_of(path.begin(), path.end(), [](unsigned char c) { return c < 0x20; }))
    {
        return false;
    }

    // Empty components also reject empty, absolute, and trailing-slash paths.
    for (;;)
    {
        const auto slash = path.find('/');
        const auto segment = path.substr(0, slash);
        if (segment.empty() || segment == "." || segment == "..")
        {
            return false;
        }
        if (slash == std::string_view::npos)
        {
            return true;
        }
        path.remove_prefix(slash + 1);
    }
}

Result<ExtractReport> PayloadExtractor::ExtractAll(
    const std::filesystem::path& archivePath,
    const PortablePaths& paths,
    const ExtractOptions& options)
{
    auto inspected = InspectArchive(archivePath);
    if (!inspected)
    {
        return Result<ExtractReport>::Fail(inspected.Error());
    }

    const auto& info = inspected.Value();
    if (!info.hasPayload)
    {
        return Result<ExtractReport>::Success({});
    }

    std::string dirErr;
    if (!paths.EnsureDirectories(&dirErr))
    {
        return Result<ExtractReport>::Fail(ErrorCode::IoError, std::move(dirErr));
    }

    ExtractReport report{};
    report.hasPayload = true;
    auto manifest = LoadManifest(paths.payloadManifestPath);

    // Warm starts can read the manifest and archive with just one available handle.
    std::ifstream archive(archivePath, std::ios::binary);
    if (!archive)
    {
        return Result<ExtractReport>::Fail(ErrorCode::IoError, "Cannot open archive '" + archivePath.string() + "'");
    }

    constexpr std::string_view kRuntimePrefix = "runtime/";
    for (const auto& entry : info.entries)
    {
        const std::string_view name = entry.name;
        if (options.respectSidecars && name.starts_with(kRuntimePrefix) &&
            paths.ResolveRuntimeAsset(name.substr(kRuntimePrefix.size())).isSidecar)
        {
            report.skippedSidecar.push_back(entry.name);
            continue;
        }

        const auto targetPath = paths.dataDir / std::filesystem::path(name).make_preferred();
        std::error_code ec;
        const bool canReuse = std::filesystem::is_regular_file(targetPath, ec) && !options.forceReextract;

        // Keep mutable user data (e.g. ext4.vhdx) unless re-extraction was explicitly requested.
        if (canReuse && (entry.flags & kEntryFlagExtractOnce) != 0)
        {
            report.skippedExisting.push_back(entry.name);
            continue;
        }

        ManifestRecord expected{Sha256::ToHex(entry.sha256), entry.uncompressedSize};
        if (canReuse)
        {
            const auto it = manifest.find(entry.name);
            if (it != manifest.end() && it->second == expected &&
                std::filesystem::file_size(targetPath, ec) == expected.size && !ec)
            {
                report.skippedUpToDate.push_back(entry.name);
                continue;
            }
        }

        if (targetPath.has_parent_path())
        {
            std::filesystem::create_directories(targetPath.parent_path(), ec);
            if (ec)
            {
                return Result<ExtractReport>::Fail(
                    ErrorCode::IoError,
                    "Failed to create parent directory for '" + targetPath.string() + "': " + ec.message());
            }
        }

        static std::atomic<uint64_t> sequence{0};
        const auto tmpPath = SiblingTempPath(targetPath, sequence++);
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out)
        {
            return Result<ExtractReport>::Fail(ErrorCode::IoError, "Failed to create temp file '" + tmpPath.string() + "'");
        }

        auto result = ExtractEntryToStream(archive, info.payloadOffset + entry.dataOffset, entry, out, options);
        out.close();
        if (!result)
        {
            std::filesystem::remove(tmpPath, ec);
            return Result<ExtractReport>::Fail(result.Error());
        }

        std::string reason;
        if (!CommitTempFile(tmpPath, targetPath, &reason))
        {
            return Result<ExtractReport>::Fail(
                ErrorCode::IoError, "Failed to place extracted file '" + targetPath.string() + "': " + reason);
        }

        manifest[entry.name] = std::move(expected);
        report.extracted.push_back(entry.name);
    }

    if (!report.extracted.empty())
    {
        SaveManifest(paths.payloadManifestPath, manifest);
    }

    return Result<ExtractReport>::Success(std::move(report));
}

Result<ExtractReport> PayloadExtractor::ExtractFromCurrentExecutable(
    const PortablePaths& paths,
    const ExtractOptions& options)
{
    const auto exePath = paths.exePath.empty() ? GetCurrentExecutablePath() : paths.exePath;
    if (exePath.empty())
    {
        return Result<ExtractReport>::Fail(ErrorCode::InternalError, "Unable to determine current executable path");
    }
    return ExtractAll(exePath, paths, options);
}

Result<void> WriteOverlayArchive(
    const std::filesystem::path& outputPath,
    std::span<const uint8_t> pePrefix,
    const std::vector<PackInputEntry>& entries)
{
    if (entries.empty() || entries.size() > kMaxPayloadEntries)
    {
        return Result<void>::Fail(ErrorCode::InvalidArgument, "Invalid entry count for overlay archive");
    }

    std::error_code ec;
    if (outputPath.has_parent_path())
    {
        std::filesystem::create_directories(outputPath.parent_path(), ec);
    }

    std::ofstream ofs(outputPath, std::ios::binary | std::ios::trunc);
    if (!ofs)
    {
        return Result<void>::Fail(ErrorCode::IoError, "Cannot open output archive '" + outputPath.string() + "'");
    }

    const auto write = [&](std::span<const uint8_t> bytes) {
        if (!bytes.empty())
        {
            ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
    };
    write(pePrefix);

    uint64_t dataSize = 0;
    std::vector<uint8_t> tableBytes(entries.size() * sizeof(PayloadEntry));
    for (size_t i = 0; i < entries.size(); ++i)
    {
        const auto& in = entries[i];
        if (in.name.empty() || in.name.size() >= kEntryNameSize)
        {
            return Result<void>::Fail(ErrorCode::InvalidArgument, "Entry name length out of range");
        }

        write(in.storedBytes);

        PayloadEntry diskEntry{};
        std::memcpy(diskEntry.name, in.name.data(), in.name.size());
        diskEntry.compression = static_cast<uint32_t>(in.compression);
        diskEntry.flags = in.flags;
        diskEntry.data_offset = dataSize;
        diskEntry.compressed_size = in.storedBytes.size();
        diskEntry.uncompressed_size = in.uncompressedSize;
        std::memcpy(diskEntry.sha256, in.uncompressedSha256.data(), kSha256Size);

        SerializeEntry(diskEntry, tableBytes.data() + i * sizeof(PayloadEntry));
        dataSize += in.storedBytes.size();
    }
    write(tableBytes);

    PayloadFooter footer{};
    std::memcpy(footer.magic, kPayloadMagic.data(), kPayloadMagic.size());
    footer.version = kPayloadVersion;
    footer.entry_count = static_cast<uint32_t>(entries.size());
    footer.payload_offset = pePrefix.size();
    footer.payload_size = dataSize + tableBytes.size();

    uint8_t footerRaw[sizeof(PayloadFooter)]{};
    SerializeFooter(footer, footerRaw);

    const auto digest = FooterDigest(tableBytes, footerRaw);
    std::memcpy(footerRaw + kFooterHashedPrefixSize, digest.data(), digest.size());
    write(footerRaw);

    if (!ofs.flush())
    {
        return Result<void>::Fail(ErrorCode::IoError, "I/O error writing overlay archive");
    }

    return Result<void>::Success();
}

} // namespace wsl::portable::payload
