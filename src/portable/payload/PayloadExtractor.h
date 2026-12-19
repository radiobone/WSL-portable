// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"
#include "../common/PortablePaths.h"
#include "../common/Sha256.h"
#include "PayloadFormat.h"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable::payload {

struct ArchiveEntryInfo
{
    std::string name;
    CompressionType compression = CompressionType::Raw;
    uint32_t flags = kEntryFlagNone;
    uint64_t dataOffset = 0;
    uint64_t compressedSize = 0;
    uint64_t uncompressedSize = 0;
    Sha256Digest sha256{};
};

struct ArchiveInfo
{
    bool hasPayload = false;
    uint32_t version = 0;
    uint64_t payloadOffset = 0;
    uint64_t payloadSize = 0;
    Sha256Digest footerSha256{};
    std::vector<ArchiveEntryInfo> entries;
};

struct ExtractOptions
{
    bool respectSidecars = true;
    bool forceReextract = false;
    // Optional callback invoked periodically while extracting an entry.
    std::function<void(std::string_view entryName, uint64_t writtenBytes, uint64_t totalBytes)> onProgress;
};

struct ExtractReport
{
    bool hasPayload = false;
    std::vector<std::string> extracted;
    std::vector<std::string> skippedUpToDate;
    std::vector<std::string> skippedExisting;
    std::vector<std::string> skippedSidecar;
};

// Validates that an entry path is a safe relative path using '/' separators (no traversal or drive prefixes).
bool IsSafeRelativeEntryPath(std::string_view path) noexcept;

class PayloadExtractor
{
public:
    // Inspects `archivePath` (typically the running executable) and validates the footer and entry table digest.
    // Returns hasPayload=false if no "WSLPORT1" magic is present at EOF.
    // Returns ErrorCode::CorruptPayload if magic is present but header/table/digest validation fails.
    static Result<ArchiveInfo> InspectArchive(const std::filesystem::path& archivePath);

    // Extracts payload entries from `archivePath` into `paths.dataDir`, verifying SHA-256 and uncompressed size
    // before atomically placing each file.
    static Result<ExtractReport> ExtractAll(
        const std::filesystem::path& archivePath,
        const PortablePaths& paths,
        const ExtractOptions& options = {});

    // Convenience overload that inspects/extracts from the currently running executable.
    static Result<ExtractReport> ExtractFromCurrentExecutable(
        const PortablePaths& paths,
        const ExtractOptions& options = {});
};

// Input descriptor for assembling a PE-overlay archive (used by tests and tooling).
struct PackInputEntry
{
    std::string name;
    CompressionType compression = CompressionType::Raw;
    uint32_t flags = kEntryFlagNone;
    std::vector<uint8_t> storedBytes;
    uint64_t uncompressedSize = 0;
    Sha256Digest uncompressedSha256{};
};

// Writes `pePrefix` + entry blobs + entry table + 64-byte PayloadFooter to `outputPath`.
Result<void> WriteOverlayArchive(
    const std::filesystem::path& outputPath,
    std::span<const uint8_t> pePrefix,
    const std::vector<PackInputEntry>& entries);

} // namespace wsl::portable::payload
