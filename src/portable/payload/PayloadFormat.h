// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace wsl::portable::payload {

inline constexpr std::array<char, 8> kPayloadMagic = {'W', 'S', 'L', 'P', 'O', 'R', 'T', '1'};
inline constexpr uint32_t kPayloadVersion = 1;
inline constexpr uint32_t kMaxPayloadEntries = 256;
inline constexpr size_t kEntryNameSize = 64;
inline constexpr size_t kSha256Size = 32;

// Standard archive entry paths inside the PE overlay.
inline constexpr std::string_view kEntryKernel = "runtime/kernel";
inline constexpr std::string_view kEntryInitrd = "runtime/initrd.img";
inline constexpr std::string_view kEntryPortableInitrd = "runtime/initrd-portable.img";
inline constexpr std::string_view kEntryQemuExe = "runtime/qemu/qemu-system-x86_64.exe";
inline constexpr std::string_view kEntryQemuBios = "runtime/qemu/bios-256k.bin";
inline constexpr std::string_view kEntryQemuLinuxBootDma = "runtime/qemu/linuxboot_dma.bin";
inline constexpr std::string_view kEntryDefaultDistroVhdx = "distros/default/ext4.vhdx";

enum class CompressionType : uint32_t
{
    Raw = 0,
    Zstd = 1,
};

enum PayloadEntryFlags : uint32_t
{
    kEntryFlagNone = 0,
    // Mutable user data (e.g. distros/default/ext4.vhdx): extract only if target does not exist.
    kEntryFlagExtractOnce = 1u << 0,
    // Immutable runtime asset (e.g. runtime/kernel, runtime/initrd.img): re-extract if hash differs,
    // unless a user-supplied sidecar file next to the executable overrides it.
    kEntryFlagImmutableRuntime = 1u << 1,
};

// PE Overlay Binary Layout (all integers little-endian):
//
//   [ 0 .. payload_offset )
//       Original Windows PE .exe bytes.
//
//   [ payload_offset .. payload_offset + data_region_size )
//       Concatenated compressed/raw entry data blobs. Each entry's `data_offset`
//       is relative to `payload_offset`.
//
//   [ payload_offset + data_region_size .. file_size - 64 )
//       Entry table: `entry_count` contiguous `PayloadEntry` structs (128 bytes each).
//       Note: `payload_size = data_region_size + entry_count * sizeof(PayloadEntry)`.
//
//   [ file_size - 64 .. file_size )
//       64-byte `PayloadFooter`.
//       `footer_sha256 = SHA256( entry_table_bytes || footer_bytes[0..32] )`.

struct PayloadEntry
{
    char name[kEntryNameSize];      // UTF-8 relative path ('/' separators), NUL-terminated & zero-padded
    uint32_t compression;           // CompressionType (0 = Raw, 1 = Zstd)
    uint32_t flags;                 // PayloadEntryFlags bitmask
    uint64_t data_offset;           // Byte offset from footer.payload_offset
    uint64_t compressed_size;       // Byte length stored in overlay
    uint64_t uncompressed_size;     // Exact byte length after decompression
    uint8_t sha256[kSha256Size];    // SHA-256 of the uncompressed payload bytes
};

static_assert(sizeof(PayloadEntry) == 128, "PayloadEntry must be exactly 128 bytes");
static_assert(offsetof(PayloadEntry, name) == 0);
static_assert(offsetof(PayloadEntry, compression) == 64);
static_assert(offsetof(PayloadEntry, flags) == 68);
static_assert(offsetof(PayloadEntry, data_offset) == 72);
static_assert(offsetof(PayloadEntry, compressed_size) == 80);
static_assert(offsetof(PayloadEntry, uncompressed_size) == 88);
static_assert(offsetof(PayloadEntry, sha256) == 96);
static_assert(std::is_trivially_copyable_v<PayloadEntry>);

struct PayloadFooter
{
    char magic[8];                        // "WSLPORT1"
    uint32_t version;                     // kPayloadVersion (1)
    uint32_t entry_count;                 // Number of PayloadEntry records (1..kMaxPayloadEntries)
    uint64_t payload_offset;              // File offset where overlay starts
    uint64_t payload_size;                // Total bytes of data blobs + entry table (excludes 64-byte footer)
    uint8_t footer_sha256[kSha256Size];   // SHA-256(entry_table_bytes || footer_bytes[0..32])
};

static_assert(sizeof(PayloadFooter) == 64, "PayloadFooter must be exactly 64 bytes");
static_assert(offsetof(PayloadFooter, magic) == 0);
static_assert(offsetof(PayloadFooter, version) == 8);
static_assert(offsetof(PayloadFooter, entry_count) == 12);
static_assert(offsetof(PayloadFooter, payload_offset) == 16);
static_assert(offsetof(PayloadFooter, payload_size) == 24);
static_assert(offsetof(PayloadFooter, footer_sha256) == 32);
static_assert(std::is_trivially_copyable_v<PayloadFooter>);

inline constexpr size_t kFooterHashedPrefixSize = offsetof(PayloadFooter, footer_sha256);
static_assert(kFooterHashedPrefixSize == 32);

// Little-endian readers/writers (host is always LE on x86_64/arm64, explicit helpers keep code portable).
inline uint32_t ReadLe32(const uint8_t* p) noexcept
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t ReadLe64(const uint8_t* p) noexcept
{
    return static_cast<uint64_t>(ReadLe32(p)) | (static_cast<uint64_t>(ReadLe32(p + 4)) << 32);
}

inline void WriteLe32(uint8_t* p, uint32_t v) noexcept
{
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void WriteLe64(uint8_t* p, uint64_t v) noexcept
{
    WriteLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    WriteLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

inline PayloadEntry DeserializeEntry(const uint8_t raw[sizeof(PayloadEntry)]) noexcept
{
    PayloadEntry e{};
    std::memcpy(e.name, raw, kEntryNameSize);
    e.compression = ReadLe32(raw + 64);
    e.flags = ReadLe32(raw + 68);
    e.data_offset = ReadLe64(raw + 72);
    e.compressed_size = ReadLe64(raw + 80);
    e.uncompressed_size = ReadLe64(raw + 88);
    std::memcpy(e.sha256, raw + 96, kSha256Size);
    return e;
}

inline void SerializeEntry(const PayloadEntry& e, uint8_t raw[sizeof(PayloadEntry)]) noexcept
{
    std::memcpy(raw, e.name, kEntryNameSize);
    WriteLe32(raw + 64, e.compression);
    WriteLe32(raw + 68, e.flags);
    WriteLe64(raw + 72, e.data_offset);
    WriteLe64(raw + 80, e.compressed_size);
    WriteLe64(raw + 88, e.uncompressed_size);
    std::memcpy(raw + 96, e.sha256, kSha256Size);
}

inline PayloadFooter DeserializeFooter(const uint8_t raw[sizeof(PayloadFooter)]) noexcept
{
    PayloadFooter f{};
    std::memcpy(f.magic, raw, 8);
    f.version = ReadLe32(raw + 8);
    f.entry_count = ReadLe32(raw + 12);
    f.payload_offset = ReadLe64(raw + 16);
    f.payload_size = ReadLe64(raw + 24);
    std::memcpy(f.footer_sha256, raw + 32, kSha256Size);
    return f;
}

inline void SerializeFooter(const PayloadFooter& f, uint8_t raw[sizeof(PayloadFooter)]) noexcept
{
    std::memcpy(raw, f.magic, 8);
    WriteLe32(raw + 8, f.version);
    WriteLe32(raw + 12, f.entry_count);
    WriteLe64(raw + 16, f.payload_offset);
    WriteLe64(raw + 24, f.payload_size);
    std::memcpy(raw + 32, f.footer_sha256, kSha256Size);
}

} // namespace wsl::portable::payload
