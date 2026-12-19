// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace wsl::portable {

using Sha256Digest = std::array<uint8_t, 32>;

class Sha256
{
public:
    Sha256() noexcept;

    void Reset() noexcept;
    void Update(const void* data, size_t size) noexcept;
    void Update(std::span<const uint8_t> data) noexcept;
    void Update(std::string_view text) noexcept;

    // Finalizes the hash and returns the 32-byte digest.
    // The instance can be reused after calling Reset().
    Sha256Digest Finalize() noexcept;

    static Sha256Digest Hash(const void* data, size_t size) noexcept;
    static Sha256Digest Hash(std::span<const uint8_t> data) noexcept;
    static Sha256Digest Hash(std::string_view text) noexcept;
    static std::optional<Sha256Digest> HashFile(const std::filesystem::path& path);

    static std::string ToHex(const Sha256Digest& digest);
    static std::string ToHex(const uint8_t digest[32]);
    static std::optional<Sha256Digest> FromHex(std::string_view hex) noexcept;

private:
    void Transform(const uint8_t block[64]) noexcept;

    uint32_t m_state[8]{};
    uint64_t m_bitCount = 0;
    uint8_t m_buffer[64]{};
    size_t m_bufferLen = 0;
};

} // namespace wsl::portable
