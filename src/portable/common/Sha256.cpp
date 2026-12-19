// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "Sha256.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <vector>

namespace wsl::portable {

namespace {

constexpr uint32_t kRoundConstants[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

inline constexpr uint32_t RotR(uint32_t x, uint32_t n) noexcept
{
    return (x >> n) | (x << (32u - n));
}

inline int HexValue(char c) noexcept
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F')
    {
        return 10 + (c - 'A');
    }
    return -1;
}

} // namespace

Sha256::Sha256() noexcept
{
    Reset();
}

void Sha256::Reset() noexcept
{
    m_state[0] = 0x6a09e667u;
    m_state[1] = 0xbb67ae85u;
    m_state[2] = 0x3c6ef372u;
    m_state[3] = 0xa54ff53au;
    m_state[4] = 0x510e527fu;
    m_state[5] = 0x9b05688cu;
    m_state[6] = 0x1f83d9abu;
    m_state[7] = 0x5be0cd19u;
    m_bitCount = 0;
    m_bufferLen = 0;
}

void Sha256::Transform(const uint8_t block[64]) noexcept
{
    uint32_t w[64];
    for (int i = 0; i < 16; ++i)
    {
        w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               (static_cast<uint32_t>(block[i * 4 + 3]));
    }
    for (int i = 16; i < 64; ++i)
    {
        const uint32_t s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = m_state[0];
    uint32_t b = m_state[1];
    uint32_t c = m_state[2];
    uint32_t d = m_state[3];
    uint32_t e = m_state[4];
    uint32_t f = m_state[5];
    uint32_t g = m_state[6];
    uint32_t h = m_state[7];

    for (int i = 0; i < 64; ++i)
    {
        const uint32_t s1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
        const uint32_t ch = (e & f) ^ ((~e) & g);
        const uint32_t temp1 = h + s1 + ch + kRoundConstants[i] + w[i];
        const uint32_t s0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    m_state[0] += a;
    m_state[1] += b;
    m_state[2] += c;
    m_state[3] += d;
    m_state[4] += e;
    m_state[5] += f;
    m_state[6] += g;
    m_state[7] += h;
}

void Sha256::Update(const void* data, size_t size) noexcept
{
    if (size == 0 || data == nullptr)
    {
        return;
    }

    const auto* bytes = static_cast<const uint8_t*>(data);
    m_bitCount += static_cast<uint64_t>(size) * 8u;

    size_t offset = 0;
    if (m_bufferLen > 0)
    {
        const size_t toCopy = std::min(64 - m_bufferLen, size);
        std::memcpy(m_buffer + m_bufferLen, bytes, toCopy);
        m_bufferLen += toCopy;
        offset += toCopy;
        if (m_bufferLen == 64)
        {
            Transform(m_buffer);
            m_bufferLen = 0;
        }
    }

    while (offset + 64 <= size)
    {
        Transform(bytes + offset);
        offset += 64;
    }

    if (offset < size)
    {
        m_bufferLen = size - offset;
        std::memcpy(m_buffer, bytes + offset, m_bufferLen);
    }
}

void Sha256::Update(std::span<const uint8_t> data) noexcept
{
    Update(data.data(), data.size());
}

void Sha256::Update(std::string_view text) noexcept
{
    Update(text.data(), text.size());
}

Sha256Digest Sha256::Finalize() noexcept
{
    uint8_t pad[64]{};
    const size_t padPos = m_bufferLen;
    std::memcpy(pad, m_buffer, padPos);
    pad[padPos] = 0x80u;

    if (padPos >= 56)
    {
        Transform(pad);
        std::memset(pad, 0, sizeof(pad));
    }

    for (int i = 0; i < 8; ++i)
    {
        pad[56 + i] = static_cast<uint8_t>((m_bitCount >> (56 - i * 8)) & 0xFFu);
    }
    Transform(pad);

    Sha256Digest digest{};
    for (size_t i = 0; i < 8; ++i)
    {
        digest[i * 4 + 0] = static_cast<uint8_t>((m_state[i] >> 24) & 0xFFu);
        digest[i * 4 + 1] = static_cast<uint8_t>((m_state[i] >> 16) & 0xFFu);
        digest[i * 4 + 2] = static_cast<uint8_t>((m_state[i] >> 8) & 0xFFu);
        digest[i * 4 + 3] = static_cast<uint8_t>((m_state[i]) & 0xFFu);
    }
    return digest;
}

Sha256Digest Sha256::Hash(const void* data, size_t size) noexcept
{
    Sha256 hasher;
    hasher.Update(data, size);
    return hasher.Finalize();
}

Sha256Digest Sha256::Hash(std::span<const uint8_t> data) noexcept
{
    return Hash(data.data(), data.size());
}

Sha256Digest Sha256::Hash(std::string_view text) noexcept
{
    return Hash(text.data(), text.size());
}

std::optional<Sha256Digest> Sha256::HashFile(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open())
    {
        return std::nullopt;
    }

    Sha256 hasher;
    std::vector<uint8_t> buf(128 * 1024);
    while (file)
    {
        file.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        const auto got = file.gcount();
        if (got > 0)
        {
            hasher.Update(buf.data(), static_cast<size_t>(got));
        }
    }

    if (file.bad())
    {
        return std::nullopt;
    }

    return hasher.Finalize();
}

std::string Sha256::ToHex(const uint8_t digest[32])
{
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(64);
    for (size_t i = 0; i < 32; ++i)
    {
        out[i * 2 + 0] = kHex[(digest[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0Fu];
    }
    return out;
}

std::string Sha256::ToHex(const Sha256Digest& digest)
{
    return ToHex(digest.data());
}

std::optional<Sha256Digest> Sha256::FromHex(std::string_view hex) noexcept
{
    if (hex.size() != 64)
    {
        return std::nullopt;
    }

    Sha256Digest digest{};
    for (size_t i = 0; i < 32; ++i)
    {
        const int hi = HexValue(hex[i * 2 + 0]);
        const int lo = HexValue(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
        {
            return std::nullopt;
        }
        digest[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return digest;
}

} // namespace wsl::portable
