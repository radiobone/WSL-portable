// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace test {

inline int g_failures = 0;
inline int g_passed = 0;

template <typename A, typename B>
void PrintMismatch(const char* file, int line, const char* left, const char* right, const A& a, const B& b)
{
    std::cerr << "FAIL [" << file << ":" << line << "]: " << left;
    if constexpr (requires { std::cerr << a << b; })
    {
        std::cerr << " (" << a << ") != " << right << " (" << b << ")\n";
    }
    else
    {
        std::cerr << " != " << right << "\n";
    }
}

inline void RunTest(const char* name, void (*fn)())
{
    const int before = g_failures;
    fn();
    if (g_failures == before)
    {
        ++g_passed;
        std::cout << "[PASS] " << name << "\n";
    }
    else
    {
        std::cout << "[FAIL] " << name << "\n";
    }
}

inline int Summary()
{
    std::cout << "\nSummary: " << g_passed << " passed, " << g_failures << " failed.\n";
    return g_failures == 0 ? 0 : 1;
}

inline std::string ReadFileBytes(const std::filesystem::path& path)
{
    std::ifstream file(path, std::ios::binary);
    std::ostringstream bytes;
    bytes << file.rdbuf();
    return bytes.str();
}

inline bool WriteFileBytes(const std::filesystem::path& path, std::string_view bytes)
{
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec)
    {
        return false;
    }
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    file.close();
    return file.good();
}

struct TempDir
{
    std::filesystem::path path;

    explicit TempDir(std::string_view tag, const std::filesystem::path& root = std::filesystem::temp_directory_path())
    {
        // Only remove a directory we actually created, even for concurrent test runs.
        do
        {
            const auto nonce = std::chrono::steady_clock::now().time_since_epoch().count();
            path = root / ("wsl_portable_test_" + std::string(tag) + "_" + std::to_string(nonce));
        } while (!std::filesystem::create_directory(path));
    }

    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;

    ~TempDir()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

} // namespace test

#define EXPECT_TRUE(cond)                                                                                  \
    do                                                                                                     \
    {                                                                                                      \
        if (!(cond))                                                                                       \
        {                                                                                                  \
            std::cerr << "FAIL [" << __FILE__ << ":" << __LINE__ << "]: " #cond "\n";                      \
            ++test::g_failures;                                                                            \
            return;                                                                                        \
        }                                                                                                  \
    } while (0)

#define EXPECT_EQ(a, b)                                                                                    \
    do                                                                                                     \
    {                                                                                                      \
        const auto _va = (a);                                                                              \
        const auto _vb = (b);                                                                              \
        if (!(_va == _vb))                                                                                 \
        {                                                                                                  \
            test::PrintMismatch(__FILE__, __LINE__, #a, #b, _va, _vb);                                     \
            ++test::g_failures;                                                                            \
            return;                                                                                        \
        }                                                                                                  \
    } while (0)
