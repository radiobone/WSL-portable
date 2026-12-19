// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "Utf8.h"

#if defined(_WIN32)
#include <windows.h>
#endif

namespace wsl::portable::utf8 {

#if defined(_WIN32)
std::wstring ToWide(std::string_view text)
{
    if (text.empty())
    {
        return {};
    }
    const auto size = static_cast<int>(text.size());
    const int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), size, nullptr, 0);
    std::wstring result(static_cast<size_t>(length), L'\0');
    if (length > 0)
    {
        MultiByteToWideChar(CP_UTF8, 0, text.data(), size, result.data(), length);
    }
    return result;
}

std::string FromWide(std::wstring_view text)
{
    if (text.empty())
    {
        return {};
    }
    const auto size = static_cast<int>(text.size());
    const int length = WideCharToMultiByte(CP_UTF8, 0, text.data(), size, nullptr, 0, nullptr, nullptr);
    std::string result(static_cast<size_t>(length), '\0');
    if (length > 0)
    {
        WideCharToMultiByte(CP_UTF8, 0, text.data(), size, result.data(), length, nullptr, nullptr);
    }
    return result;
}

std::string FromWide(const wchar_t* text)
{
    return text ? FromWide(std::wstring_view(text)) : std::string{};
}

std::string GetEnvironment(const wchar_t* name)
{
    const DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed <= 1)
    {
        return {};
    }
    std::wstring buffer(needed, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, buffer.data(), needed);
    if (length == 0 || length >= needed)
    {
        return {};
    }
    return FromWide({buffer.data(), length});
}
#endif

std::filesystem::path ToPath(std::string_view text)
{
#if defined(_WIN32)
    auto wide = ToWide(text);
    if (!wide.empty())
    {
        return std::filesystem::path(std::move(wide));
    }
#endif
    return std::filesystem::path(text);
}

std::string FromPath(const std::filesystem::path& path)
{
#if defined(_WIN32)
    return FromWide(path.native());
#else
    return path.string();
#endif
}

std::string FromPathStrict(const std::filesystem::path& path)
{
    const auto text = path.u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

} // namespace wsl::portable::utf8
