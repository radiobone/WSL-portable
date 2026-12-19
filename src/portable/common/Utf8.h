// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <filesystem>
#include <string>
#include <string_view>

namespace wsl::portable::utf8 {

std::filesystem::path ToPath(std::string_view text);
std::string FromPath(const std::filesystem::path& path);
// Keep filesystem conversion errors visible to VM callers.
std::string FromPathStrict(const std::filesystem::path& path);

#if defined(_WIN32)
// Use the Windows UTF-8 code page with its default replacement behavior.
std::wstring ToWide(std::string_view text);
std::string FromWide(std::wstring_view text);
std::string FromWide(const wchar_t* text);
std::string GetEnvironment(const wchar_t* name);
#endif

} // namespace wsl::portable::utf8
