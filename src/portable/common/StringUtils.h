// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>

namespace wsl::portable {

inline bool EqualsIgnoreCase(std::string_view left, std::string_view right) noexcept
{
    return std::equal(left.begin(), left.end(), right.begin(), right.end(), [](unsigned char a, unsigned char b) {
        return std::tolower(a) == std::tolower(b);
    });
}

inline std::string ToLowerAscii(std::string_view text)
{
    std::string result(text);
    for (char& c : result)
    {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return result;
}

// The caller decides which arguments need quoting. Windows doubles backslashes
// before a literal quote or the closing quote, and escapes literal quotes.
inline void AppendQuotedWindowsArg(std::string& out, std::string_view arg)
{
    out.push_back('"');
    size_t backslashes = 0;
    for (char c : arg)
    {
        if (c == '\\')
        {
            ++backslashes;
            continue;
        }
        out.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
        out.push_back(c);
        backslashes = 0;
    }
    out.append(backslashes * 2, '\\');
    out.push_back('"');
}

} // namespace wsl::portable
