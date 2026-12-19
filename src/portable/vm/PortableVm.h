// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"

#include <filesystem>
#include <memory>

namespace wsl::portable::vm {

namespace detail {

// VM processes can have a different working directory. Preserve the original
// path on resolution failure so the caller's file checks report the error.
inline std::filesystem::path ToAbsolutePath(const std::filesystem::path& path)
{
    std::error_code ec;
    auto absolute = std::filesystem::absolute(path, ec);
    return ec ? path : absolute;
}

} // namespace detail

// Factory creating the Windows HCS-backed IPortableVm implementation.
std::unique_ptr<wsl::portable::IPortableVm> CreatePortableVm();

inline std::unique_ptr<wsl::portable::IPortableVm> CreateHcsPortableVm()
{
    return CreatePortableVm();
}

} // namespace wsl::portable::vm

namespace wsl::portable {

using vm::CreatePortableVm;

} // namespace wsl::portable
