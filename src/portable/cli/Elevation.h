// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace wsl::portable::cli {

inline constexpr uint32_t kMinSupportedWindowsBuild = 19041;

// Checks Windows build, Administrator elevation, computecore.dll, and vmcompute service.
Result<void> CheckVmHostPreflight();

// True when Windows spawned a dedicated console window just for this process (double-click launch).
bool IsDoubleClickedConsole() noexcept;

// If launched via double-click in an interactive console, prints "Press any key to exit..."
// and waits for a keypress so the user can read error diagnostics.
void PauseBeforeExitIfDoubleClicked() noexcept;

// Relaunches `exePath` with UAC elevation ("runas"), forwarding `args`, waits for exit,
// and returns the elevated child's exit code.
Result<int> RelaunchElevated(const std::filesystem::path& exePath, const std::vector<std::string>& args);

} // namespace wsl::portable::cli
