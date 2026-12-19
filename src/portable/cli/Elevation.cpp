// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "Elevation.h"

#include "../common/Utf8.h"
#include "../session/NtInterop.h"
#include "../vm/HcsApi.h"

#include <iostream>
#include <sstream>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shellapi.h>
#endif

namespace wsl::portable::cli {

Result<void> CheckVmHostPreflight()
{
#if !defined(_WIN32)
    return Result<void>::Fail(
        ErrorCode::FeatureUnavailable, "WSL Portable VM execution requires Windows 10 (build 19041+) or Windows 11.");
#else
    const auto prereq = vm::CheckHostPrerequisites();
    if (prereq.windowsBuild != 0 && prereq.windowsBuild < kMinSupportedWindowsBuild)
    {
        return Result<void>::Fail(
            ErrorCode::FeatureUnavailable,
            "Unsupported Windows build " + std::to_string(prereq.windowsBuild) +
            ". WSL Portable requires Windows 10 version 2004 (build 19041) or newer (Windows 11 recommended).");
    }

    if (!prereq.isElevated)
    {
        return Result<void>::Fail(
            ErrorCode::ElevationRequired,
            "Administrator privileges are required for '--backend hcs' (native Hyper-V HCS).\n"
            "Use the default zero-admin backend ('--backend user' or '--backend auto') with no UAC,\n"
            "or re-run from an elevated terminal / remove '--no-elevate' to allow UAC elevation.");
    }

    if (!prereq.hasComputeCore || !prereq.vmComputeRunning)
    {
        std::ostringstream oss;
        oss << "Hyper-V / Virtual Machine Platform (vmcompute) is not available on this host for '--backend hcs'.\n";
        if (!prereq.diagnostic.empty())
        {
            oss << "Detail: " << prereq.diagnostic << "\n";
        }
        oss << "\nUse '--backend user' (default) to run with zero Admin privileges and zero Windows features,\n"
            << "or enable Virtual Machine Platform in an elevated PowerShell and reboot:\n"
            << "  Enable-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -NoRestart\n";
        return Result<void>::Fail(ErrorCode::FeatureUnavailable, oss.str());
    }

    return Result<void>::Success();
#endif
}

bool IsDoubleClickedConsole() noexcept
{
#if defined(_WIN32)
    DWORD pids[2]{};
    const DWORD count = GetConsoleProcessList(pids, 2);
    return count == 1;
#else
    return false;
#endif
}

void PauseBeforeExitIfDoubleClicked() noexcept
{
#if defined(_WIN32)
    if (!IsDoubleClickedConsole())
    {
        return;
    }

    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (hIn == nullptr || hIn == INVALID_HANDLE_VALUE || !GetConsoleMode(hIn, &mode))
    {
        return;
    }

    std::cerr << "\nPress any key to exit..." << std::flush;
    FlushConsoleInputBuffer(hIn);

    INPUT_RECORD rec{};
    DWORD read = 0;
    while (ReadConsoleInputW(hIn, &rec, 1, &read) && read > 0)
    {
        if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown)
        {
            const WORD vk = rec.Event.KeyEvent.wVirtualKeyCode;
            // Ignore bare modifier keys (Shift, Ctrl, Alt, CapsLock).
            if (vk != VK_SHIFT && vk != VK_CONTROL && vk != VK_MENU && vk != VK_CAPITAL &&
                vk != VK_LWIN && vk != VK_RWIN)
            {
                break;
            }
        }
    }
    std::cerr << "\n";
#endif
}

Result<int> RelaunchElevated(const std::filesystem::path& exePath, const std::vector<std::string>& args)
{
#if !defined(_WIN32)
    (void)exePath;
    (void)args;
    return Result<int>::Fail(ErrorCode::FeatureUnavailable, "UAC elevation is only supported on Windows");
#else
    const std::wstring wParams = utf8::ToWide(session::FormatWindowsCommandLine(args));

    // Preserve the caller's working directory across UAC elevation (otherwise defaults to System32).
    std::error_code ec;
    const auto cwd = std::filesystem::current_path(ec);
    const bool doubleClicked = IsDoubleClickedConsole();

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = doubleClicked ? 0 : SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = L"runas";
    sei.lpFile = exePath.c_str();
    sei.lpParameters = wParams.empty() ? nullptr : wParams.c_str();
    sei.lpDirectory = cwd.empty() ? nullptr : cwd.c_str();
    sei.nShow = SW_SHOWNORMAL;

    if (!ShellExecuteExW(&sei))
    {
        const DWORD err = GetLastError();
        if (err == ERROR_CANCELLED)
        {
            return Result<int>::Fail(
                ErrorCode::ElevationRequired,
                "UAC elevation prompt was cancelled by the user.",
                err);
        }
        return Result<int>::Fail(
            ErrorCode::ElevationRequired,
            "ShellExecuteExW(runas) failed with Win32 error " + std::to_string(err),
            err);
    }

    // When double-clicked from Explorer, exit immediately so no blank zombie console window
    // stays open behind the elevated Linux terminal. When invoked from an existing shell,
    // wait for the elevated child and propagate its exit code.
    int childExit = 0;
    if (sei.hProcess != nullptr)
    {
        if (!doubleClicked)
        {
            WaitForSingleObject(sei.hProcess, INFINITE);
            DWORD code = 0;
            if (GetExitCodeProcess(sei.hProcess, &code))
            {
                childExit = static_cast<int>(code);
            }
        }
        CloseHandle(sei.hProcess);
    }

    return Result<int>::Success(childExit);
#endif
}

} // namespace wsl::portable::cli
