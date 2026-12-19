// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "Channel.h"
#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <atomic>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace wsl::portable::session {

struct ParsedNtProcessRequest
{
    uint32_t port = 0;
    std::string filename;
    std::string cwd;
    std::vector<std::string> args;
    // (key, value) pairs from Linux WSLENV/env block; empty value means erase variable.
    std::vector<std::pair<std::string, std::string>> envOverrides;
    uint16_t rows = 30;
    uint16_t columns = 120;
    bool createPseudoconsole = false;
};

// Pure parser for LX_INIT_CREATE_NT_PROCESS_UTILITY_VM (handles Common-relative offsets at byte 20).
std::optional<ParsedNtProcessRequest> ParseCreateNtProcessMessage(std::span<const uint8_t> bytes);

// Formats argv into a Windows CreateProcessW command line following Microsoft CRT quoting rules.
std::string FormatWindowsCommandLine(const std::vector<std::string>& args);

// Handles guest binfmt_misc Windows .exe invocations (4-socket NT interop protocol).
class NtInteropHandler
{
public:
    using ConnectHvSocketFn = GuestSocketConnector;

    NtInteropHandler() = default;
    ~NtInteropHandler();

    NtInteropHandler(const NtInteropHandler&) = delete;
    NtInteropHandler& operator=(const NtInteropHandler&) = delete;

    // Dispatches a single LX_INIT_CREATE_NT_PROCESS_UTILITY_VM message on a background worker thread.
    static void HandleCreateNtProcess(
        std::span<const uint8_t> messageBytes,
        ConnectHvSocketFn connectHvSocket);

    // Starts a background listener on a distro-level InteropPort socket (for backgrounded Linux jobs).
    void StartDistroListener(NativeSocket interopSocket, ConnectHvSocketFn connectHvSocket);
    void StopDistroListener();

private:
    Channel m_distroInteropChannel;
    std::atomic<bool> m_stop{false};
    std::thread m_listenerThread;
};

} // namespace wsl::portable::session
