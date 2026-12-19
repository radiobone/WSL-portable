// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "Channel.h"
#include "../common/Interfaces.h"
#include "../common/WslProtocolTypes.h"

#include <cstdint>
#include <string>
#include <string_view>

namespace wsl::portable::session {

struct ConsoleSize
{
    uint16_t columns = 120;
    uint16_t rows = 30;
};

struct StdHandleCapabilities
{
    bool isStdInConsole = false;
    bool isStdOutConsole = false;
    bool isStdErrConsole = false;
    ConsoleSize size{120, 30};
};

struct TerminalSessionOptions
{
    std::string distroName;
    bool enableInterop = true;
    GuestSocketConnector connectHvSocket;
};

// Decodes the ExitCode field of LX_INIT_PROCESS_EXIT_STATUS.
// Note: upstream src/linux/init/init.cpp:2144-2155 already unpacks WIFEXITED(status) -> WEXITSTATUS(status)
// before sending ExitStatus.ExitCode, and upstream interop.cpp:601 returns ExitCode verbatim.
int DecodeLinuxWaitStatus(int32_t exitStatus) noexcept;

// Probes whether STD_INPUT/OUTPUT/ERROR_HANDLE are interactive consoles and returns current window size.
StdHandleCapabilities ProbeConsoleCapabilities() noexcept;

// Runs a 5-socket WSL2 process session (StdIn/StdOut/StdErr/TerminalControl/Control),
// preserving exact wsl.exe interactive console behavior, resize events, non-TTY pipe redirection,
// NT interop dispatch, and mandatory LX_INIT_PROCESS_EXIT_STATUS echo ACK before output drain.
// Always takes ownership of and closes all 5 sockets in `channels`.
Result<int> RunTerminalSession(ProcessChannels channels, const TerminalSessionOptions& options);

} // namespace wsl::portable::session
