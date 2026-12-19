// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"

#include <atomic>
#include <mutex>
#include <string>
#include <unordered_set>

namespace wsl::portable::vm {

class Plan9Server
{
public:
    // On Windows (_WIN32), Tattach aname "drvfs;path=C:\;..." maps to the Windows root path.
    // On POSIX (macOS/Linux host tests & live QEMU E2E), maps under posixRootDir (if non-empty).
    explicit Plan9Server(std::string posixRootDir = {});
    ~Plan9Server();

    Plan9Server(const Plan9Server&) = delete;
    Plan9Server& operator=(const Plan9Server&) = delete;
    Plan9Server(Plan9Server&&) = delete;
    Plan9Server& operator=(Plan9Server&&) = delete;

    // Serves a single 9P2000.L TCP/NativeSocket connection synchronously until EOF/error/Stop().
    // Caller may invoke from a dedicated thread per mount; takes ownership and closes sock on return.
    void HandleConnection(wsl::portable::NativeSocket sock);
    void Stop();

private:
    std::string m_posixRootDir;
    std::atomic<bool> m_stopped{false};
    std::mutex m_socketsMutex;
    std::unordered_set<wsl::portable::NativeSocket> m_activeSockets;
};

} // namespace wsl::portable::vm
