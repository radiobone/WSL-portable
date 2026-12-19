// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "NtInterop.h"
#include "../common/StringUtils.h"
#include "../common/Utf8.h"

#include <cstring>
#include <map>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#ifdef SendMessage
#undef SendMessage
#endif

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif
#ifndef PSEUDOCONSOLE_INHERIT_CURSOR
#define PSEUDOCONSOLE_INHERIT_CURSOR 0x1
#endif
#endif

namespace wsl::portable::session {

std::optional<ParsedNtProcessRequest> ParseCreateNtProcessMessage(std::span<const uint8_t> bytes)
{
    proto::MessageReader reader(bytes);
    constexpr size_t kCommonOff = offsetof(proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common);
    constexpr size_t kMinSize = kCommonOff + offsetof(proto::LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer);
    const auto* hdr = reader.Header();
    if (!reader.HasValidHeader() || hdr->MessageType != proto::LxInitMessageCreateProcessUtilityVm ||
        hdr->MessageSize < kMinSize)
    {
        return std::nullopt;
    }

    const auto* msg = reinterpret_cast<const proto::LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(bytes.data());

    const auto filename = reader.ReadRelativeString(kCommonOff, msg->Common.FilenameOffset);
    const auto cwd = reader.ReadRelativeString(kCommonOff, msg->Common.CurrentWorkingDirectoryOffset);
    auto args = reader.ReadNtProcessArgs(kCommonOff, msg->Common.CommandLineOffset, msg->Common.CommandLineCount);
    if (!filename || !cwd || !args)
    {
        return std::nullopt;
    }

    ParsedNtProcessRequest out{};
    out.port = msg->Port;
    out.filename = std::string(*filename);
    out.cwd = std::string(*cwd);
    out.args = std::move(*args);
    out.rows = msg->Common.Rows;
    out.columns = msg->Common.Columns;
    out.createPseudoconsole = msg->Common.CreatePseudoconsole;

    if (msg->Common.EnvironmentOffset > 0)
    {
        const size_t msgSize = hdr->MessageSize;
        if (msg->Common.EnvironmentOffset > msgSize - kCommonOff)
        {
            return std::nullopt;
        }
        size_t pos = kCommonOff + msg->Common.EnvironmentOffset;
        while (pos < msgSize)
        {
            const auto entry = reader.ReadTailString(pos);
            if (!entry || entry->empty())
            {
                break;
            }
            const size_t eq = entry->find('=');
            if (eq != std::string_view::npos && eq > 0)
            {
                out.envOverrides.emplace_back(entry->substr(0, eq), entry->substr(eq + 1));
            }
            pos += entry->size() + 1;
        }
    }

    return out;
}

std::string FormatWindowsCommandLine(const std::vector<std::string>& args)
{
    std::string out;
    for (const auto& arg : args)
    {
        if (!out.empty())
        {
            out.push_back(' ');
        }

        if (!arg.empty() && arg.find_first_of(" \t\r\n\"") == std::string::npos)
        {
            out.append(arg);
            continue;
        }

        AppendQuotedWindowsArg(out, arg);
    }
    return out;
}

#if defined(_WIN32)
namespace {

using PortableHpcon = void*;
using CreatePseudoConsoleFn = HRESULT(WINAPI*)(COORD, HANDLE, HANDLE, DWORD, PortableHpcon*);
using ResizePseudoConsoleFn = HRESULT(WINAPI*)(PortableHpcon, COORD);
using ClosePseudoConsoleFn = void(WINAPI*)(PortableHpcon);

struct ConPtyApi
{
    CreatePseudoConsoleFn create = nullptr;
    ResizePseudoConsoleFn resize = nullptr;
    ClosePseudoConsoleFn close = nullptr;

    static const ConPtyApi& Get() noexcept
    {
        static const ConPtyApi api = []() {
            ConPtyApi out{};
            HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
            if (k32 != nullptr)
            {
                out.create = reinterpret_cast<CreatePseudoConsoleFn>(
                    reinterpret_cast<void*>(GetProcAddress(k32, "CreatePseudoConsole")));
                out.resize = reinterpret_cast<ResizePseudoConsoleFn>(
                    reinterpret_cast<void*>(GetProcAddress(k32, "ResizePseudoConsole")));
                out.close = reinterpret_cast<ClosePseudoConsoleFn>(
                    reinterpret_cast<void*>(GetProcAddress(k32, "ClosePseudoConsole")));
            }
            return out;
        }();
        return api;
    }

    bool Available() const noexcept
    {
        return create != nullptr && resize != nullptr && close != nullptr;
    }
};

bool IsWindowsGuiSubsystemFile(const std::wstring& exePath) noexcept
{
    if (exePath.empty())
    {
        return false;
    }
    HANDLE hFile = CreateFileW(
        exePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
    {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool isGui = false;
    if (ReadFile(hFile, &dos, sizeof(dos), &read, nullptr) && read == sizeof(dos) && dos.e_magic == IMAGE_DOS_SIGNATURE)
    {
        LARGE_INTEGER pos{};
        pos.QuadPart = dos.e_lfanew;
        if (SetFilePointerEx(hFile, pos, nullptr, FILE_BEGIN))
        {
            DWORD peSig = 0;
            IMAGE_FILE_HEADER fileHdr{};
            WORD optMagic = 0;
            if (ReadFile(hFile, &peSig, sizeof(peSig), &read, nullptr) && read == sizeof(peSig) &&
                peSig == IMAGE_NT_SIGNATURE &&
                ReadFile(hFile, &fileHdr, sizeof(fileHdr), &read, nullptr) && read == sizeof(fileHdr) &&
                ReadFile(hFile, &optMagic, sizeof(optMagic), &read, nullptr) && read == sizeof(optMagic))
            {
                // Subsystem is at offset 68 inside both IMAGE_OPTIONAL_HEADER32 and IMAGE_OPTIONAL_HEADER64.
                LARGE_INTEGER subPos{};
                subPos.QuadPart =
                    static_cast<LONGLONG>(dos.e_lfanew) + 4 + static_cast<LONGLONG>(sizeof(IMAGE_FILE_HEADER)) + 68;
                WORD subsystem = 0;
                if (SetFilePointerEx(hFile, subPos, nullptr, FILE_BEGIN) &&
                    ReadFile(hFile, &subsystem, sizeof(subsystem), &read, nullptr) && read == sizeof(subsystem))
                {
                    isGui = (subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI);
                }
            }
        }
    }

    CloseHandle(hFile);
    return isGui;
}

std::wstring BuildMergedEnvironmentBlock(const std::vector<std::pair<std::string, std::string>>& overrides)
{
    if (overrides.empty())
    {
        return {};
    }

    auto ciLess = [](const std::wstring& a, const std::wstring& b) {
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    };
    std::map<std::wstring, std::wstring, decltype(ciLess)> env(ciLess);

    LPWCH rawEnv = GetEnvironmentStringsW();
    if (rawEnv != nullptr)
    {
        const wchar_t* cur = rawEnv;
        while (*cur != L'\0')
        {
            const size_t len = wcslen(cur);
            const wchar_t* eq = wcschr(cur, L'=');
            if (eq != nullptr && eq != cur)
            {
                env[std::wstring(cur, eq)] = std::wstring(eq + 1);
            }
            cur += len + 1;
        }
        FreeEnvironmentStringsW(rawEnv);
    }

    for (const auto& [k, v] : overrides)
    {
        const std::wstring wk = utf8::ToWide(k);
        if (wk.empty())
        {
            continue;
        }
        if (v.empty())
        {
            env.erase(wk);
        }
        else
        {
            env[wk] = utf8::ToWide(v);
        }
    }

    std::wstring block;
    for (const auto& [k, v] : env)
    {
        block += k;
        block.push_back(L'=');
        block += v;
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

int32_t MapWin32ErrorToLinuxErrno(DWORD err) noexcept
{
    switch (err)
    {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return -2; // -ENOENT
    case ERROR_ACCESS_DENIED:
    case ERROR_ELEVATION_REQUIRED:
        return -13; // -EACCES
    case ERROR_BAD_EXE_FORMAT:
        return -8; // -ENOEXEC
    default:
        return -22; // -EINVAL
    }
}

void RelaySocketToPipe(NativeSocket sock, HANDLE pipeWrite) noexcept
{
    std::vector<char> buf(65536);
    for (;;)
    {
        const int n = recv(static_cast<SOCKET>(sock), buf.data(), static_cast<int>(buf.size()), 0);
        if (n <= 0)
        {
            break;
        }
        DWORD offset = 0;
        while (offset < static_cast<DWORD>(n))
        {
            DWORD written = 0;
            if (!WriteFile(pipeWrite, buf.data() + offset, static_cast<DWORD>(n) - offset, &written, nullptr) ||
                written == 0)
            {
                CloseHandle(pipeWrite);
                return;
            }
            offset += written;
        }
    }
    CloseHandle(pipeWrite);
}

void RelayPipeToSocket(HANDLE pipeRead, NativeSocket sock) noexcept
{
    std::vector<char> buf(65536);
    for (;;)
    {
        DWORD n = 0;
        if (!ReadFile(pipeRead, buf.data(), static_cast<DWORD>(buf.size()), &n, nullptr) || n == 0)
        {
            break;
        }
        int offset = 0;
        while (offset < static_cast<int>(n))
        {
            const int sent = send(static_cast<SOCKET>(sock), buf.data() + offset, static_cast<int>(n) - offset, 0);
            if (sent <= 0)
            {
                CloseHandle(pipeRead);
                return;
            }
            offset += sent;
        }
    }
    shutdown(static_cast<SOCKET>(sock), SD_SEND);
    CloseHandle(pipeRead);
}

void RunNtInteropWorker(std::vector<uint8_t> rawMsg, NtInteropHandler::ConnectHvSocketFn connectHvSocket)
{
    const auto parsed = ParseCreateNtProcessMessage(rawMsg);
    if (!parsed.has_value())
    {
        return;
    }

    // Connect 4 HvSockets in exact order: [0]StdIn, [1]StdOut, [2]StdErr, [3]Control.
    NativeSocket sockets[proto::kCreateNtProcessSocketCount] = {
        kInvalidSocket, kInvalidSocket, kInvalidSocket, kInvalidSocket};
    auto closeAllSockets = [&]() noexcept {
        for (auto& socket : sockets)
        {
            CloseNativeSocket(socket);
        }
    };
    for (auto& socket : sockets)
    {
        auto res = connectHvSocket(parsed->port);
        if (!res.Ok())
        {
            closeAllSockets();
            return;
        }
        socket = res.Value();
    }

    const std::wstring appName = utf8::ToWide(parsed->filename);
    std::wstring cmdLine = utf8::ToWide(FormatWindowsCommandLine(parsed->args));
    const std::wstring cwd = utf8::ToWide(parsed->cwd);
    std::wstring envBlock = BuildMergedEnvironmentBlock(parsed->envOverrides);

    SECURITY_ATTRIBUTES inheritableSa{};
    inheritableSa.nLength = sizeof(inheritableSa);
    inheritableSa.bInheritHandle = TRUE;

    HANDLE inRead = nullptr, inWrite = nullptr;
    HANDLE outRead = nullptr, outWrite = nullptr;
    HANDLE errRead = nullptr, errWrite = nullptr;

    const auto& conPty = ConPtyApi::Get();
    const bool useConPty = parsed->createPseudoconsole && conPty.Available();

    auto abortPipeSetup = [&]() noexcept {
        for (HANDLE h : {inRead, inWrite, outRead, outWrite})
        {
            if (h) CloseHandle(h);
        }
        closeAllSockets();
    };
    auto* pipeAttributes = useConPty ? nullptr : &inheritableSa;
    if (!CreatePipe(&inRead, &inWrite, pipeAttributes, 0) || !CreatePipe(&outRead, &outWrite, pipeAttributes, 0))
    {
        abortPipeSetup();
        return;
    }

    if (!useConPty)
    {
        SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);
        if (!CreatePipe(&errRead, &errWrite, &inheritableSa, 0))
        {
            abortPipeSetup();
            return;
        }
        SetHandleInformation(errRead, HANDLE_FLAG_INHERIT, 0);
    }

    // Start stdio relay threads BEFORE CreatePseudoConsole:
    // CreatePseudoConsole(..., PSEUDOCONSOLE_INHERIT_CURSOR) writes \x1b[6n to outWrite and
    // synchronously blocks reading inRead for the terminal cursor report (upstream interop.cpp:209,307).
    // Each relay thread takes ownership of its parent-side pipe end and closes it upon exit.
    std::thread inThread(RelaySocketToPipe, sockets[0], inWrite);
    std::thread outThread(RelayPipeToSocket, outRead, sockets[1]);
    std::thread errThread;
    if (errRead != nullptr)
    {
        errThread = std::thread(RelayPipeToSocket, errRead, sockets[2]);
    }
    else
    {
        shutdown(static_cast<SOCKET>(sockets[2]), SD_SEND);
    }

    PortableHpcon hPC = nullptr;
    STARTUPINFOEXW siEx{};
    siEx.StartupInfo.cb = sizeof(siEx);
    std::vector<uint8_t> attrBuf;
    DWORD creationFlags = CREATE_UNICODE_ENVIRONMENT;

    int32_t createStatus = 0;
    if (useConPty)
    {
        const COORD sz{
            static_cast<SHORT>(parsed->columns > 0 ? parsed->columns : 80),
            static_cast<SHORT>(parsed->rows > 0 ? parsed->rows : 24)};
        HRESULT hr = conPty.create(sz, inRead, outWrite, PSEUDOCONSOLE_INHERIT_CURSOR, &hPC);
        if (FAILED(hr))
        {
            hr = conPty.create(sz, inRead, outWrite, 0, &hPC);
        }
        if (SUCCEEDED(hr) && hPC != nullptr)
        {
            SIZE_T attrSize = 0;
            InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
            attrBuf.resize(attrSize);
            auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
            if (InitializeProcThreadAttributeList(attributes, 1, 0, &attrSize))
            {
                siEx.lpAttributeList = attributes;
            }
        }
        if (siEx.lpAttributeList && UpdateProcThreadAttribute(
                siEx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, sizeof(hPC), nullptr, nullptr))
        {
            creationFlags |= EXTENDED_STARTUPINFO_PRESENT;
        }
        else
        {
            createStatus = -22; // -EINVAL
        }
    }
    else
    {
        creationFlags |= CREATE_NO_WINDOW;
        siEx.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        siEx.StartupInfo.hStdInput = inRead;
        siEx.StartupInfo.hStdOutput = outWrite;
        siEx.StartupInfo.hStdError = errWrite;
    }

    PROCESS_INFORMATION pi{};
    if (createStatus == 0)
    {
        const BOOL ok = CreateProcessW(
            appName.empty() ? nullptr : appName.c_str(),
            cmdLine.empty() ? nullptr : cmdLine.data(),
            nullptr,
            nullptr,
            useConPty ? FALSE : TRUE,
            creationFlags,
            envBlock.empty() ? nullptr : envBlock.data(),
            cwd.empty() ? nullptr : cwd.c_str(),
            &siEx.StartupInfo,
            &pi);
        if (!ok)
        {
            createStatus = MapWin32ErrorToLinuxErrno(GetLastError());
        }
    }
    const bool isGui = createStatus == 0 && IsWindowsGuiSubsystemFile(appName);

    if (siEx.lpAttributeList)
    {
        DeleteProcThreadAttributeList(siEx.lpAttributeList);
    }

    // Close child-side pipe ends in parent so EOF propagates cleanly.
    CloseHandle(inRead);
    CloseHandle(outWrite);
    if (errWrite != nullptr)
    {
        CloseHandle(errWrite);
    }

    // Send raw LX_INIT_CREATE_PROCESS_RESPONSE (TransactionId=0, Step=0) on Sockets[3].
    proto::LX_INIT_CREATE_PROCESS_RESPONSE resp{};
    resp.Result = createStatus;
    resp.SignalPipeId = 0;
    resp.Flags = isGui ? 0x1u : 0; // LX_INIT_CREATE_PROCESS_RESULT_FLAG_GUI_APPLICATION
    (void)SendAllRawSocket(sockets[3], FixedMessageBytes(resp));

    if (createStatus != 0)
    {
        if (hPC != nullptr)
        {
            conPty.close(hPC);
        }
        shutdown(static_cast<SOCKET>(sockets[0]), SD_BOTH);
        shutdown(static_cast<SOCKET>(sockets[1]), SD_BOTH);
        shutdown(static_cast<SOCKET>(sockets[2]), SD_BOTH);
        inThread.join();
        outThread.join();
        if (errThread.joinable()) errThread.join();
        closeAllSockets();
        return;
    }

    // Wait for process exit or guest resize messages (upstream interop.cpp:429-483).
    HANDLE recvEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (recvEvt != nullptr)
    {
        const SOCKET ctrlSock = static_cast<SOCKET>(sockets[3]);
        std::vector<uint8_t> pending;
        uint8_t chunk[256]{};
        OVERLAPPED ov{};

        auto postRecv = [&]() -> bool {
            ResetEvent(recvEvt);
            ov = {};
            ov.hEvent = recvEvt;
            WSABUF wbuf{static_cast<ULONG>(sizeof(chunk)), reinterpret_cast<CHAR*>(chunk)};
            DWORD flags = 0;
            DWORD bytes = 0;
            const int rc = WSARecv(ctrlSock, &wbuf, 1, &bytes, &flags, &ov, nullptr);
            if (rc == 0)
            {
                SetEvent(recvEvt);
                return true;
            }
            return WSAGetLastError() == WSA_IO_PENDING;
        };

        auto applyResizes = [&](DWORD bytesRead) {
            pending.insert(pending.end(), chunk, chunk + bytesRead);
            size_t offset = 0;
            while (pending.size() - offset >= sizeof(proto::LX_INIT_WINDOW_SIZE_CHANGED))
            {
                proto::LX_INIT_WINDOW_SIZE_CHANGED msg{};
                std::memcpy(&msg, pending.data() + offset, sizeof(msg));
                offset += sizeof(msg);
                if (hPC && msg.Header.MessageType == proto::LxInitMessageWindowSizeChanged &&
                    msg.Header.MessageSize == sizeof(msg))
                {
                    conPty.resize(hPC, COORD{static_cast<SHORT>(msg.Columns), static_cast<SHORT>(msg.Rows)});
                }
            }
            pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(offset));
        };

        if (postRecv())
        {
            HANDLE waitHandles[2] = {pi.hProcess, recvEvt};
            for (;;)
            {
                const DWORD waitRes = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
                DWORD bytesRead = 0;
                DWORD flags = 0;
                if (waitRes != WAIT_OBJECT_0 + 1)
                {
                    // On process exit or wait failure, drain the receive before its storage goes away.
                    CancelIoEx(reinterpret_cast<HANDLE>(ctrlSock), &ov);
                    WSAGetOverlappedResult(ctrlSock, &ov, &bytesRead, TRUE, &flags);
                    break;
                }

                if (WSAGetOverlappedResult(ctrlSock, &ov, &bytesRead, FALSE, &flags) && bytesRead != 0)
                {
                    applyResizes(bytesRead);
                    if (postRecv())
                    {
                        continue;
                    }
                }

                // Guest disconnected. Preserve GUI processes and terminate running console children.
                if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0 && !isGui)
                {
                    TerminateProcess(pi.hProcess, 1);
                }
                break;
            }
        }
        CloseHandle(recvEvt);
    }
    else
    {
        WaitForSingleObject(pi.hProcess, INFINITE);
    }

    // Ensure process handle has signaled before reading exit code.
    if (!isGui || WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0)
    {
        WaitForSingleObject(pi.hProcess, INFINITE);
    }

    DWORD winExitCode = 0;
    if (!GetExitCodeProcess(pi.hProcess, &winExitCode) || winExitCode == STILL_ACTIVE)
    {
        winExitCode = 0;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Closing ConPTY flushes all buffered output to outRead so outThread drains completely.
    if (hPC != nullptr)
    {
        conPty.close(hPC);
    }

    // Unblock stdin relay and drain stdout/stderr before sending ExitStatus.
    shutdown(static_cast<SOCKET>(sockets[0]), SD_BOTH);
    outThread.join();
    if (errThread.joinable()) errThread.join();

    // Send raw LX_INIT_PROCESS_EXIT_STATUS (TransactionId=0, Step=0) on Sockets[3].
    proto::LX_INIT_PROCESS_EXIT_STATUS exitMsg{};
    exitMsg.ExitCode = static_cast<int32_t>(winExitCode);
    (void)SendAllRawSocket(sockets[3], FixedMessageBytes(exitMsg));

    inThread.join();
    closeAllSockets();
}

} // namespace
#endif

NtInteropHandler::~NtInteropHandler()
{
    StopDistroListener();
}

void NtInteropHandler::HandleCreateNtProcess(
    std::span<const uint8_t> messageBytes,
    ConnectHvSocketFn connectHvSocket)
{
#if defined(_WIN32)
    std::vector<uint8_t> copy(messageBytes.begin(), messageBytes.end());
    std::thread(RunNtInteropWorker, std::move(copy), std::move(connectHvSocket)).detach();
#else
    (void)messageBytes;
    (void)connectHvSocket;
#endif
}

void NtInteropHandler::StartDistroListener(NativeSocket interopSocket, ConnectHvSocketFn connectHvSocket)
{
    StopDistroListener();
    if (interopSocket == kInvalidSocket)
    {
        return;
    }

    m_stop.store(false, std::memory_order_release);
    m_distroInteropChannel = Channel(interopSocket, "DistroInterop");
    m_listenerThread = std::thread([this, connectFn = std::move(connectHvSocket)]() {
        std::vector<uint8_t> buf;
        while (!m_stop.load(std::memory_order_acquire))
        {
            auto res = m_distroInteropChannel.ReceiveMessageOrClosed(buf, kInfiniteTimeout);
            if (!res.Ok() || !res.Value())
            {
                break;
            }
            proto::MessageReader reader(buf);
            if (!reader.HasValidHeader())
            {
                break;
            }
            const auto msgType = reader.Header()->MessageType;
            if (msgType == proto::LxInitMessageCreateProcessUtilityVm)
            {
                HandleCreateNtProcess(buf, connectFn);
            }
            else if (msgType == proto::LxInitMessageExitStatus)
            {
                // Echo back exit status ack if received on distro channel.
                (void)m_distroInteropChannel.SendMessage(buf, kDefaultChannelTimeoutMs);
            }
        }
    });
}

void NtInteropHandler::StopDistroListener()
{
    m_stop.store(true, std::memory_order_release);
    m_distroInteropChannel.Close();
    if (m_listenerThread.joinable())
    {
        m_listenerThread.join();
    }
}

} // namespace wsl::portable::session
