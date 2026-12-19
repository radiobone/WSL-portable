// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "ConsoleTerminal.h"
#include "NtInterop.h"
#include "../common/Utf8.h"

#include <algorithm>
#include <atomic>
#include <functional>
#include <iterator>
#include <memory>
#include <optional>
#include <thread>
#include <utility>
#include <vector>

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

#ifndef ENABLE_VIRTUAL_TERMINAL_INPUT
#define ENABLE_VIRTUAL_TERMINAL_INPUT 0x0200
#endif
#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif
#ifndef DISABLE_NEWLINE_AUTO_RETURN
#define DISABLE_NEWLINE_AUTO_RETURN 0x0008
#endif
#ifndef CONSOLE_READ_NOWAIT
#define CONSOLE_READ_NOWAIT 0x0002
#endif
#endif

namespace wsl::portable::session {

int DecodeLinuxWaitStatus(int32_t exitStatus) noexcept
{
    // Upstream src/linux/init/init.cpp:2144-2155 already unpacks WIFEXITED -> WEXITSTATUS
    // before sending LX_INIT_PROCESS_EXIT_STATUS, matching src/windows/common/interop.cpp:601.
    return static_cast<int>(exitStatus);
}

#if defined(_WIN32)
namespace {

using ReadConsoleInputExWFn = BOOL(WINAPI*)(HANDLE, PINPUT_RECORD, DWORD, LPDWORD, USHORT);

ReadConsoleInputExWFn GetReadConsoleInputExW() noexcept
{
    static const ReadConsoleInputExWFn fn = []() -> ReadConsoleInputExWFn {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32 == nullptr)
        {
            return nullptr;
        }
        return reinterpret_cast<ReadConsoleInputExWFn>(
            reinterpret_cast<void*>(GetProcAddress(k32, "ReadConsoleInputExW")));
    }();
    return fn;
}

bool IsConsoleHandle(HANDLE h) noexcept
{
    if (h == nullptr || h == INVALID_HANDLE_VALUE)
    {
        return false;
    }
    DWORD mode = 0;
    return GetConsoleMode(h, &mode) != FALSE;
}

ConsoleSize QueryConsoleWindowSize(HANDLE outHandle) noexcept
{
    if (outHandle != nullptr && outHandle != INVALID_HANDLE_VALUE)
    {
        CONSOLE_SCREEN_BUFFER_INFOEX info{};
        info.cbSize = sizeof(info);
        if (GetConsoleScreenBufferInfoEx(outHandle, &info))
        {
            const int cols = static_cast<int>(info.srWindow.Right) - static_cast<int>(info.srWindow.Left) + 1;
            const int rows = static_cast<int>(info.srWindow.Bottom) - static_cast<int>(info.srWindow.Top) + 1;
            if (cols > 0 && rows > 0)
            {
                return ConsoleSize{static_cast<uint16_t>(cols), static_cast<uint16_t>(rows)};
            }
        }
    }
    return ConsoleSize{120, 30};
}

bool SetConsoleModeSafe(HANDLE handle, DWORD mode) noexcept
{
    if (SetConsoleMode(handle, mode))
    {
        return true;
    }
    // DISABLE_NEWLINE_AUTO_RETURN is not supported on every console host (matches ConsoleState.cpp:31).
    if ((mode & DISABLE_NEWLINE_AUTO_RETURN) != 0)
    {
        const DWORD fallback = mode & ~static_cast<DWORD>(DISABLE_NEWLINE_AUTO_RETURN);
        if (SetConsoleMode(handle, fallback))
        {
            return true;
        }
    }
    return false;
}

HANDLE OpenConsoleHandle(const wchar_t* name) noexcept
{
    HANDLE handle = CreateFileW(
        name,
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    return handle == INVALID_HANDLE_VALUE ? nullptr : handle;
}

class ScopedConsoleMode
{
public:
    ScopedConsoleMode() noexcept = default;

    ~ScopedConsoleMode() noexcept
    {
        if (m_savedInputCp)
        {
            SetConsoleCP(*m_savedInputCp);
        }
        if (m_savedInputMode)
        {
            SetConsoleModeSafe(m_conIn, *m_savedInputMode);
        }
        if (m_savedOutputCp)
        {
            SetConsoleOutputCP(*m_savedOutputCp);
        }
        if (m_savedOutputMode)
        {
            SetConsoleModeSafe(m_conOut, *m_savedOutputMode);
        }
        if (m_savedTitle)
        {
            SetConsoleTitleW(m_savedTitle->c_str());
        }
        if (m_conIn != nullptr)
        {
            CloseHandle(m_conIn);
        }
        if (m_conOut != nullptr)
        {
            CloseHandle(m_conOut);
        }
    }

    ScopedConsoleMode(const ScopedConsoleMode&) = delete;
    ScopedConsoleMode& operator=(const ScopedConsoleMode&) = delete;

    HANDLE ConIn() const noexcept { return m_conIn; }
    HANDLE ConOut() const noexcept { return m_conOut; }

    void EnterInteractive(std::string_view distroName)
    {
        if (m_conIn != nullptr)
        {
            m_savedInputCp = GetConsoleCP();
            SetConsoleCP(CP_UTF8);

            DWORD mode = 0;
            if (GetConsoleMode(m_conIn, &mode))
            {
                DWORD newMode = mode;
                newMode |= (ENABLE_WINDOW_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
                newMode &= ~static_cast<DWORD>(
                    ENABLE_ECHO_INPUT | ENABLE_INSERT_MODE | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
                if (SetConsoleModeSafe(m_conIn, newMode))
                {
                    m_savedInputMode = mode;
                }
            }
        }

        if (m_conOut != nullptr)
        {
            SetOutputVtUtf8();

            // Save and update window title (WSL Portable - <Distro>).
            wchar_t origTitle[512]{};
            const DWORD titleLen = GetConsoleTitleW(origTitle, static_cast<DWORD>(std::size(origTitle)));
            if (titleLen > 0 && titleLen < std::size(origTitle))
            {
                m_savedTitle = std::wstring(origTitle, titleLen);
            }
            std::wstring newTitle = L"WSL Portable";
            if (!distroName.empty())
            {
                newTitle += L" - ";
                newTitle += utf8::ToWide(distroName);
            }
            SetConsoleTitleW(newTitle.c_str());
        }
    }

    void SetOutputVtUtf8() noexcept
    {
        if (m_conOut == nullptr)
        {
            return;
        }
        m_savedOutputCp = GetConsoleOutputCP();
        SetConsoleOutputCP(CP_UTF8);
        DWORD mode = 0;
        if (GetConsoleMode(m_conOut, &mode))
        {
            const DWORD newMode =
                mode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
            if (SetConsoleModeSafe(m_conOut, newMode))
            {
                m_savedOutputMode = mode;
            }
        }
    }

private:
    HANDLE m_conIn = OpenConsoleHandle(L"CONIN$");
    HANDLE m_conOut = OpenConsoleHandle(L"CONOUT$");
    std::optional<UINT> m_savedInputCp;
    std::optional<UINT> m_savedOutputCp;
    std::optional<DWORD> m_savedInputMode;
    std::optional<DWORD> m_savedOutputMode;
    std::optional<std::wstring> m_savedTitle;
};

bool IsActionableKeyEvent(const KEY_EVENT_RECORD& key) noexcept
{
    // Exact match to upstream src/windows/common/HandleIO.cpp:104-110:
    // - Reject zero-repeat events.
    // - Reject NUL chars that came directly from a keyboard scancode or ENHANCED_KEY (e.g. bare Ctrl/Shift/VolumeUp).
    // - Accept NUL chars with ScanCode==0 && ENHANCED_KEY==0 (e.g. VT-injected Ctrl+Space / Ctrl+@).
    if (key.wRepeatCount == 0)
    {
        return false;
    }
    if (key.uChar.UnicodeChar == 0 &&
        (key.wVirtualScanCode != 0 || (key.dwControlKeyState & ENHANCED_KEY) != 0))
    {
        return false;
    }
    return true;
}

void WriteAllToWinHandle(HANDLE outHandle, const char* data, size_t len) noexcept
{
    if (outHandle == nullptr || outHandle == INVALID_HANDLE_VALUE || len == 0)
    {
        return;
    }
    size_t offset = 0;
    while (offset < len)
    {
        DWORD written = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - offset, 65536));
        if (!WriteFile(outHandle, data + offset, chunk, &written, nullptr) || written == 0)
        {
            break;
        }
        offset += written;
    }
}

void PumpGuestOutputToHandle(NativeSocket guestSocket, HANDLE winOutputHandle) noexcept
{
    std::vector<char> buf(65536);
    const SOCKET s = static_cast<SOCKET>(guestSocket);
    for (;;)
    {
        const int n = recv(s, buf.data(), static_cast<int>(buf.size()), 0);
        if (n <= 0)
        {
            break;
        }
        WriteAllToWinHandle(winOutputHandle, buf.data(), static_cast<size_t>(n));
    }
}

void SendConsoleUtf16Chunk(NativeSocket stdInSocket, std::wstring_view chunk, WORD repeatCount = 1) noexcept
{
    if (chunk.empty() || stdInSocket == kInvalidSocket)
    {
        return;
    }
    const std::string text = utf8::FromWide(chunk);
    if (text.empty())
    {
        return;
    }

    for (WORD r = 0; r < repeatCount; ++r)
    {
        const auto res = SendAllRawSocket(
            stdInSocket,
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
            kDefaultChannelTimeoutMs);
        if (!res.Ok())
        {
            break;
        }
    }
}

void PumpInteractiveConsoleInput(
    HANDLE conIn,
    HANDLE conOut,
    NativeSocket stdInSocket,
    Channel& terminalControlChannel,
    HANDLE stopEvent) noexcept
{
    const auto readConsoleEx = GetReadConsoleInputExW();
    constexpr DWORD kBatchMax = 64;
    INPUT_RECORD records[kBatchMax]{};

    auto readNoWait = [&](INPUT_RECORD* dst, DWORD count, DWORD& outRead) -> bool {
        outRead = 0;
        if (readConsoleEx != nullptr)
        {
            return readConsoleEx(conIn, dst, count, &outRead, CONSOLE_READ_NOWAIT) != FALSE;
        }
        DWORD avail = 0;
        if (!GetNumberOfConsoleInputEvents(conIn, &avail) || avail == 0)
        {
            return true;
        }
        const DWORD toRead = std::min<DWORD>(count, avail);
        return ReadConsoleInputW(conIn, dst, toRead, &outRead) != FALSE;
    };

    const HANDLE waitHandles[2] = {conIn, stopEvent};
    ConsoleSize lastSize = QueryConsoleWindowSize(conOut);
    wchar_t pendingHighSurrogate = 0;

    auto isHighSurrogate = [](wchar_t ch) noexcept -> bool {
        return ch >= 0xD800 && ch <= 0xDBFF;
    };

    for (;;)
    {
        const DWORD waitRes = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
        if (waitRes != WAIT_OBJECT_0)
        {
            break; // stopEvent signaled or error
        }

        // Drain all available input records without blocking.
        for (;;)
        {
            DWORD count = 0;
            if (!readNoWait(records, kBatchMax, count) || count == 0)
            {
                // No more queued records right now; flush any lone high surrogate if present.
                if (pendingHighSurrogate != 0)
                {
                    SendConsoleUtf16Chunk(stdInSocket, {&pendingHighSurrogate, 1});
                    pendingHighSurrogate = 0;
                }
                break;
            }

            std::wstring utf16Batch;
            utf16Batch.reserve(count + 1);
            if (pendingHighSurrogate != 0)
            {
                utf16Batch.push_back(pendingHighSurrogate);
                pendingHighSurrogate = 0;
            }

            auto flushBatch = [&](bool holdTrailingHighSurrogate) {
                if (utf16Batch.empty())
                {
                    return;
                }
                if (holdTrailingHighSurrogate && isHighSurrogate(utf16Batch.back()))
                {
                    pendingHighSurrogate = utf16Batch.back();
                    utf16Batch.pop_back();
                }
                if (!utf16Batch.empty())
                {
                    SendConsoleUtf16Chunk(stdInSocket, utf16Batch);
                    utf16Batch.clear();
                }
            };

            for (DWORD i = 0; i < count; ++i)
            {
                const INPUT_RECORD& rec = records[i];
                if (rec.EventType == KEY_EVENT)
                {
                    const KEY_EVENT_RECORD& key = rec.Event.KeyEvent;
                    if (!key.bKeyDown && key.wVirtualKeyCode != VK_MENU)
                    {
                        continue;
                    }
                    if (!IsActionableKeyEvent(key))
                    {
                        continue;
                    }
                    if (key.wRepeatCount > 1)
                    {
                        flushBatch(/*holdTrailingHighSurrogate=*/false);
                        const wchar_t ch = key.uChar.UnicodeChar;
                        SendConsoleUtf16Chunk(stdInSocket, {&ch, 1}, key.wRepeatCount);
                    }
                    else
                    {
                        utf16Batch.push_back(key.uChar.UnicodeChar);
                    }
                }
                else if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT)
                {
                    flushBatch(/*holdTrailingHighSurrogate=*/false);
                    const ConsoleSize cur = QueryConsoleWindowSize(conOut);
                    if (cur.columns != lastSize.columns || cur.rows != lastSize.rows)
                    {
                        lastSize = cur;
                        proto::LX_INIT_WINDOW_SIZE_CHANGED resizeMsg{};
                        resizeMsg.Rows = cur.rows;
                        resizeMsg.Columns = cur.columns;
                        (void)terminalControlChannel.SendStruct(resizeMsg);
                    }
                }
            }

            // Carry a trailing UTF-16 high surrogate to the next batch so emojis/surrogate pairs aren't split.
            flushBatch(/*holdTrailingHighSurrogate=*/true);
        }
    }
}

// May outlive the terminal when a pipe writer keeps ReadFile blocked. Only
// the last owner closes the socket, so the reader never observes a reused handle.
struct PipeInput
{
    NativeSocket socket;
    std::atomic<DWORD> threadId{0};
    std::atomic<bool> done{false};

    explicit PipeInput(NativeSocket s) noexcept : socket(s) {}
    ~PipeInput() noexcept
    {
        CloseNativeSocket(socket);
    }
};

void PumpPipeStdIn(HANDLE stdInHandle, std::shared_ptr<PipeInput> input) noexcept
{
    input->threadId.store(GetCurrentThreadId(), std::memory_order_release);
    if (stdInHandle != nullptr && stdInHandle != INVALID_HANDLE_VALUE)
    {
        std::vector<uint8_t> buf(65536);
        DWORD bytesRead = 0;
        while (ReadFile(stdInHandle, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, nullptr) && bytesRead != 0)
        {
            if (!SendAllRawSocket(input->socket, {buf.data(), bytesRead}, kInfiniteTimeout).Ok())
            {
                break;
            }
        }
    }

    // Notify Linux of stdin EOF even if the host has no standard input handle.
    shutdown(static_cast<SOCKET>(input->socket), SD_SEND);
    input->done.store(true, std::memory_order_release);
}

} // namespace
#endif

StdHandleCapabilities ProbeConsoleCapabilities() noexcept
{
    StdHandleCapabilities caps{};
#if defined(_WIN32)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    caps.isStdInConsole = IsConsoleHandle(hIn);
    caps.isStdOutConsole = IsConsoleHandle(hOut);
    caps.isStdErrConsole = IsConsoleHandle(hErr);

    if (caps.isStdOutConsole)
    {
        caps.size = QueryConsoleWindowSize(hOut);
    }
    else if (caps.isStdErrConsole)
    {
        caps.size = QueryConsoleWindowSize(hErr);
    }
    else if (HANDLE conOut = OpenConsoleHandle(L"CONOUT$"))
    {
        caps.size = QueryConsoleWindowSize(conOut);
        CloseHandle(conOut);
    }
#endif
    return caps;
}

Result<int> RunTerminalSession(ProcessChannels channels, const TerminalSessionOptions& options)
{
#if !defined(_WIN32)
    CloseProcessChannels(channels);
    (void)options;
    return Result<int>::Fail(ErrorCode::FeatureUnavailable, "ConsoleTerminal is only supported on Windows");
#else
    if (channels.stdIn == kInvalidSocket || channels.stdOut == kInvalidSocket ||
        channels.stdErr == kInvalidSocket || channels.control == kInvalidSocket ||
        channels.interop == kInvalidSocket)
    {
        CloseProcessChannels(channels);
        return Result<int>::Fail(ErrorCode::InvalidArgument, "RunTerminalSession requires 5 valid HvSockets");
    }

    const StdHandleCapabilities caps = ProbeConsoleCapabilities();
    ScopedConsoleMode consoleMode;
    if (caps.isStdInConsole)
    {
        consoleMode.EnterInteractive(options.distroName);
    }
    else if (caps.isStdOutConsole || caps.isStdErrConsole)
    {
        consoleMode.SetOutputVtUtf8();
    }

    // Wrap Sockets[3] (TerminalControl, sequence numbers ignored) and Sockets[4] (Control/Interop).
    Channel terminalControlChannel(std::exchange(channels.control, kInvalidSocket), "TerminalControl");
    terminalControlChannel.IgnoreSequenceNumbers(true);

    Channel controlChannel(std::exchange(channels.interop, kInvalidSocket), "Control");

    HANDLE stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);

    std::thread stdOutThread(PumpGuestOutputToHandle, channels.stdOut, hOut);
    std::thread stdErrThread(PumpGuestOutputToHandle, channels.stdErr, hErr);

    std::thread stdInThread;
    std::shared_ptr<PipeInput> pipeInput;
    if (caps.isStdInConsole && consoleMode.ConIn() != nullptr)
    {
        HANDLE conOut = consoleMode.ConOut() != nullptr ? consoleMode.ConOut() : hOut;
        stdInThread = std::thread(
            PumpInteractiveConsoleInput, consoleMode.ConIn(), conOut, channels.stdIn,
            std::ref(terminalControlChannel), stopEvent);
    }
    else
    {
        pipeInput = std::make_shared<PipeInput>(std::exchange(channels.stdIn, kInvalidSocket));
        stdInThread = std::thread(PumpPipeStdIn, hIn, pipeInput);
    }

    // Main control loop on Sockets[4] (ControlChannel):
    // Handles LX_INIT_CREATE_NT_PROCESS_UTILITY_VM (binfmt interop) and LX_INIT_PROCESS_EXIT_STATUS.
    std::optional<int> exitCode;
    std::vector<uint8_t> msgBuf;
    for (;;)
    {
        auto rx = controlChannel.ReceiveMessageOrClosed(msgBuf, kInfiniteTimeout);
        if (!rx.Ok() || !rx.Value())
        {
            break;
        }

        proto::MessageReader reader(msgBuf);
        if (!reader.HasValidHeader())
        {
            break;
        }

        const auto msgType = reader.Header()->MessageType;
        if (msgType == proto::LxInitMessageExitStatus)
        {
            const auto* exitMsg = reader.As<proto::LX_INIT_PROCESS_EXIT_STATUS>();
            if (exitMsg != nullptr)
            {
                // CRITICAL (PROTOCOL_SPEC.md Section 5.2):
                // Echo LX_INIT_PROCESS_EXIT_STATUS immediately back on Sockets[4] BEFORE draining stdout/stderr!
                // Guest relay thread blocks waiting for this echo ACK before closing Sockets[1]/[2].
                (void)controlChannel.SendStruct(*exitMsg);
                exitCode = DecodeLinuxWaitStatus(exitMsg->ExitCode);
            }
            break;
        }

        if (msgType == proto::LxInitMessageCreateProcessUtilityVm && options.enableInterop && options.connectHvSocket)
        {
            NtInteropHandler::HandleCreateNtProcess(msgBuf, options.connectHvSocket);
        }
    }

    // Signal interactive stdin thread to wake up immediately.
    if (stopEvent != nullptr)
    {
        SetEvent(stopEvent);
    }

    // On abnormal control channel disconnect (VM crash / forced teardown without ExitStatus),
    // unblock stdout/stderr sockets so joining cannot hang indefinitely.
    if (!exitCode.has_value())
    {
        shutdown(static_cast<SOCKET>(channels.stdOut), SD_BOTH);
        shutdown(static_cast<SOCKET>(channels.stdErr), SD_BOTH);
    }

    // Wait for guest stdout/stderr to finish draining completely (all output flushed after ExitStatus ACK).
    stdOutThread.join();
    stdErrThread.join();

    // Clean up stdin thread.
    if (pipeInput)
    {
        shutdown(static_cast<SOCKET>(pipeInput->socket), SD_BOTH);
        if (!pipeInput->done.load(std::memory_order_acquire))
        {
            const DWORD tid = pipeInput->threadId.load(std::memory_order_acquire);
            if (tid != 0)
            {
                HANDLE hThread = OpenThread(THREAD_SET_CONTEXT | SYNCHRONIZE, FALSE, tid);
                if (hThread != nullptr)
                {
                    CancelSynchronousIo(hThread);
                    WaitForSingleObject(hThread, 150);
                    CloseHandle(hThread);
                }
            }
        }
    }
    if (pipeInput && !pipeInput->done.load(std::memory_order_acquire))
    {
        // The detached reader keeps PipeInput alive until the upstream writer closes.
        stdInThread.detach();
    }
    else
    {
        stdInThread.join();
    }

    CloseProcessChannels(channels);
    terminalControlChannel.Close();
    controlChannel.Close();

    if (stopEvent != nullptr)
    {
        CloseHandle(stopEvent);
    }

    return Result<int>::Success(exitCode.value_or(1));
#endif
}

} // namespace wsl::portable::session
