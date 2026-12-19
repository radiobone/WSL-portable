// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "SessionMux.h"
#include "WslGuestSession.h"

#include "../common/Utf8.h"
#include "../third_party/nlohmann/json.hpp"

#include <algorithm>
#include <cstring>
#include <list>
#include <optional>
#include <utility>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#ifdef SendMessage
#undef SendMessage
#endif
#endif

namespace wsl::portable::session {

namespace {

proto::Guid ReadGuid(const nlohmann::json& object, const char* key)
{
    return proto::Guid::FromString(object.value(key, std::string{})).value_or(proto::Guid{});
}

template <typename T, typename Decode>
Result<T> DecodeObject(std::string_view jsonText, const char* name, Decode decode)
{
    try
    {
        const auto json = nlohmann::json::parse(jsonText);
        if (!json.is_object())
        {
            return Result<T>::Fail(ErrorCode::ProtocolError, std::string(name) + " must be JSON object");
        }
        return Result<T>::Success(decode(json));
    }
    catch (const std::exception& ex)
    {
        return Result<T>::Fail(ErrorCode::ProtocolError, std::string("Invalid ") + name + " JSON: " + ex.what());
    }
}

template <typename T>
Result<T> DecodeReply(
    const Result<MuxFrame>& reply,
    MuxMessageType expected,
    const char* typeError,
    Result<T> (*decode)(std::string_view))
{
    if (!reply.Ok())
    {
        return Result<T>::Fail(reply.Error());
    }
    if (reply.Value().type != expected)
    {
        return Result<T>::Fail(ErrorCode::ProtocolError, typeError);
    }
    return decode(reply.Value().payload);
}

void WriteLe16(uint8_t* dst, uint16_t v) noexcept
{
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void WriteLe32(uint8_t* dst, uint32_t v) noexcept
{
    dst[0] = static_cast<uint8_t>(v & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

uint16_t ReadLe16(const uint8_t* src) noexcept
{
    return static_cast<uint16_t>(
        static_cast<uint32_t>(src[0]) | (static_cast<uint32_t>(src[1]) << 8));
}

uint32_t ReadLe32(const uint8_t* src) noexcept
{
    return static_cast<uint32_t>(src[0]) | (static_cast<uint32_t>(src[1]) << 8) |
           (static_cast<uint32_t>(src[2]) << 16) | (static_cast<uint32_t>(src[3]) << 24);
}

struct MuxHeader
{
    MuxMessageType type;
    uint32_t payloadLength;
};

Result<MuxHeader> DecodeMuxHeader(std::span<const uint8_t> bytes)
{
    if (bytes.size() < kMuxHeaderSize)
    {
        return Result<MuxHeader>::Fail(ErrorCode::ProtocolError, "Truncated SessionMux frame header");
    }
    if (ReadLe32(bytes.data()) != kMuxMagic)
    {
        return Result<MuxHeader>::Fail(ErrorCode::ProtocolError, "Invalid SessionMux magic");
    }
    if (ReadLe16(bytes.data() + 4) != kMuxVersion)
    {
        return Result<MuxHeader>::Fail(ErrorCode::ProtocolError, "Unsupported SessionMux protocol version");
    }
    const uint32_t payloadLength = ReadLe32(bytes.data() + 8);
    if (payloadLength > kMuxMaxPayloadSize)
    {
        return Result<MuxHeader>::Fail(ErrorCode::ProtocolError, "SessionMux payload exceeds maximum size");
    }
    return Result<MuxHeader>::Success({static_cast<MuxMessageType>(ReadLe16(bytes.data() + 6)), payloadLength});
}

#if defined(_WIN32)

std::wstring BuildMediumIlPipeSddl()
{
    std::wstring userSid;
    bool isElevated = false;
    HANDLE hToken = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken))
    {
        DWORD needed = 0;
        GetTokenInformation(hToken, TokenUser, nullptr, 0, &needed);
        if (needed > 0)
        {
            std::vector<uint8_t> buf(needed);
            if (GetTokenInformation(hToken, TokenUser, buf.data(), needed, &needed))
            {
                const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
                LPWSTR sidStr = nullptr;
                if (ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr != nullptr)
                {
                    userSid = sidStr;
                    LocalFree(sidStr);
                }
            }
        }
        TOKEN_ELEVATION elev{};
        DWORD elevLen = 0;
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &elevLen))
        {
            isElevated = (elev.TokenIsElevated != 0);
        }
        CloseHandle(hToken);
    }

    // Grant SYSTEM, Builtin Admins, and current user full access.
    // Only attach an explicit Medium-IL SACL when running elevated (High-IL) so non-elevated
    // same-user terminals can connect; when already Medium-IL, Windows assigns Medium-IL by
    // default and omitting the SACL avoids restricted-token privilege errors.
    std::wstring sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)";
    if (!userSid.empty())
    {
        sddl += L"(A;;GA;;;";
        sddl += userSid;
        sddl += L")";
    }
    if (isElevated)
    {
        sddl += L"S:(ML;;NW;;;ME)";
    }
    return sddl;
}

// Client handles are synchronous. Server I/O stays overlapped even for the final
// shutdown reply, which must ignore the stop event.
struct MuxPipe
{
    HANDLE handle;
    bool overlapped;
    HANDLE stopEvent = nullptr;

    bool WriteFrame(MuxMessageType type, std::string_view payload) const
    {
        const auto wire = EncodeMuxFrame(type, payload);
        if (!Transfer(std::span<const uint8_t>(wire), WriteFile, 15000))
        {
            return false;
        }
        FlushFileBuffers(handle);
        return true;
    }

    bool ReadExact(std::span<uint8_t> buffer) const noexcept
    {
        return Transfer(buffer, ReadFile, INFINITE);
    }

    Result<MuxFrame> ReadFrame() const
    {
        uint8_t bytes[kMuxHeaderSize]{};
        if (!ReadExact(bytes))
        {
            return Result<MuxFrame>::Fail(ErrorCode::IoError, "Named pipe closed while reading header");
        }
        const auto header = DecodeMuxHeader(bytes);
        if (!header.Ok())
        {
            return Result<MuxFrame>::Fail(ErrorCode::ProtocolError, "Invalid SessionMux frame header on pipe");
        }

        MuxFrame frame{};
        frame.type = header.Value().type;
        frame.payload.resize(header.Value().payloadLength);
        if (!frame.payload.empty() && !ReadExact({reinterpret_cast<uint8_t*>(frame.payload.data()), frame.payload.size()}))
        {
            return Result<MuxFrame>::Fail(ErrorCode::IoError, "Named pipe closed mid-frame");
        }
        return Result<MuxFrame>::Success(std::move(frame));
    }

private:
    template <typename Byte, typename Operation>
    bool Transfer(std::span<Byte> data, Operation operation, DWORD timeout) const noexcept
    {
        HANDLE event = overlapped ? CreateEventW(nullptr, TRUE, FALSE, nullptr) : nullptr;
        if (overlapped && event == nullptr)
        {
            return false;
        }

        while (!data.empty())
        {
            OVERLAPPED ov{};
            if (overlapped)
            {
                ResetEvent(event);
                ov.hEvent = event;
            }
            DWORD transferred = 0;
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size(), 65536));
            if (!operation(handle, data.data(), chunk, &transferred, overlapped ? &ov : nullptr))
            {
                if (!overlapped || GetLastError() != ERROR_IO_PENDING)
                {
                    break;
                }
                HANDLE waits[] = {event, stopEvent};
                if (WaitForMultipleObjects(stopEvent ? 2u : 1u, waits, FALSE, timeout) != WAIT_OBJECT_0)
                {
                    // Drain the cancellation before the OVERLAPPED and buffer leave scope.
                    CancelIoEx(handle, &ov);
                    GetOverlappedResult(handle, &ov, &transferred, TRUE);
                    break;
                }
                if (!GetOverlappedResult(handle, &ov, &transferred, FALSE))
                {
                    break;
                }
            }
            if (transferred == 0)
            {
                break;
            }
            data = data.subspan(transferred);
        }
        if (event != nullptr)
        {
            CloseHandle(event);
        }
        return data.empty();
    }
};

#endif

} // namespace

// ============================================================================
// Pure Codecs
// ============================================================================

std::vector<uint8_t> EncodeMuxFrame(MuxMessageType type, std::string_view payload)
{
    std::vector<uint8_t> out(kMuxHeaderSize + payload.size());
    WriteLe32(out.data(), kMuxMagic);
    WriteLe16(out.data() + 4, kMuxVersion);
    WriteLe16(out.data() + 6, static_cast<uint16_t>(type));
    WriteLe32(out.data() + 8, static_cast<uint32_t>(payload.size()));
    if (!payload.empty())
    {
        std::memcpy(out.data() + kMuxHeaderSize, payload.data(), payload.size());
    }
    return out;
}

Result<MuxFrame> DecodeMuxFrame(std::span<const uint8_t> frameBytes)
{
    const auto header = DecodeMuxHeader(frameBytes);
    if (!header.Ok())
    {
        return Result<MuxFrame>::Fail(header.Error());
    }
    const auto body = frameBytes.subspan(kMuxHeaderSize);
    if (body.size() != header.Value().payloadLength)
    {
        return Result<MuxFrame>::Fail(ErrorCode::ProtocolError, "SessionMux frame length mismatch");
    }

    MuxFrame frame{};
    frame.type = header.Value().type;
    frame.payload.assign(reinterpret_cast<const char*>(body.data()), body.size());
    return Result<MuxFrame>::Success(std::move(frame));
}

std::string EncodePong(const MuxPongInfo& info)
{
    nlohmann::json j = nlohmann::json::object();
    j["hostPid"] = info.hostPid;
    j["vmId"] = info.vmId.ToString(true);
    j["guestKernelVersion"] = info.guestKernelVersion;
    j["backendName"] = info.backendName;
    return j.dump();
}

Result<MuxPongInfo> DecodePong(std::string_view jsonText)
{
    try
    {
        const auto j = nlohmann::json::parse(jsonText);
        if (!j.is_object())
        {
            return Result<MuxPongInfo>::Fail(ErrorCode::ProtocolError, "Pong payload must be a JSON object");
        }
        MuxPongInfo out{};
        out.hostPid = j.value("hostPid", 0u);
        out.vmId = ReadGuid(j, "vmId");
        out.guestKernelVersion = j.value("guestKernelVersion", std::string{});
        out.backendName = j.value("backendName", std::string{});
        return Result<MuxPongInfo>::Success(std::move(out));
    }
    catch (const std::exception& ex)
    {
        return Result<MuxPongInfo>::Fail(ErrorCode::ProtocolError, std::string("Invalid Pong JSON: ") + ex.what());
    }
}

std::string EncodeListRunningResponse(const std::vector<RunningDistroInfo>& distros)
{
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& d : distros)
    {
        nlohmann::json item = nlohmann::json::object();
        item["name"] = d.name;
        item["guid"] = d.guid.ToString(true);
        item["scsiLun"] = d.scsiLun;
        item["defaultUid"] = d.defaultUid;
        item["interopPort"] = d.interopPort;
        item["plan9Port"] = d.plan9Port;
        item["systemdEnabled"] = d.systemdEnabled;
        item["isRunning"] = d.isRunning;
        arr.push_back(std::move(item));
    }
    nlohmann::json root = nlohmann::json::object();
    root["distros"] = std::move(arr);
    return root.dump();
}

Result<std::vector<RunningDistroInfo>> DecodeListRunningResponse(std::string_view jsonText)
{
    try
    {
        const auto j = nlohmann::json::parse(jsonText);
        if (!j.is_object() || !j.contains("distros") || !j["distros"].is_array())
        {
            return Result<std::vector<RunningDistroInfo>>::Fail(
                ErrorCode::ProtocolError, "Invalid ListRunningResponse JSON");
        }
        std::vector<RunningDistroInfo> out;
        for (const auto& item : j["distros"])
        {
            if (!item.is_object())
            {
                continue;
            }
            RunningDistroInfo info{};
            info.name = item.value("name", std::string{});
            info.guid = ReadGuid(item, "guid");
            info.scsiLun = item.value("scsiLun", 0u);
            info.defaultUid = item.value("defaultUid", 0u);
            info.interopPort = item.value("interopPort", proto::kUtilityVmInvalidPort);
            info.plan9Port = item.value("plan9Port", proto::kUtilityVmInvalidPort);
            info.systemdEnabled = item.value("systemdEnabled", false);
            info.isRunning = item.value("isRunning", true);
            out.push_back(std::move(info));
        }
        return Result<std::vector<RunningDistroInfo>>::Success(std::move(out));
    }
    catch (const std::exception& ex)
    {
        return Result<std::vector<RunningDistroInfo>>::Fail(
            ErrorCode::ProtocolError, std::string("Invalid ListRunningResponse JSON: ") + ex.what());
    }
}

std::string EncodeLaunchRequest(const LaunchOptions& options)
{
    nlohmann::json j = nlohmann::json::object();
    if (options.distroName.has_value()) j["distroName"] = *options.distroName;
    if (options.user.has_value()) j["user"] = *options.user;
    if (options.workingDirectory.has_value()) j["workingDirectory"] = *options.workingDirectory;
    if (options.filename.has_value()) j["filename"] = *options.filename;
    j["arguments"] = options.arguments;
    j["extraEnvironment"] = options.extraEnvironment;
    j["ntPath"] = options.ntPath;
    j["ntEnvironment"] = options.ntEnvironment;
    j["isLoginShell"] = options.isLoginShell;
    j["enableInterop"] = options.enableInterop;
    j["translateEnvironment"] = options.translateEnvironment;
    j["isStdInConsole"] = options.isStdInConsole;
    j["isStdOutConsole"] = options.isStdOutConsole;
    j["isStdErrConsole"] = options.isStdErrConsole;
    j["elevated"] = options.elevated;
    j["columns"] = options.columns;
    j["rows"] = options.rows;
    return j.dump();
}

Result<LaunchOptions> DecodeLaunchRequest(std::string_view jsonText)
{
    return DecodeObject<LaunchOptions>(jsonText, "LaunchRequest", [](const nlohmann::json& j) {
        // Missing or wrongly typed optional fields are ignored. An array with
        // non-string elements still fails decoding.
        auto readString = [&](const char* key) -> std::optional<std::string> {
            const auto field = j.find(key);
            if (field != j.end() && field->is_string())
            {
                return field->get<std::string>();
            }
            return std::nullopt;
        };
        auto readArray = [&](const char* key) {
            const auto field = j.find(key);
            return field != j.end() && field->is_array()
                ? field->get<std::vector<std::string>>()
                : std::vector<std::string>{};
        };
        LaunchOptions opts{};
        opts.distroName = readString("distroName");
        opts.user = readString("user");
        opts.workingDirectory = readString("workingDirectory");
        opts.filename = readString("filename");
        opts.arguments = readArray("arguments");
        opts.extraEnvironment = readArray("extraEnvironment");
        opts.ntPath = j.value("ntPath", std::string{});
        opts.ntEnvironment = readArray("ntEnvironment");
        opts.isLoginShell = j.value("isLoginShell", opts.isLoginShell);
        opts.enableInterop = j.value("enableInterop", opts.enableInterop);
        opts.translateEnvironment = j.value("translateEnvironment", opts.translateEnvironment);
        opts.isStdInConsole = j.value("isStdInConsole", opts.isStdInConsole);
        opts.isStdOutConsole = j.value("isStdOutConsole", opts.isStdOutConsole);
        opts.isStdErrConsole = j.value("isStdErrConsole", opts.isStdErrConsole);
        opts.elevated = j.value("elevated", opts.elevated);
        opts.columns = j.value("columns", opts.columns);
        opts.rows = j.value("rows", opts.rows);
        return opts;
    });
}

std::string EncodeLaunchResponse(const MuxLaunchResponse& resp)
{
    nlohmann::json j = nlohmann::json::object();
    j["ok"] = resp.ok;
    j["errorCode"] = static_cast<uint32_t>(resp.errorCode);
    j["errorMessage"] = resp.errorMessage;
    j["vmId"] = resp.vmId.ToString(true);
    j["instanceId"] = resp.instanceId.ToString(true);
    j["processPort"] = resp.processPort;
    j["distroName"] = resp.distroName;
    j["transportMode"] = resp.transportMode;
    j["bridgePort"] = resp.bridgePort;
    j["bridgeToken"] = resp.bridgeToken;
    return j.dump();
}

Result<MuxLaunchResponse> DecodeLaunchResponse(std::string_view jsonText)
{
    return DecodeObject<MuxLaunchResponse>(jsonText, "LaunchResponse", [](const nlohmann::json& j) {
        MuxLaunchResponse resp{};
        resp.ok = j.value("ok", false);
        resp.errorCode = static_cast<ErrorCode>(j.value("errorCode", 0u));
        resp.errorMessage = j.value("errorMessage", std::string{});
        resp.vmId = ReadGuid(j, "vmId");
        resp.instanceId = ReadGuid(j, "instanceId");
        resp.processPort = j.value("processPort", resp.processPort);
        resp.distroName = j.value("distroName", std::string{});
        resp.transportMode = j.value("transportMode", resp.transportMode);
        resp.bridgePort = j.value("bridgePort", resp.bridgePort);
        resp.bridgeToken = j.value("bridgeToken", resp.bridgeToken);
        return resp;
    });
}

std::string EncodeTerminateRequest(std::string_view distroName, bool force)
{
    nlohmann::json j = nlohmann::json::object();
    j["distroName"] = std::string(distroName);
    j["force"] = force;
    return j.dump();
}

Result<MuxTerminateRequest> DecodeTerminateRequest(std::string_view jsonText)
{
    return DecodeObject<MuxTerminateRequest>(jsonText, "TerminateRequest", [](const nlohmann::json& j) {
        MuxTerminateRequest req{};
        req.distroName = j.value("distroName", std::string{});
        req.force = j.value("force", false);
        return req;
    });
}

std::string EncodeShutdownRequest(bool force)
{
    nlohmann::json j = nlohmann::json::object();
    j["force"] = force;
    return j.dump();
}

Result<bool> DecodeShutdownRequest(std::string_view jsonText)
{
    return DecodeObject<bool>(jsonText, "ShutdownRequest", [](const nlohmann::json& j) {
        return j.value("force", false);
    });
}

std::string EncodeStatusResponse(const MuxStatusResponse& resp)
{
    nlohmann::json j = nlohmann::json::object();
    j["ok"] = resp.ok;
    j["errorCode"] = static_cast<uint32_t>(resp.errorCode);
    j["errorMessage"] = resp.errorMessage;
    return j.dump();
}

Result<MuxStatusResponse> DecodeStatusResponse(std::string_view jsonText)
{
    return DecodeObject<MuxStatusResponse>(jsonText, "StatusResponse", [](const nlohmann::json& j) {
        MuxStatusResponse out{};
        out.ok = j.value("ok", false);
        out.errorCode = static_cast<ErrorCode>(j.value("errorCode", 0u));
        out.errorMessage = j.value("errorMessage", std::string{});
        return out;
    });
}

// ============================================================================
// SessionHostLock
// ============================================================================

SessionHostLock::~SessionHostLock()
{
    Release();
}

SessionHostLock::SessionHostLock(SessionHostLock&& other) noexcept : m_handle(std::exchange(other.m_handle, nullptr))
{
}

SessionHostLock& SessionHostLock::operator=(SessionHostLock&& other) noexcept
{
    if (this != &other)
    {
        Release();
        m_handle = std::exchange(other.m_handle, nullptr);
    }
    return *this;
}

bool SessionHostLock::TryAcquire(std::string_view mutexName)
{
    Release();
#if defined(_WIN32)
    const std::wstring wName = utf8::ToWide(mutexName);
    HANDLE h = CreateMutexW(nullptr, FALSE, wName.c_str());
    if (h == nullptr)
    {
        return false;
    }
    const DWORD waitRes = WaitForSingleObject(h, 0);
    if (waitRes == WAIT_OBJECT_0 || waitRes == WAIT_ABANDONED)
    {
        m_handle = h;
        return true;
    }
    CloseHandle(h);
    return false;
#else
    (void)mutexName;
    return true;
#endif
}

void SessionHostLock::Release() noexcept
{
#if defined(_WIN32)
    if (m_handle != nullptr)
    {
        HANDLE h = static_cast<HANDLE>(m_handle);
        m_handle = nullptr;
        ReleaseMutex(h);
        CloseHandle(h);
    }
#else
    m_handle = nullptr;
#endif
}

// ============================================================================
// SessionMuxServer
// ============================================================================

SessionMuxServer::SessionMuxServer(std::string pipeName, WslGuestSession& session)
    : m_pipeName(std::move(pipeName)), m_session(session)
{
}

SessionMuxServer::~SessionMuxServer()
{
    Stop();
}

Result<void> SessionMuxServer::Start()
{
#if !defined(_WIN32)
    (void)m_session;
    (void)m_stopEvent;
    return Result<void>::Success();
#else
    m_stop.store(false, std::memory_order_release);
    m_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (m_stopEvent == nullptr)
    {
        return Result<void>::Fail(ErrorCode::InternalError, "CreateEventW failed for SessionMuxServer", GetLastError());
    }
    m_acceptThread = std::thread([this]() { AcceptLoop(); });
    return Result<void>::Success();
#endif
}

void SessionMuxServer::Stop()
{
    m_stop.store(true, std::memory_order_release);
#if defined(_WIN32)
    if (m_stopEvent != nullptr)
    {
        SetEvent(static_cast<HANDLE>(m_stopEvent));
    }
#endif
    m_waitCv.notify_all();
    if (m_acceptThread.joinable())
    {
        m_acceptThread.join();
    }

#if defined(_WIN32)
    if (m_stopEvent != nullptr)
    {
        CloseHandle(static_cast<HANDLE>(m_stopEvent));
        m_stopEvent = nullptr;
    }
#endif
}

void SessionMuxServer::WaitForRemoteSessionsToFinish()
{
    std::unique_lock<std::mutex> lock(m_waitMutex);
    m_waitCv.wait(lock, [&]() {
        return m_stop.load(std::memory_order_acquire) ||
               m_shutdownRequested.load(std::memory_order_acquire) ||
               m_activeRemoteSessions.load(std::memory_order_acquire) == 0;
    });
}

void SessionMuxServer::AcceptLoop()
{
#if defined(_WIN32)
    const std::wstring wPipeName = utf8::ToWide(m_pipeName);
    HANDLE connectEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (connectEvt == nullptr)
    {
        return;
    }

    // Build Medium-IL + current-user SECURITY_ATTRIBUTES so non-elevated same-user terminals can connect.
    const std::wstring sddl = BuildMediumIlPipeSddl();
    PSECURITY_DESCRIPTOR pSD = nullptr;
    SECURITY_ATTRIBUTES sa{};
    LPSECURITY_ATTRIBUTES pSa = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &pSD, nullptr) &&
        pSD != nullptr)
    {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = pSD;
        sa.bInheritHandle = FALSE;
        pSa = &sa;
    }

    // Only the accept loop owns the workers. Stable list nodes keep each
    // completion flag alive until its thread is joined, including during Stop().
    struct Worker
    {
        std::atomic<bool> finished{false};
        std::thread thread;

        ~Worker()
        {
            if (thread.joinable())
            {
                thread.join();
            }
        }
    };
    std::list<Worker> workers;
    bool firstInstance = true;
    while (!m_stop.load(std::memory_order_acquire))
    {
        DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if (firstInstance)
        {
            openMode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        HANDLE hPipe = CreateNamedPipeW(
            wPipeName.c_str(),
            openMode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            0,
            pSa);
        if (hPipe == INVALID_HANDLE_VALUE)
        {
            const DWORD err = GetLastError();
            if (pSa != nullptr && (err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD))
            {
                // Fall back to default process DACL if a restricted token rejected the explicit SD.
                pSa = nullptr;
            }
            if (firstInstance && err == ERROR_ACCESS_DENIED)
            {
                firstInstance = false;
            }
            Sleep(50);
            continue;
        }
        firstInstance = false;

        ResetEvent(connectEvt);
        OVERLAPPED ov{};
        ov.hEvent = connectEvt;

        BOOL connected = ConnectNamedPipe(hPipe, &ov);
        if (!connected)
        {
            const DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED)
            {
                connected = TRUE;
            }
            else if (err == ERROR_IO_PENDING)
            {
                HANDLE waitHandles[2] = {connectEvt, static_cast<HANDLE>(m_stopEvent)};
                const DWORD waitRes = WaitForMultipleObjects(2, waitHandles, FALSE, INFINITE);
                if (waitRes == WAIT_OBJECT_0)
                {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(hPipe, &ov, &dummy, FALSE);
                }
                else
                {
                    CancelIoEx(hPipe, &ov);
                    DWORD dummy = 0;
                    GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
                    CloseHandle(hPipe);
                    break;
                }
            }
        }

        if (connected)
        {
            workers.remove_if([](const Worker& worker) {
                return worker.finished.load(std::memory_order_acquire);
            });
            auto& worker = workers.emplace_back();
            worker.thread = std::thread([this, hPipe, &finished = worker.finished]() {
                HandleClientPipe(hPipe);
                finished.store(true, std::memory_order_release);
            });
        }
        else
        {
            CloseHandle(hPipe);
        }
    }

    if (pSD != nullptr)
    {
        LocalFree(pSD);
    }
    CloseHandle(connectEvt);
#endif
}

void SessionMuxServer::HandleClientPipe(void* pipeHandle)
{
#if defined(_WIN32)
    HANDLE hPipe = static_cast<HANDLE>(pipeHandle);
    MuxPipe pipe{hPipe, /*overlapped=*/true, m_stopEvent};
    auto closePipe = [&]() noexcept {
        DisconnectNamedPipe(hPipe);
        CloseHandle(hPipe);
    };

    auto sendStatus = [&](const Result<void>& result) {
        const auto& error = result.Error();
        (void)pipe.WriteFrame(
            MuxMessageType::StatusResponse, EncodeStatusResponse({result.Ok(), error.code, error.message}));
    };

    auto frameRes = pipe.ReadFrame();
    if (!frameRes.Ok())
    {
        closePipe();
        return;
    }

    const MuxFrame& req = frameRes.Value();
    switch (req.type)
    {
    case MuxMessageType::Ping:
    {
        MuxPongInfo pong{};
        pong.hostPid = GetCurrentProcessId();
        pong.vmId = m_session.GetVmId();
        pong.guestKernelVersion = m_session.GuestKernelVersion();
        pong.backendName = m_session.GetBackendName();
        (void)pipe.WriteFrame(MuxMessageType::Pong, EncodePong(pong));
        break;
    }

    case MuxMessageType::ListRunningRequest:
    {
        const auto running = m_session.ListRunningDistros();
        (void)pipe.WriteFrame(MuxMessageType::ListRunningResponse, EncodeListRunningResponse(running));
        break;
    }

    case MuxMessageType::TerminateDistroRequest:
    {
        const auto request = DecodeTerminateRequest(req.payload);
        sendStatus(request.Ok() ? m_session.TerminateDistro(request.Value().distroName, request.Value().force)
                                : Result<void>::Fail(request.Error()));
        break;
    }

    case MuxMessageType::ShutdownVmRequest:
    {
        auto dec = DecodeShutdownRequest(req.payload);
        const bool force = dec.Ok() && dec.Value();
        m_forceShutdownRequested.store(force, std::memory_order_release);
        m_shutdownRequested.store(true, std::memory_order_release);
        m_waitCv.notify_all();

        // Shut down the VM synchronously before replying so all terminals unblock immediately
        // and all VHDXs are detached/unlocked by the time `--shutdown` returns to the caller.
        pipe.stopEvent = nullptr;
        sendStatus(m_session.ShutdownVm(force));
        break;
    }

    case MuxMessageType::LaunchSessionRequest:
    {
        m_activeRemoteSessions.fetch_add(1, std::memory_order_acq_rel);
        const auto launch = DecodeLaunchRequest(req.payload);
        auto result = launch.Ok() ? m_session.LaunchProcessGetPort(launch.Value())
                                  : Result<LaunchedProcessPort>::Fail(launch.Error());
        MuxLaunchResponse resp{};
        resp.ok = result.Ok();
        if (resp.ok)
        {
            const auto& process = result.Value();
            resp.vmId = process.vmId;
            resp.instanceId = process.instanceId;
            resp.processPort = process.processPort;
            resp.distroName = process.distroName;
            resp.transportMode = process.transportMode;
            resp.bridgePort = process.bridgePort;
            resp.bridgeToken = process.bridgeToken;
        }
        else
        {
            resp.errorCode = result.Error().code;
            resp.errorMessage = result.Error().message;
        }

        if (pipe.WriteFrame(MuxMessageType::LaunchSessionResponse, EncodeLaunchResponse(resp)) && resp.ok)
        {
            // Keep tracking this secondary session via overlapped wait until client closes pipe or server stops.
            uint8_t sink = 0;
            while (!m_stop.load(std::memory_order_acquire) &&
                   !m_shutdownRequested.load(std::memory_order_acquire) &&
                   pipe.ReadExact({&sink, 1}))
            {
            }
        }
        if (m_activeRemoteSessions.fetch_sub(1, std::memory_order_acq_rel) == 1)
        {
            m_waitCv.notify_all();
        }
        break;
    }

    default:
        break;
    }

    closePipe();
#else
    (void)pipeHandle;
#endif
}

// ============================================================================
// SessionMuxClient
// ============================================================================

SessionMuxClient::~SessionMuxClient()
{
    Close();
}

bool SessionMuxClient::TryConnect(std::string_view pipeName, uint32_t waitMs)
{
    Close();
#if !defined(_WIN32)
    (void)pipeName;
    (void)waitMs;
    return false;
#else
    const std::wstring wPipeName = utf8::ToWide(pipeName);
    for (int attempt = 0; attempt < 2; ++attempt)
    {
        HANDLE h = CreateFileW(
            wPipeName.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            0,
            nullptr);
        if (h != INVALID_HANDLE_VALUE)
        {
            m_pipeHandle = h;
            return true;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY && attempt == 0)
        {
            if (WaitNamedPipeW(wPipeName.c_str(), waitMs))
            {
                continue;
            }
        }
        break;
    }
    return false;
#endif
}

void SessionMuxClient::Close() noexcept
{
#if defined(_WIN32)
    if (m_pipeHandle != nullptr)
    {
        CloseHandle(static_cast<HANDLE>(m_pipeHandle));
        m_pipeHandle = nullptr;
    }
#else
    m_pipeHandle = nullptr;
#endif
}

Result<MuxFrame> SessionMuxClient::SendAndReceive(MuxMessageType reqType, std::string_view payload)
{
#if !defined(_WIN32)
    (void)reqType;
    (void)payload;
    return Result<MuxFrame>::Fail(ErrorCode::FeatureUnavailable, "SessionMuxClient requires Windows");
#else
    if (m_pipeHandle == nullptr)
    {
        return Result<MuxFrame>::Fail(ErrorCode::NotRunning, "SessionMuxClient is not connected");
    }
    const MuxPipe pipe{m_pipeHandle, /*overlapped=*/false};
    if (!pipe.WriteFrame(reqType, payload))
    {
        return Result<MuxFrame>::Fail(ErrorCode::IoError, "Failed writing SessionMux request", GetLastError());
    }
    return pipe.ReadFrame();
#endif
}

Result<MuxPongInfo> SessionMuxClient::Ping()
{
    return DecodeReply(
        SendAndReceive(MuxMessageType::Ping, "{}"),
        MuxMessageType::Pong, "Expected Pong response", DecodePong);
}

Result<std::vector<RunningDistroInfo>> SessionMuxClient::ListRunning()
{
    return DecodeReply(
        SendAndReceive(MuxMessageType::ListRunningRequest, "{}"),
        MuxMessageType::ListRunningResponse, "Expected ListRunningResponse", DecodeListRunningResponse);
}

Result<MuxLaunchResponse> SessionMuxClient::LaunchSession(const LaunchOptions& options)
{
    return DecodeReply(
        SendAndReceive(MuxMessageType::LaunchSessionRequest, EncodeLaunchRequest(options)),
        MuxMessageType::LaunchSessionResponse, "Expected LaunchSessionResponse", DecodeLaunchResponse);
}

Result<MuxStatusResponse> SessionMuxClient::TerminateDistro(std::string_view distroName, bool force)
{
    return DecodeReply(
        SendAndReceive(MuxMessageType::TerminateDistroRequest, EncodeTerminateRequest(distroName, force)),
        MuxMessageType::StatusResponse, "Expected StatusResponse", DecodeStatusResponse);
}

Result<MuxStatusResponse> SessionMuxClient::ShutdownVm(bool force)
{
    return DecodeReply(
        SendAndReceive(MuxMessageType::ShutdownVmRequest, EncodeShutdownRequest(force)),
        MuxMessageType::StatusResponse, "Expected StatusResponse", DecodeStatusResponse);
}

} // namespace wsl::portable::session
