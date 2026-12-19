// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "HcsApi.h"

#include "../common/Utf8.h"

#include <cstdio>
#include <sstream>
#include <vector>

#if defined(_WIN32)
#include <sddl.h>
#endif

namespace wsl::portable::vm {

#if defined(_WIN32)

namespace {

template <typename FnPtr>
void LoadProc(HMODULE mod, const char* name, FnPtr& out) noexcept
{
    if (mod != nullptr)
    {
        out = reinterpret_cast<FnPtr>(reinterpret_cast<void*>(GetProcAddress(mod, name)));
    }
}

DWORD VmComputeServiceState(SC_HANDLE service) noexcept
{
    SERVICE_STATUS_PROCESS status{};
    DWORD bytesNeeded = 0;
    if (!QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            reinterpret_cast<LPBYTE>(&status),
            sizeof(status),
            &bytesNeeded))
    {
        return 0; // Unknown state, retry if starting.
    }
    return status.dwCurrentState;
}

bool CheckVmComputeServiceRunning(bool& serviceInstalled) noexcept
{
    serviceInstalled = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
    {
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, L"vmcompute", SERVICE_QUERY_STATUS);
    if (!svc)
    {
        CloseServiceHandle(scm);
        return false;
    }

    serviceInstalled = true;
    const DWORD state = VmComputeServiceState(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return state == SERVICE_RUNNING || state == SERVICE_START_PENDING;
}

bool TryStartVmComputeService() noexcept
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm)
    {
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, L"vmcompute", SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc)
    {
        CloseServiceHandle(scm);
        return false;
    }

    bool ok = false;
    if (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
    {
        for (int i = 0; i < 30; ++i)
        {
            const DWORD state = VmComputeServiceState(svc);
            if (state == SERVICE_RUNNING || state == SERVICE_STOPPED)
            {
                ok = state == SERVICE_RUNNING;
                break;
            }
            Sleep(100);
        }
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

} // namespace

bool HcsApiTable::HasComputeCore() const noexcept
{
    return computeCoreModule != nullptr && HcsCreateOperation != nullptr && HcsCloseOperation != nullptr &&
           HcsWaitForOperationResult != nullptr && HcsCreateComputeSystem != nullptr &&
           HcsStartComputeSystem != nullptr && HcsShutDownComputeSystem != nullptr &&
           HcsTerminateComputeSystem != nullptr && HcsModifyComputeSystem != nullptr &&
           HcsCloseComputeSystem != nullptr && HcsGetComputeSystemProperties != nullptr &&
           HcsGrantVmAccess != nullptr && HcsRevokeVmAccess != nullptr;
}

bool HcsApiTable::HasHcn() const noexcept
{
    return computeNetworkModule != nullptr && HcnEnumerateNetworks != nullptr && HcnOpenNetwork != nullptr &&
           HcnCreateNetwork != nullptr && HcnDeleteNetwork != nullptr && HcnCloseNetwork != nullptr &&
           HcnQueryNetworkProperties != nullptr && HcnCreateEndpoint != nullptr && HcnDeleteEndpoint != nullptr &&
           HcnCloseEndpoint != nullptr && HcnQueryEndpointProperties != nullptr;
}

const HcsApiTable& GetHcsApi() noexcept
{
    static const HcsApiTable api = [] {
        HcsApiTable table{};
        table.computeCoreModule = LoadLibraryExW(L"computecore.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!table.computeCoreModule)
        {
            table.computeCoreModule = LoadLibraryW(L"computecore.dll");
        }
        LoadProc(table.computeCoreModule, "HcsCreateOperation", table.HcsCreateOperation);
        LoadProc(table.computeCoreModule, "HcsCloseOperation", table.HcsCloseOperation);
        LoadProc(table.computeCoreModule, "HcsWaitForOperationResult", table.HcsWaitForOperationResult);
        LoadProc(table.computeCoreModule, "HcsCreateComputeSystem", table.HcsCreateComputeSystem);
        LoadProc(table.computeCoreModule, "HcsStartComputeSystem", table.HcsStartComputeSystem);
        LoadProc(table.computeCoreModule, "HcsShutDownComputeSystem", table.HcsShutDownComputeSystem);
        LoadProc(table.computeCoreModule, "HcsTerminateComputeSystem", table.HcsTerminateComputeSystem);
        LoadProc(table.computeCoreModule, "HcsModifyComputeSystem", table.HcsModifyComputeSystem);
        LoadProc(table.computeCoreModule, "HcsCloseComputeSystem", table.HcsCloseComputeSystem);
        LoadProc(table.computeCoreModule, "HcsGetComputeSystemProperties", table.HcsGetComputeSystemProperties);
        LoadProc(table.computeCoreModule, "HcsSetComputeSystemCallback", table.HcsSetComputeSystemCallback);
        LoadProc(table.computeCoreModule, "HcsGrantVmAccess", table.HcsGrantVmAccess);
        LoadProc(table.computeCoreModule, "HcsRevokeVmAccess", table.HcsRevokeVmAccess);

        table.computeNetworkModule = LoadLibraryExW(L"computenetwork.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!table.computeNetworkModule)
        {
            table.computeNetworkModule = LoadLibraryW(L"computenetwork.dll");
        }
        LoadProc(table.computeNetworkModule, "HcnEnumerateNetworks", table.HcnEnumerateNetworks);
        LoadProc(table.computeNetworkModule, "HcnOpenNetwork", table.HcnOpenNetwork);
        LoadProc(table.computeNetworkModule, "HcnCreateNetwork", table.HcnCreateNetwork);
        LoadProc(table.computeNetworkModule, "HcnDeleteNetwork", table.HcnDeleteNetwork);
        LoadProc(table.computeNetworkModule, "HcnCloseNetwork", table.HcnCloseNetwork);
        LoadProc(table.computeNetworkModule, "HcnQueryNetworkProperties", table.HcnQueryNetworkProperties);
        LoadProc(table.computeNetworkModule, "HcnCreateEndpoint", table.HcnCreateEndpoint);
        LoadProc(table.computeNetworkModule, "HcnDeleteEndpoint", table.HcnDeleteEndpoint);
        LoadProc(table.computeNetworkModule, "HcnCloseEndpoint", table.HcnCloseEndpoint);
        LoadProc(table.computeNetworkModule, "HcnQueryEndpointProperties", table.HcnQueryEndpointProperties);
        return table;
    }();
    return api;
}

std::string FormatHResult(HRESULT hr)
{
    char hexBuf[24];
    std::snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(hr));

    LPWSTR msgBuf = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD chars = FormatMessageW(flags, nullptr, static_cast<DWORD>(hr), 0, reinterpret_cast<LPWSTR>(&msgBuf), 0, nullptr);
    std::string out(hexBuf);
    if (chars > 0 && msgBuf != nullptr)
    {
        std::string msg = utf8::FromWide(std::wstring_view(msgBuf, chars));
        while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' '))
        {
            msg.pop_back();
        }
        if (!msg.empty())
        {
            out += " (" + msg + ")";
        }
        LocalFree(msgBuf);
    }
    return out;
}

uint32_t QueryWindowsBuildNumber() noexcept
{
    using RtlGetVersionFn = LONG(WINAPI*)(OSVERSIONINFOW*);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll)
    {
        auto rtlGetVersion = reinterpret_cast<RtlGetVersionFn>(
            reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")));
        if (rtlGetVersion)
        {
            OSVERSIONINFOW osvi{};
            osvi.dwOSVersionInfoSize = sizeof(osvi);
            if (rtlGetVersion(&osvi) == 0 && osvi.dwBuildNumber > 0)
            {
                return static_cast<uint32_t>(osvi.dwBuildNumber);
            }
        }
    }
    return 19041u; // Safe Win10 2004 baseline fallback
}

bool IsCurrentProcessElevated() noexcept
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD retLen = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &retLen);
    CloseHandle(token);
    return ok != FALSE && elevation.TokenIsElevated != 0;
}

std::string QueryCurrentUserSid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
    {
        return {};
    }

    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0)
    {
        CloseHandle(token);
        return {};
    }

    std::vector<uint8_t> buf(needed);
    std::string sidUtf8;
    if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed))
    {
        const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
        LPWSTR sidStr = nullptr;
        if (ConvertSidToStringSidW(user->User.Sid, &sidStr) && sidStr != nullptr)
        {
            sidUtf8 = utf8::FromWide(sidStr);
            LocalFree(sidStr);
        }
    }
    CloseHandle(token);
    return sidUtf8;
}

HostPrerequisites CheckHostPrerequisites()
{
    HostPrerequisites pre{};
    pre.windowsBuild = QueryWindowsBuildNumber();
    pre.isElevated = IsCurrentProcessElevated();

    const auto& api = GetHcsApi();
    pre.hasComputeCore = api.HasComputeCore();
    pre.hasHcn = api.HasHcn();

    bool vmComputeInstalled = false;
    pre.vmComputeRunning = CheckVmComputeServiceRunning(vmComputeInstalled);
    if (vmComputeInstalled && !pre.vmComputeRunning && pre.isElevated)
    {
        pre.vmComputeRunning = TryStartVmComputeService();
    }

    std::ostringstream diag;
    if (pre.windowsBuild < 19041u)
    {
        diag << "Windows 10 build 19041+ or Windows 11 is required (detected build " << pre.windowsBuild << "). ";
    }
    if (!pre.hasComputeCore)
    {
        diag << "Host Compute Service (computecore.dll) is unavailable. Enable 'Virtual Machine Platform': "
                "dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart. ";
    }
    else if (!vmComputeInstalled)
    {
        diag << "The 'vmcompute' service is not installed. Enable 'Virtual Machine Platform': "
                "dism /online /enable-feature /featurename:VirtualMachinePlatform /all /norestart. ";
    }
    else if (!pre.vmComputeRunning)
    {
        diag << "The 'vmcompute' service is installed but not currently running"
             << (pre.isElevated ? " and failed to start." : " (will auto-start when elevated).") << " ";
    }
    if (!pre.isElevated)
    {
        diag << "Administrator privileges (UAC elevation) are required to start a WSL2 HCS virtual machine without WSLService. ";
    }
    if (!pre.hasHcn)
    {
        diag << "Host Compute Network (computenetwork.dll) is unavailable; VM will fall back to offline networkingMode=none. ";
    }

    pre.diagnostic = diag.str();
    if (!pre.diagnostic.empty() && pre.diagnostic.back() == ' ')
    {
        pre.diagnostic.pop_back();
    }
    return pre;
}

#else

HostPrerequisites CheckHostPrerequisites()
{
    HostPrerequisites pre{};
    pre.diagnostic = "WSL2 HCS virtual machines are only supported on Windows 10/11 x64.";
    return pre;
}

#endif // _WIN32

} // namespace wsl::portable::vm
