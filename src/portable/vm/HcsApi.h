// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/WslProtocolTypes.h"

#include <cstdint>
#include <string>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#endif

namespace wsl::portable::vm {

// Known HCS / HCN HRESULT values (independent of Windows SDK version).
inline constexpr uint32_t kHcsEHyperVNotInstalled = 0x80370102u;
inline constexpr uint32_t kHcsETerminated = 0x80370107u;
inline constexpr uint32_t kHcsEInvalidJson = 0x8037010Du;
inline constexpr uint32_t kHcsESystemNotFound = 0x8037010Eu;
inline constexpr uint32_t kHcsESystemAlreadyStopped = 0x80370110u;
inline constexpr uint32_t kHcnENetworkAlreadyExists = 0x803B0010u;
inline constexpr uint32_t kHcnEEndpointAlreadyAttached = 0x803B0014u;

struct HostPrerequisites
{
    bool isElevated = false;
    bool hasComputeCore = false;
    bool vmComputeRunning = false;
    bool hasHcn = false;
    uint32_t windowsBuild = 0;
    std::string diagnostic;
};

HostPrerequisites CheckHostPrerequisites();

#if defined(_WIN32)

// Result and error documents returned by HCS and HCN use the COM task allocator.
struct CoTaskWstr
{
    PWSTR ptr = nullptr;
    CoTaskWstr() = default;
    CoTaskWstr(const CoTaskWstr&) = delete;
    CoTaskWstr& operator=(const CoTaskWstr&) = delete;
    ~CoTaskWstr() { CoTaskMemFree(ptr); }
};

// Opaque HCS / HCN handles matching ComputeDefs.h and ComputeNetwork.h.
using HcsSystemHandle = void*;
using HcsOperationHandle = void*;
using HcnNetworkHandle = void*;
using HcnEndpointHandle = void*;

enum HcsEventType : uint32_t
{
    kHcsEventInvalid = 0x00000000u,
    kHcsEventSystemExited = 0x00000001u,
    kHcsEventSystemCrashInitiated = 0x00000002u,
    kHcsEventSystemCrashReport = 0x00000003u,
    kHcsEventServiceDisconnect = 0x02000000u,
};

struct HcsEvent
{
    HcsEventType Type;
    PCWSTR EventData;
    HcsOperationHandle Operation;
};

using HcsOperationCompletionFn = void(CALLBACK*)(HcsOperationHandle operation, void* context);
using HcsEventCallbackFn = void(CALLBACK*)(HcsEvent* event, void* context);

struct HcsApiTable
{
    // computecore.dll
    HMODULE computeCoreModule = nullptr;
    HcsOperationHandle(WINAPI* HcsCreateOperation)(const void* context, HcsOperationCompletionFn callback) = nullptr;
    void(WINAPI* HcsCloseOperation)(HcsOperationHandle operation) = nullptr;
    HRESULT(WINAPI* HcsWaitForOperationResult)(HcsOperationHandle operation, DWORD timeoutMs, PWSTR* resultDocument) = nullptr;
    HRESULT(WINAPI* HcsCreateComputeSystem)(
        PCWSTR id,
        PCWSTR configuration,
        HcsOperationHandle operation,
        const SECURITY_DESCRIPTOR* securityDescriptor,
        HcsSystemHandle* computeSystem) = nullptr;
    HRESULT(WINAPI* HcsStartComputeSystem)(HcsSystemHandle computeSystem, HcsOperationHandle operation, PCWSTR options) = nullptr;
    HRESULT(WINAPI* HcsShutDownComputeSystem)(HcsSystemHandle computeSystem, HcsOperationHandle operation, PCWSTR options) = nullptr;
    HRESULT(WINAPI* HcsTerminateComputeSystem)(HcsSystemHandle computeSystem, HcsOperationHandle operation, PCWSTR options) = nullptr;
    HRESULT(WINAPI* HcsModifyComputeSystem)(
        HcsSystemHandle computeSystem,
        HcsOperationHandle operation,
        PCWSTR configuration,
        HANDLE identity) = nullptr;
    void(WINAPI* HcsCloseComputeSystem)(HcsSystemHandle computeSystem) = nullptr;
    HRESULT(WINAPI* HcsGetComputeSystemProperties)(
        HcsSystemHandle computeSystem,
        HcsOperationHandle operation,
        PCWSTR propertyQuery) = nullptr;
    HRESULT(WINAPI* HcsSetComputeSystemCallback)(
        HcsSystemHandle computeSystem,
        uint32_t callbackOptions,
        const void* context,
        HcsEventCallbackFn callback) = nullptr;
    HRESULT(WINAPI* HcsGrantVmAccess)(PCWSTR vmId, PCWSTR filePath) = nullptr;
    HRESULT(WINAPI* HcsRevokeVmAccess)(PCWSTR vmId, PCWSTR filePath) = nullptr;

    // computenetwork.dll
    HMODULE computeNetworkModule = nullptr;
    HRESULT(WINAPI* HcnEnumerateNetworks)(PCWSTR query, PWSTR* networks, PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnOpenNetwork)(const GUID& id, HcnNetworkHandle* network, PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnCreateNetwork)(const GUID& id, PCWSTR settings, HcnNetworkHandle* network, PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnDeleteNetwork)(const GUID& id, PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnCloseNetwork)(HcnNetworkHandle network) = nullptr;
    HRESULT(WINAPI* HcnQueryNetworkProperties)(
        HcnNetworkHandle network,
        PCWSTR query,
        PWSTR* properties,
        PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnCreateEndpoint)(
        HcnNetworkHandle network,
        const GUID& id,
        PCWSTR settings,
        HcnEndpointHandle* endpoint,
        PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnDeleteEndpoint)(const GUID& id, PWSTR* errorRecord) = nullptr;
    HRESULT(WINAPI* HcnCloseEndpoint)(HcnEndpointHandle endpoint) = nullptr;
    HRESULT(WINAPI* HcnQueryEndpointProperties)(
        HcnEndpointHandle endpoint,
        PCWSTR query,
        PWSTR* properties,
        PWSTR* errorRecord) = nullptr;

    bool HasComputeCore() const noexcept;
    bool HasHcn() const noexcept;
};

const HcsApiTable& GetHcsApi() noexcept;

// Windows utility helpers shared across vm/*.cpp.
std::string FormatHResult(HRESULT hr);
uint32_t QueryWindowsBuildNumber() noexcept;
bool IsCurrentProcessElevated() noexcept;
std::string QueryCurrentUserSid();

#endif // _WIN32

} // namespace wsl::portable::vm
