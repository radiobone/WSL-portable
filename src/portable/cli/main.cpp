// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "CliParser.h"
#include "DistroOps.h"
#include "Elevation.h"
#include "../common/DistroStore.h"
#include "../common/Interfaces.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"
#include "../common/Utf8.h"
#include "../payload/PayloadExtractor.h"
#include "../session/Channel.h"
#include "../session/ConsoleTerminal.h"
#include "../session/SessionMux.h"
#include "../session/WslGuestSession.h"
#include "../vm/BridgeProtocol.h"
#include "../vm/HcsApi.h"
#include "../vm/HvSocket.h"
#include "../vm/PortableVm.h"
#include "../vm/QemuPortableVm.h"

#include <chrono>
#include <iostream>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#ifdef SendMessage
#undef SendMessage
#endif
#endif

namespace {

using namespace wsl::portable;
using namespace wsl::portable::cli;
using namespace wsl::portable::payload;
using namespace wsl::portable::session;

std::vector<std::string> GetUtf8CommandLineArgs(int argc, char** argv)
{
#if defined(_WIN32)
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv != nullptr && wargc > 0)
    {
        std::vector<std::string> out;
        out.reserve(static_cast<size_t>(wargc));
        for (int i = 0; i < wargc; ++i)
        {
            out.push_back(utf8::FromWide(wargv[i]));
        }
        LocalFree(wargv);
        return out;
    }
#endif
    std::vector<std::string> fallback;
    fallback.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i)
    {
        fallback.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
    return fallback;
}

#if defined(_WIN32)

std::string GetWindowsCwdUtf8()
{
    std::error_code ec;
    return utf8::FromPath(std::filesystem::current_path(ec));
}

std::vector<std::string> CollectWslEnvVariables()
{
    std::vector<std::string> out;
    const std::string wslenv = utf8::GetEnvironment(L"WSLENV");
    if (wslenv.empty())
    {
        return out;
    }

    // Guest src/linux/init/util.cpp:UtilParseWslEnv() expects "WSLENV=..." itself plus
    // the raw untranslated Windows NAME=VALUE entries inside NtEnvironmentOffset,
    // and handles /p, /l, /u, /w translation flags natively.
    out.push_back("WSLENV=" + wslenv);

    std::set<std::string_view> seen;
    std::string_view remaining(wslenv);
    while (!remaining.empty())
    {
        const auto colon = remaining.find(':');
        const auto token = remaining.substr(0, colon);
        remaining = colon == std::string_view::npos ? std::string_view{} : remaining.substr(colon + 1);
        const auto name = token.substr(0, token.find('/'));
        if (name.empty() || name == "WSLENV" || !seen.insert(name).second)
        {
            continue;
        }

        const auto wname = utf8::ToWide(name);
        if (wname.empty())
        {
            continue;
        }
        const std::string val = utf8::GetEnvironment(wname.c_str());
        if (!val.empty())
        {
            out.push_back(std::string(name) + "=" + val);
        }
    }
    return out;
}

std::mutex g_hostSessionMutex;
WslGuestSession* g_activeHostSession = nullptr;

BOOL WINAPI PortableConsoleCtrlHandler(DWORD ctrlType)
{
    if (ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT || ctrlType == CTRL_LOGOFF_EVENT)
    {
        std::lock_guard<std::mutex> lock(g_hostSessionMutex);
        if (g_activeHostSession != nullptr)
        {
            // Force fast teardown inside Windows' 5-second CTRL_CLOSE_EVENT deadline to avoid leaking HNS endpoints.
            (void)g_activeHostSession->ShutdownVm(/*force=*/true);
        }
    }
    return FALSE;
}

struct ScopedHostCtrlHandler
{
    explicit ScopedHostCtrlHandler(WslGuestSession* session) noexcept
    {
        {
            std::lock_guard<std::mutex> lock(g_hostSessionMutex);
            g_activeHostSession = session;
        }
        SetConsoleCtrlHandler(PortableConsoleCtrlHandler, TRUE);
    }

    ~ScopedHostCtrlHandler() noexcept
    {
        SetConsoleCtrlHandler(PortableConsoleCtrlHandler, FALSE);
        std::lock_guard<std::mutex> lock(g_hostSessionMutex);
        g_activeHostSession = nullptr;
    }

    ScopedHostCtrlHandler(const ScopedHostCtrlHandler&) = delete;
    ScopedHostCtrlHandler& operator=(const ScopedHostCtrlHandler&) = delete;
};

#endif

struct LiveMuxState
{
    std::vector<RunningDistroInfo> runningDistros;
    std::string guestKernelVersion;
    std::string backendName;
};

LiveMuxState QueryLiveMuxState(const PortablePaths& paths)
{
    LiveMuxState state{};
    SessionMuxClient client;
    if (!client.TryConnect(paths.pipeName, 50))
    {
        return state;
    }
    if (auto pong = client.Ping(); pong.Ok())
    {
        state.guestKernelVersion = pong.Value().guestKernelVersion;
        state.backendName = pong.Value().backendName;
    }
    client.Close();

    if (client.TryConnect(paths.pipeName, 50))
    {
        if (auto list = client.ListRunning(); list.Ok())
        {
            state.runningDistros = std::move(list.Value());
        }
    }
    return state;
}

Result<ExtractReport> EnsureExtractedAndInitialized(
    const PortablePaths& paths,
    const PortableConfig& config,
    DistroStore& store,
    bool forceReextract = false)
{
    std::string dirErr;
    if (!paths.EnsureDirectories(&dirErr))
    {
        return Result<ExtractReport>::Fail(ErrorCode::IoError, std::move(dirErr));
    }

    ExtractOptions extOpts{};
    extOpts.respectSidecars = !forceReextract;
    extOpts.forceReextract = forceReextract;
    std::string lastEntry;
    extOpts.onProgress = [&lastEntry](std::string_view entryName, uint64_t written, uint64_t total) {
        if (lastEntry != entryName)
        {
            if (!lastEntry.empty())
            {
                std::cerr << "\n";
            }
            lastEntry = std::string(entryName);
            std::cerr << "Extracting " << entryName << "..." << std::flush;
        }
        if (total > 0 && written >= total)
        {
            std::cerr << " done (" << (total / (1024 * 1024)) << " MiB)" << std::flush;
        }
    };

    auto extractRes = PayloadExtractor::ExtractFromCurrentExecutable(paths, extOpts);
    if (!lastEntry.empty())
    {
        std::cerr << "\n";
    }
    if (!extractRes.Ok())
    {
        return extractRes;
    }

    // Write default wslconfig.ini if none exists yet.
    (void)config.WriteIfMissing(paths.configPath);

    // Load or bootstrap distros.json with the default bundled Alpine VHDX.
    (void)store.Load();
    std::error_code ec;
    const auto defaultVhdx = paths.distrosDir / "default" / "ext4.vhdx";
    if (std::filesystem::is_regular_file(defaultVhdx, ec) && store.EnsureDefaultDistro())
    {
        (void)store.Save();
    }

    return extractRes;
}

LaunchOptions BuildHostLaunchOptions(const ParsedCli& cli, const PortableConfig& config, bool isElevated)
{
    LaunchOptions opts{};
    ApplyCliToLaunchOptions(cli, opts);

    const StdHandleCapabilities caps = ProbeConsoleCapabilities();
    opts.isStdInConsole = caps.isStdInConsole;
    opts.isStdOutConsole = caps.isStdOutConsole;
    opts.isStdErrConsole = caps.isStdErrConsole;
    opts.columns = caps.size.columns;
    opts.rows = caps.size.rows;
    opts.elevated = isElevated;

#if defined(_WIN32)
    if (!opts.workingDirectory.has_value())
    {
        if (IsDoubleClickedConsole() || !config.drvfs)
        {
            opts.workingDirectory = "~";
        }
        else
        {
            const std::string cwd = GetWindowsCwdUtf8();
            if (!cwd.empty())
            {
                opts.workingDirectory = cwd;
            }
        }
    }
    opts.ntPath = utf8::GetEnvironment(L"PATH");
    opts.ntEnvironment = CollectWslEnvVariables();
#else
    (void)config;
#endif

    return opts;
}

Result<int> RunSecondaryClientSession(
    SessionMuxClient& client,
    const LaunchOptions& launchOpts)
{
    auto respRes = client.LaunchSession(launchOpts);
    if (!respRes.Ok())
    {
        return Result<int>::Fail(respRes.Error());
    }
    const MuxLaunchResponse& resp = respRes.Value();
    if (!resp.ok)
    {
        return Result<int>::Fail(
            resp.errorCode != ErrorCode::Ok ? resp.errorCode : ErrorCode::VmBootFailed,
            resp.errorMessage.empty() ? "Host VM failed to launch process" : resp.errorMessage);
    }

    const bool useTcpBridge = (resp.transportMode == "tcp-bridge" && resp.bridgePort != 0);
    const proto::Guid vmId = resp.vmId;
    const uint16_t bridgePort = resp.bridgePort;
    const uint64_t bridgeToken = resp.bridgeToken;

    auto connectGuestPort = [useTcpBridge, vmId, bridgePort, bridgeToken](uint32_t guestPort) -> Result<NativeSocket> {
        if (useTcpBridge)
        {
            return wsl::portable::vm::BridgeTcpConnect(bridgePort, bridgeToken, guestPort, kDefaultChannelTimeoutMs);
        }
        return wsl::portable::vm::HvSocketConnect(vmId, guestPort, kDefaultChannelTimeoutMs);
    };

    size_t failedSocket = 0;
    auto channels = ConnectProcessChannels(resp.instanceId, resp.processPort, connectGuestPort, failedSocket);
    if (!channels.Ok())
    {
        return Result<int>::Fail(
            ErrorCode::IoError,
            "Failed connecting secondary terminal socket [" + std::to_string(failedSocket) + "]: " + channels.Error().message);
    }

    TerminalSessionOptions termOpts{};
    termOpts.distroName = resp.distroName;
    termOpts.enableInterop = launchOpts.enableInterop;
    termOpts.connectHvSocket = connectGuestPort;

    auto exitRes = RunTerminalSession(channels.Value(), termOpts);
    client.Close();
    return exitRes;
}

int ReportError(std::string_view message)
{
    std::cerr << "Error: " << message << "\n";
    PauseBeforeExitIfDoubleClicked();
    return 1;
}

int CommandExitCode(const Result<int>& result)
{
    return result.Ok() ? result.Value() : ReportError(result.Error().message);
}

bool IsElevated()
{
#if defined(_WIN32)
    return vm::IsCurrentProcessElevated();
#else
    return false;
#endif
}

} // namespace

int main(int argc, char** argv)
{
    const auto fullArgs = GetUtf8CommandLineArgs(argc, argv);
#if defined(_WIN32)
    (void)wsl::portable::vm::EnsureWinsockInitialized();
#endif

    auto parseRes = ParseCliArguments(fullArgs, /*skipArgv0=*/true);
    if (!parseRes.Ok())
    {
        return ReportError(parseRes.Error().message);
    }
    ParsedCli cli = std::move(parseRes.Value());

    // Instant commands requiring zero extraction or elevation.
    if (cli.command == CliCommand::Help)
    {
        std::cout << FormatHelpText();
        return 0;
    }

    PathResolveOptions pathOpts{};
    pathOpts.dataDirOverride = cli.dataDir;
    const PortablePaths paths = ResolvePortablePaths(pathOpts);

    if (cli.command == CliCommand::Version)
    {
        const auto live = QueryLiveMuxState(paths);
        std::cout << FormatVersionText(live.guestKernelVersion, live.backendName);
        return 0;
    }

    const auto loadConfig = [&] {
        auto cfg = PortableConfig::LoadFromFile(paths.configPath);
        cfg.debugConsole = cfg.debugConsole || cli.debugConsole;
        cfg.backend = cli.backend.value_or(cfg.backend);
        return cfg;
    };
    PortableConfig config = loadConfig();

    DistroStore store(paths.distrosJsonPath);
    std::string storeLoadErr;
    if (!store.Load(&storeLoadErr))
    {
        std::cerr << "Warning: " << storeLoadErr << "\n";
    }
    {
        std::error_code ec;
        if (store.List().empty() && std::filesystem::is_regular_file(paths.distrosDir / "default" / "ext4.vhdx", ec))
        {
            store.EnsureDefaultDistro();
        }
    }

    // --extract-only
    if (cli.command == CliCommand::ExtractOnly)
    {
        auto extRes = EnsureExtractedAndInitialized(paths, config, store, cli.force);
        if (!extRes.Ok())
        {
            std::cerr << "Error extracting portable payload: " << extRes.Error().message << "\n";
            PauseBeforeExitIfDoubleClicked();
            return 1;
        }
        const auto& rep = extRes.Value();
        if (!rep.hasPayload)
        {
            std::cout << "No embedded payload overlay found in executable (sidecar mode).\n";
        }
        else
        {
            std::cout << "Portable payload ready in: " << paths.dataDir.string() << "\n";
            std::cout << "  Extracted: " << rep.extracted.size()
                      << ", Up-to-date: " << rep.skippedUpToDate.size()
                      << ", Preserved: " << rep.skippedExisting.size()
                      << ", Sidecars: " << rep.skippedSidecar.size() << "\n";
        }
        return 0;
    }

    // Read-only & local management commands
    switch (cli.command)
    {
    case CliCommand::List:
    {
        const auto live = QueryLiveMuxState(paths);
        return RunListDistros(cli, paths, store, live.runningDistros, std::cout, std::cerr);
    }

    case CliCommand::Status:
    {
        const auto live = QueryLiveMuxState(paths);
        return RunPrintStatus(
            paths, config, store, live.runningDistros, live.guestKernelVersion, std::cout, live.backendName);
    }

    case CliCommand::SetDefault:
        return RunSetDefaultDistro(cli.targetDistro, store, std::cout, std::cerr);

    case CliCommand::Unregister:
        return RunUnregisterDistro(
            cli.targetDistro,
            paths,
            store,
            [&paths](std::string_view name) {
                SessionMuxClient client;
                if (client.TryConnect(paths.pipeName, 100))
                {
                    (void)client.TerminateDistro(name, /*force=*/true);
                }
            },
            std::cout,
            std::cerr);

    case CliCommand::ImportInPlace:
        return RunImportInPlaceDistro(cli.targetDistro, cli.importInPlacePath, paths, store, std::cout, std::cerr);

    case CliCommand::Import:
        return RunImportDistro(cli.importArgs, paths, store, std::cout, std::cerr);

    case CliCommand::Export:
    {
        const auto live = QueryLiveMuxState(paths);
        return RunExportDistro(cli.exportArgs, paths, store, live.runningDistros, std::cout, std::cerr);
    }

    case CliCommand::Shutdown:
    {
        SessionMuxClient client;
        if (!client.TryConnect(paths.pipeName, 200))
        {
            return 0; // No portable VM running for this data directory.
        }
        auto res = client.ShutdownVm(cli.force);
        if (!res.Ok() || !res.Value().ok)
        {
            std::cerr << "Error shutting down portable VM: "
                      << (res.Ok() ? res.Value().errorMessage : res.Error().message) << "\n";
            return 1;
        }
        return 0;
    }

    case CliCommand::Terminate:
    {
        SessionMuxClient client;
        if (client.TryConnect(paths.pipeName, 200))
        {
            auto res = client.TerminateDistro(cli.targetDistro, /*force=*/true);
            if (!res.Ok() || !res.Value().ok)
            {
                std::cerr << "Error terminating distribution '" << cli.targetDistro << "': "
                          << (res.Ok() ? res.Value().errorMessage : res.Error().message) << "\n";
                return 1;
            }
            return 0;
        }
        if (!store.FindByName(cli.targetDistro).has_value())
        {
            std::cerr << "Error: Distribution '" << cli.targetDistro << "' is not registered.\n";
            return 1;
        }
        return 0;
    }

    case CliCommand::Install:
    {
        auto extRes = EnsureExtractedAndInitialized(paths, config, store);
        if (!extRes.Ok())
        {
            std::cerr << "Error preparing bundled distribution: " << extRes.Error().message << "\n";
            PauseBeforeExitIfDoubleClicked();
            return 1;
        }
        if (!cli.targetDistro.empty() && !store.FindByName(cli.targetDistro).has_value())
        {
            std::cout << "WSL Portable bundles Alpine Linux out of the box (no Store/MSIX download required).\n"
                      << "To register another distribution ('" << cli.targetDistro << "'), import a VHDX image:\n"
                      << "  wsl-portable.exe --import " << cli.targetDistro
                      << " <InstallDir> <rootfs.vhdx> --vhd\n";
            return 0;
        }
        std::cout << "Bundled distribution is ready.\n";
        if (cli.installNoLaunch)
        {
            return 0;
        }
        if (!cli.targetDistro.empty())
        {
            cli.distroName = cli.targetDistro;
        }
        break; // Proceed to launch interactive shell!
    }

    case CliCommand::Run:
        break;

    case CliCommand::Help:
    case CliCommand::Version:
    case CliCommand::ExtractOnly:
        return 0;
    }

    // ========================================================================
    // Run Mode: Secondary Client Fast Path OR Primary Portable VM Host
    // ========================================================================

    // Attach to an existing host before checking elevation.
    {
        SessionMuxClient existingClient;
        if (existingClient.TryConnect(paths.pipeName, 100))
        {
            const auto opts = BuildHostLaunchOptions(cli, config, IsElevated());
            return CommandExitCode(RunSecondaryClientSession(existingClient, opts));
        }
    }

    // Only an explicit HCS selection may prompt for elevation. An exit code means
    // either preflight failed or an elevated child already handled the command.
    const auto checkHcs = [&]() -> std::optional<int> {
        if (config.backend != VmBackendMode::Hcs)
        {
            return std::nullopt;
        }
        const auto preflight = CheckVmHostPreflight();
        if (preflight.Ok())
        {
            return std::nullopt;
        }
        if (preflight.Error().code != ErrorCode::ElevationRequired || cli.noElevate)
        {
            return ReportError(preflight.Error().message);
        }

        std::vector<std::string> elevArgs;
        // Preserve the data directory and pipe hash even if the elevated user can write beside the executable.
        if (paths.usedFallbackDataDir && !cli.dataDir)
        {
            elevArgs.emplace_back("--data-dir");
            elevArgs.push_back(utf8::FromPath(paths.dataDir));
        }
#if defined(_WIN32)
        if (!IsDoubleClickedConsole() && !cli.workingDirectory && config.drvfs)
        {
            if (auto cwd = GetWindowsCwdUtf8(); !cwd.empty())
            {
                elevArgs.emplace_back("--cd");
                elevArgs.push_back(std::move(cwd));
            }
        }
#endif
        if (fullArgs.size() > 1)
        {
            elevArgs.insert(elevArgs.end(), fullArgs.begin() + 1, fullArgs.end());
        }
        return CommandExitCode(RelaunchElevated(paths.exePath, elevArgs));
    };

    if (auto exitCode = checkHcs())
    {
        return *exitCode;
    }

    // Extraction can create the configuration file. Recheck only if its backend changed.
    if (auto extracted = EnsureExtractedAndInitialized(paths, config, store); !extracted.Ok())
    {
        std::cerr << "Error extracting portable assets: " << extracted.Error().message << "\n";
        PauseBeforeExitIfDoubleClicked();
        return 1;
    }
    const auto previousBackend = config.backend;
    config = loadConfig();
    if (config.backend != previousBackend)
    {
        if (auto exitCode = checkHcs())
        {
            return *exitCode;
        }
    }

    const bool isElevated = IsElevated();

    // Elect the host with a per-directory named mutex.
    SessionHostLock hostLock;
    if (!hostLock.TryAcquire(paths.mutexName))
    {
        // Another instance won host election concurrently; wait briefly for its pipe and attach.
        SessionMuxClient raceClient;
        for (int attempt = 0; attempt < 40; ++attempt)
        {
            if (raceClient.TryConnect(paths.pipeName, 250))
            {
                const auto opts = BuildHostLaunchOptions(cli, config, isElevated);
                return CommandExitCode(RunSecondaryClientSession(raceClient, opts));
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        return ReportError(
            "Another wsl-portable instance is initializing this data directory, "
            "but its IPC pipe did not become ready in time.");
    }

    // Auto can fall back to HCS only if already elevated and the HCS assets are present.
    std::string qemuExe;
    std::string qemuFwDir;
    std::string portableInitrd;
    const bool usingQemu = config.backend != VmBackendMode::Hcs &&
                           vm::HasQemuRuntime(paths, qemuExe, qemuFwDir, portableInitrd);
    if (!usingQemu && config.backend != VmBackendMode::Hcs)
    {
        const bool automatic = config.backend == VmBackendMode::Auto;
        if (!automatic || !CheckVmHostPreflight().Ok() || !paths.ResolveInitrd().exists)
        {
            std::cerr << (automatic ? "Error: Zero-admin " : "Error: '--backend user' requested, but ")
                      << "QEMU runtime assets were not found in '" << paths.runtimeDir.string()
                      << "' (expected qemu/qemu-system-x86_64.exe, qemu/bios-256k.bin, "
                      << "qemu/linuxboot_dma.bin, and initrd-portable.img).\n"
                      << "Run 'wsl-portable.exe --extract-only --force' to restore bundled assets"
                      << (automatic ? ", or use '--backend hcs' from an elevated terminal if Virtual Machine Platform is enabled.\n"
                                    : ".\n");
            hostLock.Release();
            PauseBeforeExitIfDoubleClicked();
            return 1;
        }
    }

    auto vmBackend = usingQemu ? vm::CreateQemuPortableVm() : vm::CreateHcsPortableVm();
    WslGuestSession guestSession(std::move(vmBackend), paths, config, &store, isElevated);
    if (usingQemu)
    {
        guestSession.SetQemuRuntimeOverrides(qemuExe, qemuFwDir, portableInitrd);
    }

#if defined(_WIN32)
    ScopedHostCtrlHandler ctrlHandlerGuard(&guestSession);
#endif

    SessionMuxServer muxServer(paths.pipeName, guestSession);
    if (auto muxRes = muxServer.Start(); !muxRes.Ok())
    {
        std::cerr << "Warning: Could not start multi-terminal mux server: " << muxRes.Error().message << "\n";
    }

    const LaunchOptions launchOpts = BuildHostLaunchOptions(cli, config, isElevated);
    auto procRes = guestSession.LaunchProcess(launchOpts);
    if (!procRes.Ok())
    {
        std::cerr << "Error starting WSL Portable session: " << procRes.Error().message << "\n";
        muxServer.Stop();
        (void)guestSession.ShutdownVm(/*force=*/true);
        PauseBeforeExitIfDoubleClicked();
        return 1;
    }

    TerminalSessionOptions termOpts{};
    termOpts.distroName = launchOpts.distroName.value_or(store.DefaultDistroName());
    termOpts.enableInterop = launchOpts.enableInterop;
    termOpts.connectHvSocket = guestSession.MakeSocketConnector();

    auto termRes = RunTerminalSession(procRes.Value(), termOpts);
    const int exitCode = termRes.Ok() ? termRes.Value() : 1;
    if (!termRes.Ok())
    {
        std::cerr << "Error in terminal session: " << termRes.Error().message << "\n";
    }

    // Keep VM alive if secondary terminals are still attached until they finish or --shutdown arrives.
    const uint32_t activeRemotes = muxServer.ActiveRemoteSessionCount();
    if (activeRemotes > 0 && !muxServer.ShutdownRequested())
    {
        std::cerr << "Waiting for " << activeRemotes
                  << " other WSL Portable terminal(s) to exit (or run 'wsl-portable.exe --shutdown')...\n";
        muxServer.WaitForRemoteSessionsToFinish();
    }

    muxServer.Stop();
    (void)guestSession.ShutdownVm(muxServer.ForceShutdownRequested());

    hostLock.Release();
    return exitCode;
}
