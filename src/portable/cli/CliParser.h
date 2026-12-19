// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "../common/Interfaces.h"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable::cli {

enum class CliCommand
{
    Run,
    List,
    SetDefault,
    Import,
    ImportInPlace,
    Export,
    Unregister,
    Install,
    Shutdown,
    Terminate,
    Status,
    Version,
    Help,
    ExtractOnly,
};

enum class ShellType
{
    Default,
    Standard,
    Login,
    None,
};

struct ListFlags
{
    bool verbose = false;
    bool quiet = false;
    bool running = false;
    bool all = false;
    bool online = false;
};

struct ImportFlags
{
    std::string distroName;
    std::filesystem::path installLocation;
    std::filesystem::path filePath;
    bool isVhd = false;
    uint32_t version = 2;
};

struct ExportFlags
{
    std::string distroName;
    std::filesystem::path filePath;
    bool isVhd = false;
    std::string format;
};

struct ParsedCli
{
    CliCommand command = CliCommand::Run;

    // Global portable flags (accepted in any position prior to command/--/-e)
    std::optional<std::filesystem::path> dataDir;
    std::optional<VmBackendMode> backend;
    bool noElevate = false;
    bool debugConsole = false;
    bool force = false;

    // Run mode options
    std::optional<std::string> distroName;
    std::optional<std::string> user;
    std::optional<std::string> workingDirectory;
    ShellType shellType = ShellType::Default;
    bool execDirect = false; // -e / --exec (no login shell wrapper)
    std::vector<std::string> commandArgs;

    // Management subcommand parameters
    ListFlags list{};
    ImportFlags importArgs{};
    ExportFlags exportArgs{};
    std::string targetDistro; // --set-default, --unregister, --terminate, --install [distro]
    std::filesystem::path importInPlacePath;
    bool installNoLaunch = false;
};

// Parses command-line arguments (excluding argv[0], or pass skipArgv0=true if argv[0] is included).
Result<ParsedCli> ParseCliArguments(const std::vector<std::string>& args, bool skipArgv0 = false);

// Helper that populates LaunchOptions filename/arguments/isLoginShell from a Run-mode ParsedCli.
void ApplyCliToLaunchOptions(const ParsedCli& cli, LaunchOptions& options);

// Returns full wsl-portable.exe --help usage text.
std::string FormatHelpText();

// Returns wsl-portable.exe --version text.
std::string FormatVersionText(std::string_view guestKernelVersion = {}, std::string_view activeBackend = {});

} // namespace wsl::portable::cli
