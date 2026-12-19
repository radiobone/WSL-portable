// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "CliParser.h"

#include "../common/StringUtils.h"

#include <sstream>
#include <utility>

namespace wsl::portable::cli {

namespace {

std::optional<CliCommand> ManagementCommand(std::string_view arg)
{
    static constexpr std::pair<std::string_view, CliCommand> commands[] = {
        {"--list", CliCommand::List},
        {"-l", CliCommand::List},
        {"--set-default", CliCommand::SetDefault},
        {"-s", CliCommand::SetDefault},
        {"--unregister", CliCommand::Unregister},
        {"--terminate", CliCommand::Terminate},
        {"-t", CliCommand::Terminate},
        {"--shutdown", CliCommand::Shutdown},
        {"--status", CliCommand::Status},
        {"--version", CliCommand::Version},
        {"-v", CliCommand::Version},
        {"--help", CliCommand::Help},
        {"-h", CliCommand::Help},
        {"/?", CliCommand::Help},
        {"--extract-only", CliCommand::ExtractOnly},
        {"--install", CliCommand::Install},
        {"--import-in-place", CliCommand::ImportInPlace},
        {"--import", CliCommand::Import},
        {"--export", CliCommand::Export},
    };
    for (const auto& [name, command] : commands)
    {
        if (arg == name)
        {
            return command;
        }
    }
    return std::nullopt;
}

} // namespace

Result<ParsedCli> ParseCliArguments(const std::vector<std::string>& args, bool skipArgv0)
{
    auto invalid = [](std::string message) {
        return Result<ParsedCli>::Fail(ErrorCode::InvalidArgument, std::move(message));
    };

    ParsedCli out{};
    std::vector<std::string_view> positionals;
    for (size_t i = skipArgv0 ? 1 : 0; i < args.size(); ++i)
    {
        const std::string& arg = args[i];
        const bool hasNext = i + 1 < args.size();

        // Portable flags can also appear between a management command's operands.
        const auto equals = arg.find('=');
        const auto option = std::string_view(arg).substr(0, equals);
        if (option == "--data-dir" || option == "--backend")
        {
            const bool attached = equals != std::string::npos;
            if (!attached && !hasNext)
            {
                return invalid(option == "--data-dir" ? "Option '--data-dir' requires a directory path."
                                                      : "Option '--backend' requires a backend mode ('auto', 'user', or 'hcs').");
            }
            const std::string_view value = attached ? std::string_view(arg).substr(equals + 1) : std::string_view(args[++i]);
            if (option == "--data-dir")
            {
                if (attached && value.empty())
                {
                    return invalid("Option '--data-dir=' requires a non-empty path.");
                }
                out.dataDir = std::filesystem::path(value);
            }
            else
            {
                out.backend = ParseBackendMode(value);
                if (!out.backend)
                {
                    const auto prefix = attached ? "Invalid '--backend=' value '" : "Invalid '--backend' value '";
                    return invalid(prefix + std::string(value) + "' (expected auto, user, or hcs).");
                }
            }
            continue;
        }
        if (arg == "--no-elevate")
        {
            out.noElevate = true;
            continue;
        }
        if (arg == "--debug-console")
        {
            out.debugConsole = true;
            continue;
        }
        if (arg == "--force")
        {
            out.force = true;
            continue;
        }

        if (out.command == CliCommand::List)
        {
            if (arg == "-v" || arg == "--verbose")
            {
                out.list.verbose = true;
            }
            else if (arg == "-q" || arg == "--quiet")
            {
                out.list.quiet = true;
            }
            else if (arg == "--running")
            {
                out.list.running = true;
            }
            else if (arg == "--all")
            {
                out.list.all = true;
            }
            else if (arg == "-o" || arg == "--online")
            {
                out.list.online = true;
            }
            else
            {
                return invalid("Unexpected argument '" + arg + "' for --list. Run 'wsl-portable.exe --help' for usage.");
            }
            continue;
        }

        if (out.command == CliCommand::Install)
        {
            if (arg == "-d" || arg == "--distribution")
            {
                if (!hasNext)
                {
                    return invalid("Option '--distribution' requires a distribution name.");
                }
                out.targetDistro = args[++i];
            }
            else if (arg == "-n" || arg == "--no-launch")
            {
                out.installNoLaunch = true;
            }
            else if (!arg.empty() && arg[0] != '-' && out.targetDistro.empty())
            {
                out.targetDistro = arg;
            }
            else
            {
                return invalid("Unexpected argument '" + arg + "' for --install.");
            }
            continue;
        }

        if (out.command == CliCommand::Import || out.command == CliCommand::ImportInPlace || out.command == CliCommand::Export)
        {
            if (!arg.starts_with('-'))
            {
                positionals.push_back(arg);
            }
            else if (out.command == CliCommand::Import && arg == "--vhd")
            {
                out.importArgs.isVhd = true;
            }
            else if (out.command == CliCommand::Import && arg == "--version")
            {
                if (!hasNext)
                {
                    return invalid("Option '--version' requires a WSL version number.");
                }
                const auto& version = args[++i];
                if (version != "2")
                {
                    return invalid("WSL Portable only supports WSL version 2 (got '--version " + version + "').");
                }
            }
            else if (out.command == CliCommand::Export && arg == "--vhd")
            {
                out.exportArgs.isVhd = true;
            }
            else if (out.command == CliCommand::Export && arg == "--format")
            {
                if (!hasNext)
                {
                    return invalid("Option '--format' requires a format value (vhd).");
                }
                out.exportArgs.format = ToLowerAscii(args[++i]);
                if (out.exportArgs.format == "vhd" || out.exportArgs.format == "vhdx")
                {
                    out.exportArgs.isVhd = true;
                }
            }
            else
            {
                const auto name = out.command == CliCommand::Import ? "--import" :
                                  out.command == CliCommand::Export ? "--export" : "--import-in-place";
                return invalid("Unknown option '" + arg + "' for " + name + ".");
            }
            continue;
        }

        if (arg == "~" && out.command == CliCommand::Run && !out.workingDirectory)
        {
            out.workingDirectory = "~";
            continue;
        }
        if (arg == "-d" || arg == "--distribution")
        {
            if (!hasNext)
            {
                return invalid("Option '" + arg + "' requires a distribution name.");
            }
            out.distroName = args[++i];
            continue;
        }
        if (arg == "-u" || arg == "--user")
        {
            if (!hasNext)
            {
                return invalid("Option '" + arg + "' requires a username.");
            }
            out.user = args[++i];
            continue;
        }
        if (arg == "--cd")
        {
            if (!hasNext)
            {
                return invalid("Option '--cd' requires a directory path.");
            }
            out.workingDirectory = args[++i];
            continue;
        }
        if (arg == "--shell-type")
        {
            if (!hasNext)
            {
                return invalid("Option '--shell-type' requires 'standard', 'login', or 'none'.");
            }
            const std::string mode = ToLowerAscii(args[++i]);
            if (mode == "standard")
            {
                out.shellType = ShellType::Standard;
            }
            else if (mode == "login")
            {
                out.shellType = ShellType::Login;
            }
            else if (mode == "none")
            {
                out.shellType = ShellType::None;
                out.execDirect = true;
            }
            else
            {
                return invalid("Invalid '--shell-type' value '" + mode + "' (expected standard, login, or none).");
            }
            continue;
        }

        if (auto command = ManagementCommand(arg))
        {
            if (out.command != CliCommand::Run && out.command != *command)
            {
                return invalid("Conflicting command options specified. Run 'wsl-portable.exe --help' for usage.");
            }
            out.command = *command;
            if (*command == CliCommand::SetDefault || *command == CliCommand::Unregister || *command == CliCommand::Terminate)
            {
                if (!hasNext)
                {
                    return invalid("Option '" + arg + "' requires a distribution name.");
                }
                out.targetDistro = args[++i];
            }
            continue;
        }

        // A terminator or the first positional command passes the rest unchanged to Linux.
        const bool exec = arg == "-e" || arg == "--exec";
        if (exec || arg == "--")
        {
            if (out.command != CliCommand::Run)
            {
                return invalid(exec ? "'-e/--exec' cannot be combined with management commands."
                                    : "'--' is only valid when launching a Linux command.");
            }
            if (exec)
            {
                if (!hasNext)
                {
                    return invalid("Option '" + arg + "' requires a command to execute.");
                }
                out.execDirect = true;
                out.shellType = ShellType::None;
            }
            ++i;
        }
        else if (arg.starts_with('-'))
        {
            return invalid("Unknown option '" + arg + "'. Run 'wsl-portable.exe --help' for usage.");
        }
        else if (out.command != CliCommand::Run)
        {
            return invalid("Unexpected positional argument '" + arg + "'.");
        }
        out.commandArgs.assign(args.begin() + i, args.end());
        break;
    }

    // Validate counts after scanning so a malformed option takes precedence over usage.
    if (out.command == CliCommand::Import)
    {
        if (positionals.size() != 3)
        {
            return invalid("Usage: wsl-portable.exe --import <Distro> <InstallLocation> <FileName.vhdx> --vhd");
        }
        out.importArgs.distroName = positionals[0];
        out.importArgs.installLocation = positionals[1];
        out.importArgs.filePath = positionals[2];
    }
    else if (out.command == CliCommand::ImportInPlace)
    {
        if (positionals.size() != 2)
        {
            return invalid("Usage: wsl-portable.exe --import-in-place <Distro> <FileName.vhdx>");
        }
        out.targetDistro = positionals[0];
        out.importInPlacePath = positionals[1];
    }
    else if (out.command == CliCommand::Export)
    {
        if (positionals.size() != 2)
        {
            return invalid("Usage: wsl-portable.exe --export <Distro> <FileName.vhdx> --vhd");
        }
        out.exportArgs.distroName = positionals[0];
        out.exportArgs.filePath = positionals[1];
    }
    else if (out.command == CliCommand::List)
    {
        if (out.list.quiet && out.list.verbose)
        {
            return invalid("Options '--quiet' and '--verbose' cannot be combined.");
        }
        if (out.list.all && out.list.running)
        {
            return invalid("Options '--all' and '--running' cannot be combined.");
        }
        if (out.list.verbose && out.list.online)
        {
            return invalid("Options '--verbose' and '--online' cannot be combined.");
        }
    }
    return Result<ParsedCli>::Success(std::move(out));
}

void ApplyCliToLaunchOptions(const ParsedCli& cli, LaunchOptions& options)
{
    options.distroName = cli.distroName;
    options.user = cli.user;
    if (cli.workingDirectory.has_value())
    {
        options.workingDirectory = cli.workingDirectory;
    }

    if (cli.commandArgs.empty())
    {
        // Interactive default login shell (init.cpp resolves pw_shell and prepends -shell).
        options.filename.reset();
        options.arguments.clear();
        options.isLoginShell = (cli.shellType != ShellType::Standard && cli.shellType != ShellType::None);
        return;
    }

    if (cli.execDirect || cli.shellType == ShellType::None)
    {
        // Direct execvpe(filename, argv) without shell wrapper.
        options.filename = cli.commandArgs.front();
        options.arguments = cli.commandArgs;
        options.isLoginShell = false;
        return;
    }

    // Run via user's default shell: Filename = "", argv = ["-c", "<joined command>"]
    // (init.cpp prepends shell argv[0] before "-c").
    options.filename.reset();
    std::string command = cli.commandArgs.front();
    for (size_t i = 1; i < cli.commandArgs.size(); ++i)
    {
        command.push_back(' ');
        command += cli.commandArgs[i];
    }
    options.arguments = {"-c", std::move(command)};
    options.isLoginShell = (cli.shellType == ShellType::Login);
}

std::string FormatHelpText()
{
    return
        "WSL Portable - Self-Contained Windows Subsystem for Linux 2\n"
        "\n"
        "Usage: wsl-portable.exe [Argument] [Options...] [CommandLine]\n"
        "\n"
        "Arguments for running Linux binaries:\n"
        "    If no command line is provided, opens an interactive Linux login shell.\n"
        "\n"
        "    --exec, -e <CommandLine>\n"
        "        Execute the specified command without using the default Linux shell.\n"
        "\n"
        "    --shell-type <standard|login|none>\n"
        "        Execute the specified command with the provided shell type.\n"
        "\n"
        "    --\n"
        "        Pass the remaining command line as is to the Linux shell.\n"
        "\n"
        "Options:\n"
        "    --cd <Directory>\n"
        "        Sets the specified directory as the current working directory.\n"
        "        If ~ is used the Linux user's home path will be used.\n"
        "\n"
        "    --distribution, -d <Distro>\n"
        "        Run the specified distribution.\n"
        "\n"
        "    --user, -u <UserName>\n"
        "        Run as the specified user.\n"
        "\n"
        "Arguments for managing distributions:\n"
        "    --list, -l [Options]\n"
        "        Lists distributions.\n"
        "        Options:\n"
        "            --all           List all distributions.\n"
        "            --running       List only distributions that are currently running.\n"
        "            --quiet, -q     Only show distribution names.\n"
        "            --verbose, -v   Show detailed information about all distributions.\n"
        "            --online, -o    Display available online WSL distributions.\n"
        "\n"
        "    --set-default, -s <Distro>\n"
        "        Sets the distribution as the default.\n"
        "\n"
        "    --import <Distro> <InstallLocation> <FileName.vhdx> --vhd\n"
        "        Imports a VHDX file as a new portable distribution.\n"
        "\n"
        "    --import-in-place <Distro> <FileName.vhdx>\n"
        "        Registers an existing .vhdx file in place as a distribution.\n"
        "\n"
        "    --export <Distro> <FileName.vhdx> --vhd\n"
        "        Exports a distribution's VHDX disk image to a file.\n"
        "\n"
        "    --unregister <Distro>\n"
        "        Unregisters a distribution and deletes managed disk data.\n"
        "\n"
        "    --terminate, -t <Distro>\n"
        "        Terminates the specified running distribution.\n"
        "\n"
        "    --shutdown\n"
        "        Immediately terminates all running distributions and the portable VM.\n"
        "\n"
        "    --install [Distro]\n"
        "        Ensures the bundled portable distribution is extracted and ready.\n"
        "\n"
        "    --status\n"
        "        Show the status of WSL Portable.\n"
        "\n"
        "    --version, -v\n"
        "        Display version information.\n"
        "\n"
        "    --help, -h\n"
        "        Display usage information.\n"
        "\n"
        "Portable options:\n"
        "    --backend <auto|user|hcs>\n"
        "        Select VM backend (default: auto).\n"
        "            auto  Zero-admin user-mode VM (QEMU WHPX with automatic TCG fallback;\n"
        "                  zero UAC and zero Windows features required).\n"
        "            user  Strictly zero-admin user-mode VM (never prompts for UAC).\n"
        "            hcs   Opt-in native Hyper-V HCS (requires Admin + Virtual Machine Platform).\n"
        "\n"
        "    --data-dir <Directory>\n"
        "        Override the portable data directory (default: <exe_dir>\\wsl-portable-data).\n"
        "\n"
        "    --extract-only [--force]\n"
        "        Extract bundled runtime assets and default ext4.vhdx without booting.\n"
        "\n"
        "    --no-elevate\n"
        "        Do not prompt for UAC elevation automatically (relevant only for --backend hcs).\n"
        "\n"
        "    --debug-console\n"
        "        Enable guest kernel debug console output.\n";
}

std::string FormatVersionText(std::string_view guestKernelVersion, std::string_view activeBackend)
{
    std::ostringstream oss;
    oss << "WSL Portable version: 2.6.0-portable\n";
    if (guestKernelVersion.empty())
    {
        guestKernelVersion = "bundled WSL2 Linux kernel (x86_64)";
    }
    oss << "Kernel version: " << guestKernelVersion << "\n";
    if (!activeBackend.empty())
    {
        oss << "Active backend: " << activeBackend << "\n";
    }
    oss << "Default distribution: Alpine Linux (WSL2)\n";
    oss << "Mode: Self-contained single-EXE (zero-admin QEMU WHPX/TCG default; optional --backend hcs)\n";
    return oss.str();
}

} // namespace wsl::portable::cli
