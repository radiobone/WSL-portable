// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#pragma once

#include "CliParser.h"
#include "../common/DistroStore.h"
#include "../common/Interfaces.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"

#include <filesystem>
#include <functional>
#include <ostream>
#include <string>
#include <string_view>
#include <vector>

namespace wsl::portable::cli {

struct OnlineDistroEntry
{
    std::string name;
    std::string friendlyName;
};

// Parses upstream distributions/DistributionInfo.json (supports both ModernDistributions and Distributions).
std::vector<OnlineDistroEntry> ParseDistributionInfoJson(std::string_view jsonContent);

// Loads online distro entries from sidecar/dataDir DistributionInfo.json or built-in fallback list.
std::vector<OnlineDistroEntry> LoadOnlineDistros(const PortablePaths& paths);

int RunListDistros(
    const ParsedCli& cli,
    const PortablePaths& paths,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::ostream& out,
    std::ostream& err);

int RunSetDefaultDistro(
    std::string_view distroName,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err);

int RunUnregisterDistro(
    std::string_view distroName,
    const PortablePaths& paths,
    DistroStore& store,
    const std::function<void(std::string_view)>& terminateIfRunning,
    std::ostream& out,
    std::ostream& err);

int RunImportInPlaceDistro(
    std::string_view distroName,
    const std::filesystem::path& vhdxPath,
    const PortablePaths& paths,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err);

int RunImportDistro(
    const ImportFlags& flags,
    const PortablePaths& paths,
    DistroStore& store,
    std::ostream& out,
    std::ostream& err);

int RunExportDistro(
    const ExportFlags& flags,
    const PortablePaths& paths,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::ostream& out,
    std::ostream& err);

int RunPrintStatus(
    const PortablePaths& paths,
    const PortableConfig& config,
    const DistroStore& store,
    const std::vector<RunningDistroInfo>& running,
    std::string_view guestKernelVersion,
    std::ostream& out,
    std::string_view activeBackend = {});

} // namespace wsl::portable::cli
