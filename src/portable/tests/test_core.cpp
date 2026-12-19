// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "../common/DistroStore.h"
#include "../common/Interfaces.h"
#include "../common/PortableConfig.h"
#include "../common/PortablePaths.h"
#include "../common/Sha256.h"
#include "../common/Utf8.h"
#include "../common/WslProtocolTypes.h"
#include "../payload/PayloadExtractor.h"
#include "../payload/PayloadFormat.h"
#include "TestSupport.h"

#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace {

using test::ReadFileBytes;
using test::WriteFileBytes;

// ============================================================================
// 1. Sha256 Tests (NIST FIPS 180-4 vectors + streaming + file)
// ============================================================================

void TestSha256()
{
    using wsl::portable::Sha256;

    // Empty string
    EXPECT_EQ(
        Sha256::ToHex(Sha256::Hash("")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    // "abc"
    EXPECT_EQ(
        Sha256::ToHex(Sha256::Hash("abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 448-bit (56-byte) exact padding-spill boundary
    EXPECT_EQ(
        Sha256::ToHex(Sha256::Hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");

    // 896-bit (112-byte) multi-block vector, fed incrementally in odd-sized chunks
    const std::string twoBlock =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    Sha256 inc;
    inc.Update(twoBlock.data(), 7);
    inc.Update(twoBlock.data() + 7, 57);
    inc.Update(twoBlock.data() + 64, twoBlock.size() - 64);
    EXPECT_EQ(
        Sha256::ToHex(inc.Finalize()),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    // Hex round-trip & invalid hex rejection
    const auto parsed = Sha256::FromHex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
    EXPECT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, Sha256::Hash("abc"));
    EXPECT_TRUE(!Sha256::FromHex("short").has_value());
    EXPECT_TRUE(!Sha256::FromHex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").has_value());

    // HashFile
    test::TempDir tmp("sha256");
    const auto f = tmp.path / "sample.bin";
    EXPECT_TRUE(WriteFileBytes(f, "abc"));
    const auto fileHash = Sha256::HashFile(f);
    EXPECT_TRUE(fileHash.has_value());
    EXPECT_EQ(Sha256::ToHex(*fileHash), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

// ============================================================================
// 2. PortablePaths Tests
// ============================================================================

void TestPortablePaths()
{
    using namespace wsl::portable;
    test::TempDir tmp("paths");
    const auto exeDir = tmp.path / "app";
    const auto localApp = tmp.path / "localapp";
    const auto customCli = tmp.path / "cli_data";
    const auto customEnv = tmp.path / "env_data";
    std::filesystem::create_directories(exeDir);
    std::filesystem::create_directories(localApp);

    // Priority 1: --data-dir beats env and exeDir
    {
        PathResolveOptions opts{};
        opts.exePathOverride = exeDir / "wsl-portable.exe";
        opts.dataDirOverride = customCli;
        opts.envDataDirOverride = customEnv.string();
        opts.localAppDataOverride = localApp;
        const auto p = ResolvePortablePaths(opts);
        EXPECT_EQ(p.dataDir, customCli);
        EXPECT_TRUE(!p.usedFallbackDataDir);
        EXPECT_EQ(p.instanceHash.size(), size_t(16));
        EXPECT_EQ(p.pipeName, std::string(R"(\\.\pipe\wsl-portable-)") + p.instanceHash);
        EXPECT_EQ(p.mutexName, std::string(R"(Local\wsl-portable-)") + p.instanceHash);
    }

    // Priority 2: WSL_PORTABLE_DATA env beats exeDir
    {
        PathResolveOptions opts{};
        opts.exePathOverride = exeDir / "wsl-portable.exe";
        opts.envDataDirOverride = customEnv.string();
        opts.localAppDataOverride = localApp;
        const auto p = ResolvePortablePaths(opts);
        EXPECT_EQ(p.dataDir, customEnv);
        EXPECT_TRUE(!p.usedFallbackDataDir);
    }

    // Priority 3: Writable exeDir uses <exeDir>/wsl-portable-data
    {
        PathResolveOptions opts{};
        opts.exePathOverride = exeDir / "wsl-portable.exe";
        opts.envDataDirOverride = std::string{};
        opts.localAppDataOverride = localApp;
        opts.isWritableOverride = [](const std::filesystem::path&) { return true; };
        const auto p = ResolvePortablePaths(opts);
        EXPECT_EQ(p.dataDir, exeDir / "wsl-portable-data");
        EXPECT_TRUE(!p.usedFallbackDataDir);
        EXPECT_TRUE(p.EnsureDirectories());
        EXPECT_TRUE(std::filesystem::is_directory(p.runtimeDir));
        EXPECT_TRUE(std::filesystem::is_directory(p.distrosDir));
        EXPECT_TRUE(std::filesystem::is_directory(p.tmpDir));
    }

    // Priority 4: Read-only exeDir falls back to <localAppData>/wsl-portable
    {
        PathResolveOptions opts{};
        opts.exePathOverride = exeDir / "wsl-portable.exe";
        opts.envDataDirOverride = std::string{};
        opts.localAppDataOverride = localApp;
        opts.isWritableOverride = [](const std::filesystem::path&) { return false; };
        const auto p = ResolvePortablePaths(opts);
        EXPECT_EQ(p.dataDir, localApp / "wsl-portable");
        EXPECT_TRUE(p.usedFallbackDataDir);
    }

    // Sidecar-first lookup for kernel & initrd.img
    {
        PathResolveOptions opts{};
        opts.exePathOverride = exeDir / "wsl-portable.exe";
        opts.envDataDirOverride = std::string{};
        opts.isWritableOverride = [](const std::filesystem::path&) { return true; };
        const auto p = ResolvePortablePaths(opts);
        EXPECT_TRUE(p.EnsureDirectories());

        // Managed files exist first
        EXPECT_TRUE(WriteFileBytes(p.runtimeDir / "kernel", "managed-kernel"));
        EXPECT_TRUE(WriteFileBytes(p.runtimeDir / "initrd.img", "managed-initrd"));
        auto k1 = p.ResolveKernel();
        EXPECT_TRUE(k1.exists && !k1.isSidecar);
        EXPECT_EQ(k1.path, p.runtimeDir / "kernel");

        // Place sidecar kernel beside exe -> takes precedence over managed!
        EXPECT_TRUE(WriteFileBytes(exeDir / "kernel", "sidecar-kernel"));
        auto k2 = p.ResolveKernel();
        EXPECT_TRUE(k2.exists && k2.isSidecar);
        EXPECT_EQ(k2.path, exeDir / "kernel");

        // Place sidecar initrd under <exeDir>/tools/initrd.img -> also recognized
        EXPECT_TRUE(WriteFileBytes(exeDir / "tools" / "initrd.img", "sidecar-initrd"));
        auto i2 = p.ResolveInitrd();
        EXPECT_TRUE(i2.exists && i2.isSidecar);
        EXPECT_EQ(i2.path, exeDir / "tools" / "initrd.img");

        // Nested runtime asset lookup for zero-admin QEMU + portable initrd
        EXPECT_TRUE(WriteFileBytes(p.runtimeDir / "initrd-portable.img", "managed-portable-initrd"));
        auto pi1 = p.ResolvePortableInitrd();
        EXPECT_TRUE(pi1.exists && !pi1.isSidecar);
        EXPECT_EQ(pi1.path, p.runtimeDir / "initrd-portable.img");

        EXPECT_TRUE(WriteFileBytes(p.runtimeDir / "qemu" / "bios-256k.bin", "managed-bios"));
        auto qb1 = p.ResolveRuntimeAsset("qemu/bios-256k.bin");
        EXPECT_TRUE(qb1.exists && !qb1.isSidecar);
        EXPECT_EQ(qb1.path, p.runtimeDir / "qemu" / "bios-256k.bin");

        EXPECT_TRUE(WriteFileBytes(exeDir / "runtime" / "qemu" / "bios-256k.bin", "sidecar-bios"));
        auto qb2 = p.ResolveRuntimeAsset("qemu/bios-256k.bin");
        EXPECT_TRUE(qb2.exists && qb2.isSidecar);
        EXPECT_EQ(qb2.path, exeDir / "runtime" / "qemu" / "bios-256k.bin");
    }

    // SanitizeDistroDirName traversal defense
    EXPECT_EQ(SanitizeDistroDirName("../../evil/name"), "evil_name");
    EXPECT_EQ(SanitizeDistroDirName("..."), "default");
    EXPECT_EQ(SanitizeDistroDirName("Ubuntu-24.04"), "Ubuntu-24.04");
    EXPECT_EQ(SanitizeDistroDirName("__...__a...b..__"), "a_b");

    const std::string unicodeName = "Alpine-\xE6\xB5\x8B\xE8\xAF\x95-\xF0\x9F\x90\xA7";
    const auto unicodePath = utf8::ToPath(unicodeName);
    EXPECT_EQ(utf8::FromPath(unicodePath), unicodeName);
    EXPECT_EQ(utf8::FromPathStrict(unicodePath), unicodeName);

    // A failed replacement must preserve a directory and remove only its temporary file.
    const auto target = tmp.path / "occupied";
    EXPECT_TRUE(WriteFileBytes(target / "keep", "data"));
    std::string error;
    EXPECT_TRUE(!AtomicWriteFile(target, "new", &error));
    EXPECT_TRUE(!error.empty());
    EXPECT_EQ(ReadFileBytes(target / "keep"), "data");
    for (const auto& entry : std::filesystem::directory_iterator(tmp.path))
    {
        EXPECT_TRUE(!entry.path().filename().string().starts_with("occupied.tmp."));
    }
}

// ============================================================================
// 3. PortableConfig Tests
// ============================================================================

void TestPortableConfig()
{
    using namespace wsl::portable;

    EXPECT_EQ(ParseByteSize(" 2 KiB "), std::optional<uint64_t>(2048));
    EXPECT_TRUE(!ParseByteSize("18446744073709551616"));
    EXPECT_TRUE(!ParseByteSize("16777216TiB"));
    EXPECT_TRUE(!ParseByteSize("1.5GB"));
    const auto invalid = PortableConfig::Parse(
        "\xEF\xBB\xBF" "dnsTunneling=yes\r\n[portable]\r\ndnsTunneling=maybe\r\ndrvfs=off\r\ndrvfs=?");
    EXPECT_TRUE(invalid.dnsTunneling && !invalid.drvfs);
    EXPECT_EQ(invalid.warnings.size(), size_t(2));
    EXPECT_EQ(invalid.warnings[0], "Line 3: invalid dnsTunneling value");
    EXPECT_EQ(invalid.warnings[1], "Line 5: invalid drvfs value");

    // Defaults: 32 GiB RAM / 16 CPUs -> capped at 8 GiB, 8 CPUs
    {
        const HostHardwareInfo hw{32ull * 1024 * 1024 * 1024, 16};
        const auto cfg = PortableConfig::Defaults(hw);
        EXPECT_EQ(cfg.memoryBytes, 8ull * 1024 * 1024 * 1024);
        EXPECT_EQ(cfg.processors, 8u);
        EXPECT_EQ(cfg.networkingMode, PortableNetworkingMode::Nat);
        EXPECT_TRUE(cfg.localhostForwarding);
        EXPECT_TRUE(cfg.drvfs);
        EXPECT_TRUE(!cfg.debugConsole);
        EXPECT_EQ(cfg.swapBytes, 0ull);
        EXPECT_EQ(cfg.vmIdleTimeoutMs, 60000u);
        EXPECT_EQ(cfg.backend, VmBackendMode::Auto);
    }

    // Defaults: 8 GiB RAM / 1 CPU -> 4 GiB, 1 CPU
    {
        const HostHardwareInfo hw{8ull * 1024 * 1024 * 1024, 1};
        const auto cfg = PortableConfig::Defaults(hw);
        EXPECT_EQ(cfg.memoryBytes, 4ull * 1024 * 1024 * 1024);
        EXPECT_EQ(cfg.processors, 1u);
    }

    // Parse full INI with comments, mixed casing, suffixes, escaped path, invalid warning
    const char* ini = R"(
# User overrides
[wsl2]
Memory = 2GB
processors = 4
networkingMode = none # offline mode
localhostForwarding = false
drvfs = yes
debugConsole = 1
kernel = C:\\custom\\my-kernel
kernelCommandLine = console=hvc0 panic=-1
swap = 0
vmIdleTimeout = 15000
autoMemoryReclaim = gradual
backend = user
unknownOption = 123
)";

    const HostHardwareInfo hw{16ull * 1024 * 1024 * 1024, 8};
    const auto parsed = PortableConfig::Parse(ini, hw);
    EXPECT_EQ(parsed.memoryBytes, 2ull * 1024 * 1024 * 1024);
    EXPECT_EQ(parsed.processors, 4u);
    EXPECT_EQ(parsed.networkingMode, PortableNetworkingMode::None);
    EXPECT_TRUE(!parsed.localhostForwarding);
    EXPECT_TRUE(parsed.drvfs);
    EXPECT_TRUE(parsed.debugConsole);
    EXPECT_TRUE(parsed.kernel.has_value());
    EXPECT_EQ(parsed.kernel->string(), std::string(R"(C:\custom\my-kernel)"));
    EXPECT_EQ(parsed.kernelCommandLine, std::string("console=hvc0 panic=-1"));
    EXPECT_EQ(parsed.swapBytes, 0ull);
    EXPECT_EQ(parsed.vmIdleTimeoutMs, 15000u);
    EXPECT_EQ(parsed.autoMemoryReclaim, MemoryReclaimMode::Gradual);
    EXPECT_EQ(parsed.backend, VmBackendMode::User);
    EXPECT_EQ(parsed.warnings.size(), size_t(1));
    EXPECT_EQ(ParseBackendMode("auto"), std::optional<VmBackendMode>(VmBackendMode::Auto));
    EXPECT_EQ(ParseBackendMode("qemu"), std::optional<VmBackendMode>(VmBackendMode::User));
    EXPECT_EQ(ParseBackendMode("HCS"), std::optional<VmBackendMode>(VmBackendMode::Hcs));
    EXPECT_TRUE(!ParseBackendMode("invalid").has_value());

    // Serialize -> Parse round-trip
    const auto roundTripped = PortableConfig::Parse(parsed.Serialize(), hw);
    EXPECT_EQ(roundTripped.memoryBytes, parsed.memoryBytes);
    EXPECT_EQ(roundTripped.processors, parsed.processors);
    EXPECT_EQ(roundTripped.networkingMode, parsed.networkingMode);
    EXPECT_EQ(roundTripped.localhostForwarding, parsed.localhostForwarding);
    EXPECT_EQ(roundTripped.drvfs, parsed.drvfs);
    EXPECT_EQ(roundTripped.debugConsole, parsed.debugConsole);
    EXPECT_EQ(roundTripped.vmIdleTimeoutMs, parsed.vmIdleTimeoutMs);
    EXPECT_EQ(roundTripped.autoMemoryReclaim, parsed.autoMemoryReclaim);
    EXPECT_EQ(roundTripped.backend, parsed.backend);
    EXPECT_EQ(roundTripped.warnings.size(), size_t(0));

    // WriteIfMissing + LoadFromFile
    test::TempDir tmp("config");
    const auto cfgPath = tmp.path / "wslconfig.ini";
    EXPECT_TRUE(parsed.WriteIfMissing(cfgPath));
    const auto loaded = PortableConfig::LoadFromFile(cfgPath, hw);
    EXPECT_EQ(loaded.memoryBytes, parsed.memoryBytes);
    EXPECT_EQ(loaded.networkingMode, parsed.networkingMode);
}

// ============================================================================
// 4. DistroStore Tests
// ============================================================================

void TestDistroStore()
{
    using namespace wsl::portable;
    test::TempDir tmp("distros");
    const auto jsonPath = tmp.path / "distros.json";

    DistroStore store(jsonPath);
    EXPECT_TRUE(store.Load());
    EXPECT_EQ(store.List().size(), size_t(0));
    EXPECT_TRUE(!store.FindDefault().has_value());

    // Ensure default distro
    EXPECT_TRUE(store.EnsureDefaultDistro("Alpine", "distros/default", "ext4.vhdx", 0));
    EXPECT_TRUE(!store.EnsureDefaultDistro("Alpine", "distros/default", "ext4.vhdx", 0)); // idempotent
    EXPECT_EQ(store.DefaultDistroName(), std::string("Alpine"));

    // Register a second distro and make it default
    DistroRecord debian{};
    debian.name = "Debian";
    debian.basePath = "distros/debian";
    debian.defaultUid = 1000;
    EXPECT_TRUE(store.Register(debian, /*makeDefault=*/true));
    EXPECT_EQ(store.DefaultDistroName(), std::string("Debian"));

    // Duplicate registration (case-insensitive) rejected
    DistroRecord dup{};
    dup.name = "alpine";
    dup.basePath = "distros/dup";
    EXPECT_TRUE(!store.Register(dup, false));

    // Save atomically and reload in a fresh DistroStore
    EXPECT_TRUE(store.Save());
    DistroStore reloaded(jsonPath);
    EXPECT_TRUE(reloaded.Load());
    EXPECT_EQ(reloaded.List().size(), size_t(2));
    EXPECT_EQ(reloaded.DefaultDistroName(), std::string("Debian"));

    const auto foundAlpine = reloaded.FindByName("ALPINE");
    EXPECT_TRUE(foundAlpine.has_value());
    EXPECT_TRUE(!foundAlpine->guid.IsZero());
    EXPECT_EQ(foundAlpine->ResolveVhdxPath(tmp.path), tmp.path / "distros" / "default" / "ext4.vhdx");

    // Update UID + SetDefault + Unregister
    EXPECT_TRUE(reloaded.UpdateDefaultUid("alpine", 1001));
    EXPECT_EQ(reloaded.FindByName("Alpine")->defaultUid, 1001u);
    EXPECT_TRUE(reloaded.SetDefault("alpine"));
    EXPECT_EQ(reloaded.DefaultDistroName(), std::string("Alpine"));
    EXPECT_TRUE(reloaded.Unregister("Alpine"));
    EXPECT_EQ(reloaded.List().size(), size_t(1));
    EXPECT_EQ(reloaded.DefaultDistroName(), std::string("Debian"));

    // GUID v4 format check
    const auto g = GenerateRandomGuid();
    const auto gs = g.ToString(true);
    EXPECT_EQ(gs.size(), size_t(38));
    const auto parsedGuid = proto::Guid::FromString(gs);
    EXPECT_TRUE(parsedGuid.has_value());
    EXPECT_EQ(*parsedGuid, g);
}

// ============================================================================
// 5. WslProtocolTypes MessageWriter / MessageReader Tests
// ============================================================================

void TestWslProtocolHelpers()
{
    using namespace wsl::portable::proto;

    // Test EarlyConfig wire serialization & reading
    {
        MessageWriter<LX_MINI_INIT_EARLY_CONFIG_MESSAGE> writer;
        writer.SetTransaction(42, TRANSACTION_STEP::REQUEST);
        writer->SwapLun = kInvalidDeviceId;
        writer->SystemDistroDeviceType = LxMiniInitMountDeviceTypeInvalid;
        writer->SystemDistroDeviceId = kInvalidDeviceId;
        writer->MemoryReclaimMode = LxMiniInitMemoryReclaimModeDisabled;
        writer->EnableDebugShell = false;
        writer->EnableDnsTunneling = false;
        writer->EnableSafeMode = false;
        writer->DefaultKernel = true;
        writer->IsolateDistroCgroup = false;
        writer->KernelModulesDeviceId = kInvalidDeviceId;
        writer.WriteString(writer->HostnameOffset, "portable-host");
        writer.WriteString(writer->KernelModulesListOffset, "");

        const auto bytes = writer.MoveBuffer();
        MessageReader reader(bytes);
        EXPECT_TRUE(reader.HasValidHeader());
        const auto* msg = reader.As<LX_MINI_INIT_EARLY_CONFIG_MESSAGE>();
        EXPECT_TRUE(msg != nullptr);
        EXPECT_EQ(msg->Header.MessageType, LxMiniInitMessageEarlyConfig);
        EXPECT_EQ(msg->Header.MessageSize, static_cast<uint32_t>(bytes.size()));
        EXPECT_EQ(msg->Header.TransactionId, 42u);
        EXPECT_EQ(msg->Header.TransactionStep, static_cast<uint32_t>(TRANSACTION_STEP::REQUEST));
        EXPECT_EQ(msg->SystemDistroDeviceId, kInvalidDeviceId);
        EXPECT_EQ(reader.ReadString(msg->HostnameOffset), std::optional<std::string_view>("portable-host"));
        EXPECT_EQ(reader.ReadString(msg->KernelModulesListOffset), std::optional<std::string_view>(""));
    }

    // Test CreateProcessUtilityVm with string arrays ([-1] sentinel) & Buffer[1] offset 60
    {
        MessageWriter<LX_INIT_CREATE_PROCESS_UTILITY_VM> writer;
        writer->DefaultUid = 0;
        writer->ShellOptions = ShellOptionsLogin;
        writer->Flags = LxInitCreateProcessFlagsStdInConsole | LxInitCreateProcessFlagsStdOutConsole |
                        LxInitCreateProcessFlagsStdErrConsole | LxInitCreateProcessFlagsInteropEnabled;
        writer->Rows = 30;
        writer->Columns = 120;
        writer.WriteString(writer->FilenameOffset, "/bin/sh");
        writer.WriteString(writer->CurrentWorkingDirectoryOffset, "/root");
        writer.WriteStringArray(writer->CommandLineOffset, {"-l", "-c", "echo hi"});
        writer.WriteStringArray(writer->EnvironmentOffset, {"TERM=xterm-256color", "LANG=en_US.UTF-8"});
        writer.WriteStringArray(writer->NtEnvironmentOffset, {});
        writer.WriteString(writer->NtPathOffset, "");
        writer.WriteString(writer->UsernameOffset, "root");

        const auto bytes = writer.MoveBuffer();
        MessageReader reader(bytes);
        const auto* msg = reader.As<LX_INIT_CREATE_PROCESS_UTILITY_VM>();
        EXPECT_TRUE(msg != nullptr);
        EXPECT_EQ(msg->FilenameOffset, 60u); // Starts right at offsetof(..., Buffer)
        EXPECT_EQ(reader.ReadString(msg->FilenameOffset), std::optional<std::string_view>("/bin/sh"));
        EXPECT_EQ(reader.ReadString(msg->CurrentWorkingDirectoryOffset), std::optional<std::string_view>("/root"));
        EXPECT_EQ(reader.ReadString(msg->UsernameOffset), std::optional<std::string_view>("root"));

        const auto argv = reader.ReadStringArray(msg->CommandLineOffset);
        EXPECT_TRUE(argv.has_value());
        EXPECT_EQ(argv->size(), size_t(3));
        EXPECT_EQ((*argv)[0], std::string("-l"));
        EXPECT_EQ((*argv)[2], std::string("echo hi"));

        const auto ntEnv = reader.ReadStringArray(msg->NtEnvironmentOffset);
        EXPECT_TRUE(ntEnv.has_value());
        EXPECT_EQ(ntEnv->size(), size_t(0));
    }

    // Test LX_INIT_CREATE_NT_PROCESS_UTILITY_VM Common-relative offsets (binfmt.cpp layout)
    {
        constexpr size_t kCommonOff = offsetof(LX_INIT_CREATE_NT_PROCESS_UTILITY_VM, Common);
        constexpr size_t kBufOff = offsetof(LX_INIT_CREATE_NT_PROCESS_COMMON, Buffer);
        static_assert(kCommonOff == 20 && kBufOff == 25);

        std::vector<uint8_t> buf(kCommonOff + kBufOff, 0);
        auto appendStr = [&](std::string_view s) -> uint32_t {
            const uint32_t rel = static_cast<uint32_t>(buf.size() - kCommonOff);
            buf.insert(buf.end(), s.begin(), s.end());
            buf.push_back(0);
            return rel;
        };

        const uint32_t fnOff = appendStr(R"(C:\Windows\System32\notepad.exe)");
        const uint32_t cwdOff = appendStr(R"(C:\Users\demo)");
        const uint32_t envOff = appendStr("FOO=bar");
        const uint32_t cmdOff = appendStr("arg1");
        appendStr("arg2");

        auto* msg = reinterpret_cast<LX_INIT_CREATE_NT_PROCESS_UTILITY_VM*>(buf.data());
        msg->Header.MessageType = LxInitMessageCreateProcessUtilityVm;
        msg->Header.MessageSize = static_cast<uint32_t>(buf.size());
        msg->Port = 54321;
        msg->Common.FilenameOffset = fnOff;
        msg->Common.CurrentWorkingDirectoryOffset = cwdOff;
        msg->Common.EnvironmentOffset = envOff;
        msg->Common.CommandLineOffset = cmdOff;
        msg->Common.CommandLineCount = 2;
        msg->Common.Rows = 24;
        msg->Common.Columns = 80;
        msg->Common.CreatePseudoconsole = true;

        MessageReader reader(buf);
        const auto* parsed = reader.As<LX_INIT_CREATE_NT_PROCESS_UTILITY_VM>();
        EXPECT_TRUE(parsed != nullptr);
        EXPECT_EQ(parsed->Port, 54321u);
        EXPECT_EQ(
            reader.ReadRelativeString(kCommonOff, parsed->Common.FilenameOffset),
            std::optional<std::string_view>(R"(C:\Windows\System32\notepad.exe)"));
        const auto args = reader.ReadNtProcessArgs(kCommonOff, parsed->Common.CommandLineOffset, parsed->Common.CommandLineCount);
        EXPECT_TRUE(args.has_value());
        EXPECT_EQ(args->size(), size_t(2));
        EXPECT_EQ((*args)[0], std::string("arg1"));
        EXPECT_EQ((*args)[1], std::string("arg2"));
    }

    // Corrupt / truncated message safety checks
    {
        uint8_t tiny[4] = {1, 2, 3, 4};
        MessageReader r(tiny);
        EXPECT_TRUE(!r.HasValidHeader());
        EXPECT_TRUE(r.As<MESSAGE_HEADER>() == nullptr);
    }
}

// ============================================================================
// 6. PayloadExtractor Tests (Raw + Zstd streaming, warm skip, extract-once, corruption)
// ============================================================================

void TestPayloadExtractor()
{
    using namespace wsl::portable;
    using namespace wsl::portable::payload;

    test::TempDir tmp("payload");
    const auto exeDir = tmp.path / "bin";
    std::filesystem::create_directories(exeDir);

    // 295,000-byte payload (> 2x 128KB stream buffer) compressed with real zstd -3 into 106 bytes.
    const std::string expectedZstdRaw = [] {
        std::string s;
        s.reserve(295000);
        for (int i = 0; i < 5000; ++i)
        {
            s += "WSL-Portable-Zstd-Streaming-Test-Payload-0123456789ABCDEF!\n";
        }
        return s;
    }();
    static const std::vector<uint8_t> kZstdCompressed = {
        0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x2c, 0x02, 0x00, 0xb4, 0x03, 0x57, 0x53, 0x4c, 0x2d, 0x50,
        0x6f, 0x72, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x2d, 0x5a, 0x73, 0x74, 0x64, 0x2d, 0x53, 0x74, 0x72,
        0x65, 0x61, 0x6d, 0x69, 0x6e, 0x67, 0x2d, 0x54, 0x65, 0x73, 0x74, 0x2d, 0x50, 0x61, 0x79, 0x6c,
        0x6f, 0x61, 0x64, 0x2d, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x41, 0x42,
        0x43, 0x44, 0x45, 0x46, 0x21, 0x0a, 0x01, 0x00, 0x2b, 0xfc, 0xef, 0x73, 0x05, 0x05, 0x4c, 0x00,
        0x00, 0x08, 0x50, 0x01, 0x00, 0xfc, 0xff, 0x39, 0x10, 0x02, 0x4d, 0x00, 0x00, 0x08, 0x74, 0x01,
        0x00, 0x54, 0x00, 0x1d, 0x08, 0x01, 0xd7, 0xb5, 0x04, 0xfe,
    };

    const std::string kernelRaw = "FAKE_LINUX_KERNEL_IMAGE_V1";
    const std::string initrdRaw = "FAKE_CPIO_INITRD_V1";

    // Plain PE without overlay -> hasPayload == false
    const auto plainExe = exeDir / "plain.exe";
    const std::vector<uint8_t> fakePe = {'M', 'Z', 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_TRUE(WriteFileBytes(plainExe, std::string_view(reinterpret_cast<const char*>(fakePe.data()), fakePe.size())));
    {
        const auto inspected = PayloadExtractor::InspectArchive(plainExe);
        EXPECT_TRUE(inspected.Ok());
        EXPECT_TRUE(!inspected.Value().hasPayload);
    }

    // Build valid PE-overlay archive with Raw (kernel, initrd) + Zstd multi-chunk (ext4.vhdx)
    const auto packedExe = exeDir / "wsl-portable.exe";
    std::vector<PackInputEntry> entries;
    entries.push_back(PackInputEntry{
        std::string(kEntryKernel),
        CompressionType::Raw,
        kEntryFlagImmutableRuntime,
        std::vector<uint8_t>(kernelRaw.begin(), kernelRaw.end()),
        kernelRaw.size(),
        Sha256::Hash(kernelRaw),
    });
    entries.push_back(PackInputEntry{
        std::string(kEntryInitrd),
        CompressionType::Raw,
        kEntryFlagImmutableRuntime,
        std::vector<uint8_t>(initrdRaw.begin(), initrdRaw.end()),
        initrdRaw.size(),
        Sha256::Hash(initrdRaw),
    });
    entries.push_back(PackInputEntry{
        std::string(kEntryDefaultDistroVhdx),
        CompressionType::Zstd,
        kEntryFlagExtractOnce,
        kZstdCompressed,
        expectedZstdRaw.size(),
        Sha256::Hash(expectedZstdRaw),
    });

    EXPECT_TRUE(WriteOverlayArchive(packedExe, fakePe, entries).Ok());

    // Inspect archive
    const auto inspected = PayloadExtractor::InspectArchive(packedExe);
    EXPECT_TRUE(inspected.Ok());
    EXPECT_TRUE(inspected.Value().hasPayload);
    EXPECT_EQ(inspected.Value().version, kPayloadVersion);
    EXPECT_EQ(inspected.Value().payloadOffset, uint64_t(fakePe.size()));
    EXPECT_EQ(inspected.Value().entries.size(), size_t(3));

    PathResolveOptions pathOpts{};
    pathOpts.exePathOverride = packedExe;
    pathOpts.envDataDirOverride = std::string{};
    pathOpts.isWritableOverride = [](const std::filesystem::path&) { return true; };
    const auto paths = ResolvePortablePaths(pathOpts);

    // Cold extract: extracts all 3 entries & verifies streaming zstd output byte-for-byte
    size_t progressCalls = 0;
    ExtractOptions extOpts{};
    extOpts.onProgress = [&](std::string_view, uint64_t, uint64_t) { ++progressCalls; };
    const auto cold = PayloadExtractor::ExtractAll(packedExe, paths, extOpts);
    EXPECT_TRUE(cold.Ok());
    EXPECT_TRUE(cold.Value().hasPayload);
    EXPECT_EQ(cold.Value().extracted.size(), size_t(3));
    EXPECT_TRUE(progressCalls >= 3);
    EXPECT_EQ(ReadFileBytes(paths.runtimeDir / "kernel"), kernelRaw);
    EXPECT_EQ(ReadFileBytes(paths.runtimeDir / "initrd.img"), initrdRaw);
    EXPECT_EQ(ReadFileBytes(paths.distrosDir / "default" / "ext4.vhdx"), expectedZstdRaw);

    // Warm extract: skips all 3 (2 up-to-date runtime + 1 existing extract-once vhdx)
    const auto warm = PayloadExtractor::ExtractAll(packedExe, paths);
    EXPECT_TRUE(warm.Ok());
    EXPECT_EQ(warm.Value().extracted.size(), size_t(0));
    EXPECT_EQ(warm.Value().skippedUpToDate.size(), size_t(2));
    EXPECT_EQ(warm.Value().skippedExisting.size(), size_t(1));

    // Mutate user's ext4.vhdx and upgrade exe with a new kernel -> kernel updates, user vhdx preserved!
    EXPECT_TRUE(WriteFileBytes(paths.distrosDir / "default" / "ext4.vhdx", "USER_MODIFIED_LINUX_ROOTFS"));
    const std::string kernelV2 = "FAKE_LINUX_KERNEL_IMAGE_V2_UPGRADED";
    entries[0].storedBytes.assign(kernelV2.begin(), kernelV2.end());
    entries[0].uncompressedSize = kernelV2.size();
    entries[0].uncompressedSha256 = Sha256::Hash(kernelV2);
    const auto upgradedExe = exeDir / "wsl-portable-v2.exe";
    EXPECT_TRUE(WriteOverlayArchive(upgradedExe, fakePe, entries).Ok());

    const auto upgraded = PayloadExtractor::ExtractAll(upgradedExe, paths);
    EXPECT_TRUE(upgraded.Ok());
    EXPECT_EQ(upgraded.Value().extracted.size(), size_t(1));
    EXPECT_EQ(upgraded.Value().extracted[0], std::string(kEntryKernel));
    EXPECT_EQ(ReadFileBytes(paths.runtimeDir / "kernel"), kernelV2);
    EXPECT_EQ(ReadFileBytes(paths.distrosDir / "default" / "ext4.vhdx"), std::string("USER_MODIFIED_LINUX_ROOTFS"));

    // Sidecar override skips runtime extraction
    EXPECT_TRUE(WriteFileBytes(exeDir / "kernel", "USER_SIDECAR_KERNEL"));
    const auto withSidecar = PayloadExtractor::ExtractAll(packedExe, paths);
    EXPECT_TRUE(withSidecar.Ok());
    EXPECT_EQ(withSidecar.Value().skippedSidecar.size(), size_t(1));
    EXPECT_EQ(withSidecar.Value().skippedSidecar[0], std::string(kEntryKernel));
    EXPECT_EQ(paths.ResolveKernel().path, exeDir / "kernel");
    std::filesystem::remove(exeDir / "kernel");

    // Corruption test 1: flip a bit in footer_sha256 -> rejected at InspectArchive
    {
        const auto badFooter = tmp.path / "bad_footer.exe";
        std::string raw = ReadFileBytes(packedExe);
        raw.back() ^= 0x01;
        EXPECT_TRUE(WriteFileBytes(badFooter, raw));
        const auto res = PayloadExtractor::InspectArchive(badFooter);
        EXPECT_TRUE(!res.Ok());
        EXPECT_EQ(res.Error().code, ErrorCode::CorruptPayload);
    }

    // Corruption test 2: flip a bit in raw entry data -> footer passes, extraction rejects & cleans temp!
    {
        const auto badData = tmp.path / "bad_data.exe";
        std::string raw = ReadFileBytes(packedExe);
        raw[fakePe.size() + 2] ^= 0xFF; // corrupts kernelRaw blob
        EXPECT_TRUE(WriteFileBytes(badData, raw));

        PathResolveOptions badOpts{};
        badOpts.exePathOverride = badData;
        badOpts.dataDirOverride = tmp.path / "bad_data_out";
        const auto badPaths = ResolvePortablePaths(badOpts);
        const auto res = PayloadExtractor::ExtractAll(badData, badPaths);
        EXPECT_TRUE(!res.Ok());
        EXPECT_EQ(res.Error().code, ErrorCode::CorruptPayload);
        EXPECT_TRUE(!std::filesystem::exists(badPaths.runtimeDir / "kernel"));
    }

    // Corruption test 3: flip a bit in zstd compressed stream -> rejected cleanly!
    {
        const auto badZstd = tmp.path / "bad_zstd.exe";
        std::vector<PackInputEntry> zEntries = {entries[2]};
        zEntries[0].storedBytes[12] ^= 0x55;
        EXPECT_TRUE(WriteOverlayArchive(badZstd, fakePe, zEntries).Ok());

        PathResolveOptions badOpts{};
        badOpts.exePathOverride = badZstd;
        badOpts.dataDirOverride = tmp.path / "bad_zstd_out";
        const auto badPaths = ResolvePortablePaths(badOpts);
        const auto res = PayloadExtractor::ExtractAll(badZstd, badPaths);
        EXPECT_TRUE(!res.Ok());
        EXPECT_EQ(res.Error().code, ErrorCode::CorruptPayload);
        EXPECT_TRUE(!std::filesystem::exists(badPaths.distrosDir / "default" / "ext4.vhdx"));
    }

    // Corruption test 4: unsafe path traversal in entry table -> rejected!
    {
        const auto evilArchive = tmp.path / "evil.exe";
        std::vector<PackInputEntry> evilEntries = {{
            "../escape.bin",
            CompressionType::Raw,
            kEntryFlagNone,
            {'x'},
            1,
            Sha256::Hash("x"),
        }};
        EXPECT_TRUE(WriteOverlayArchive(evilArchive, fakePe, evilEntries).Ok());
        const auto res = PayloadExtractor::InspectArchive(evilArchive);
        EXPECT_TRUE(!res.Ok());
        EXPECT_EQ(res.Error().code, ErrorCode::CorruptPayload);
    }

    // Nested runtime/qemu/* extraction + sidecar override + 256 entry capacity check
    {
        const std::string biosBytes = "BIOS_256K_TEST_PAYLOAD";
        const std::string qemuBytes = "QEMU_EXE_TEST_PAYLOAD";
        std::vector<PackInputEntry> nestedEntries = {
            PackInputEntry{
                std::string(kEntryQemuBios),
                CompressionType::Raw,
                kEntryFlagImmutableRuntime,
                std::vector<uint8_t>(biosBytes.begin(), biosBytes.end()),
                biosBytes.size(),
                Sha256::Hash(biosBytes),
            },
            PackInputEntry{
                std::string(kEntryQemuExe),
                CompressionType::Raw,
                kEntryFlagImmutableRuntime,
                std::vector<uint8_t>(qemuBytes.begin(), qemuBytes.end()),
                qemuBytes.size(),
                Sha256::Hash(qemuBytes),
            },
        };
        const auto nestedExe = tmp.path / "nested" / "wsl-portable-nested.exe";
        EXPECT_TRUE(WriteOverlayArchive(nestedExe, fakePe, nestedEntries).Ok());

        PathResolveOptions nOpts{};
        nOpts.exePathOverride = nestedExe;
        nOpts.dataDirOverride = tmp.path / "nested_data";
        const auto nPaths = ResolvePortablePaths(nOpts);

        // Sidecar override for nested runtime/qemu/bios-256k.bin
        EXPECT_TRUE(WriteFileBytes(nPaths.exeDir / "runtime" / "qemu" / "bios-256k.bin", "SIDECAR_BIOS"));
        const auto nRes = PayloadExtractor::ExtractAll(nestedExe, nPaths);
        EXPECT_TRUE(nRes.Ok());
        EXPECT_EQ(nRes.Value().skippedSidecar.size(), size_t(1));
        EXPECT_EQ(nRes.Value().skippedSidecar[0], std::string(kEntryQemuBios));
        EXPECT_EQ(nRes.Value().extracted.size(), size_t(1));
        EXPECT_EQ(nRes.Value().extracted[0], std::string(kEntryQemuExe));
        EXPECT_EQ(ReadFileBytes(nPaths.runtimeDir / "qemu" / "qemu-system-x86_64.exe"), qemuBytes);
    }

    EXPECT_EQ(kMaxPayloadEntries, 256u);
    EXPECT_TRUE(IsSafeRelativeEntryPath("runtime/kernel"));
    EXPECT_TRUE(IsSafeRelativeEntryPath("runtime/qemu/qemu-system-x86_64.exe"));
    EXPECT_TRUE(!IsSafeRelativeEntryPath("/etc/passwd"));
    EXPECT_TRUE(!IsSafeRelativeEntryPath("a/../b"));
    EXPECT_TRUE(!IsSafeRelativeEntryPath(R"(a\b)"));
    EXPECT_TRUE(!IsSafeRelativeEntryPath("C:foo"));
}

} // namespace

int main()
{
    test::RunTest("Sha256", TestSha256);
    test::RunTest("PortablePaths", TestPortablePaths);
    test::RunTest("PortableConfig", TestPortableConfig);
    test::RunTest("DistroStore", TestDistroStore);
    test::RunTest("WslProtocolHelpers", TestWslProtocolHelpers);
    test::RunTest("PayloadExtractor", TestPayloadExtractor);

    return test::Summary();
}
