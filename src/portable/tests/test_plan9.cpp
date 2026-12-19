// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the MIT License.

#include "../session/Channel.h"
#include "../vm/Plan9Server.h"
#include "SocketTestSupport.h"
#include "TestSupport.h"

#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using wsl::portable::kInvalidSocket;
using wsl::portable::NativeSocket;
using wsl::portable::vm::Plan9Server;

constexpr auto SendAll = test::SendAll<test::SocketPeer::Plan9>;
constexpr auto RecvExact = test::RecvExact<test::SocketPeer::Plan9>;

// 9P2000.L constants for test client
constexpr uint8_t kRlerror = 7;
constexpr uint8_t kTstatfs = 8;
constexpr uint8_t kRstatfs = 9;
constexpr uint8_t kTlopen = 12;
constexpr uint8_t kRlopen = 13;
constexpr uint8_t kTlcreate = 14;
constexpr uint8_t kRlcreate = 15;
constexpr uint8_t kTrename = 20;
constexpr uint8_t kRrename = 21;
constexpr uint8_t kTreadlink = 22;
[[maybe_unused]] constexpr uint8_t kRreadlink = 23;
constexpr uint8_t kTgetattr = 24;
constexpr uint8_t kRgetattr = 25;
constexpr uint8_t kTsetattr = 26;
constexpr uint8_t kRsetattr = 27;
constexpr uint8_t kTxattrwalk = 30;
constexpr uint8_t kTreaddir = 40;
constexpr uint8_t kRreaddir = 41;
constexpr uint8_t kTfsync = 50;
constexpr uint8_t kRfsync = 51;
constexpr uint8_t kTlock = 52;
constexpr uint8_t kRlock = 53;
constexpr uint8_t kTgetlock = 54;
constexpr uint8_t kRgetlock = 55;
constexpr uint8_t kTmkdir = 72;
constexpr uint8_t kRmkdir = 73;
constexpr uint8_t kTrenameat = 74;
constexpr uint8_t kRrenameat = 75;
constexpr uint8_t kTunlinkat = 76;
constexpr uint8_t kRunlinkat = 77;
constexpr uint8_t kTversion = 100;
constexpr uint8_t kRversion = 101;
constexpr uint8_t kTattach = 104;
constexpr uint8_t kRattach = 105;
constexpr uint8_t kTflush = 108;
constexpr uint8_t kRflush = 109;
constexpr uint8_t kTwalk = 110;
constexpr uint8_t kRwalk = 111;
constexpr uint8_t kTread = 116;
constexpr uint8_t kRread = 117;
constexpr uint8_t kTwrite = 118;
constexpr uint8_t kRwrite = 119;
constexpr uint8_t kTclunk = 120;
constexpr uint8_t kRclunk = 121;
constexpr uint8_t kTremove = 122;
constexpr uint8_t kRremove = 123;

constexpr uint8_t kQtFile = 0x00;
[[maybe_unused]] constexpr uint8_t kQtSymlink = 0x02;
constexpr uint8_t kQtDir = 0x80;

constexpr uint8_t kDtDir = 4;
constexpr uint8_t kDtReg = 8;

constexpr uint32_t kLxEnoent = 2;
constexpr uint32_t kLxEbadf = 9;
constexpr uint32_t kLxEexist = 17;
constexpr uint32_t kLxEnotdir = 20;
constexpr uint32_t kLxEisdir = 21;
constexpr uint32_t kLxEinval = 22;
constexpr uint32_t kLxEnotempty = 39;
[[maybe_unused]] constexpr uint32_t kLxEloop = 40;
constexpr uint32_t kLxEopnotsupp = 95;

constexpr uint32_t kOpenRdOnly = 00u;
constexpr uint32_t kOpenWrOnly = 01u;
constexpr uint32_t kOpenRdWr = 02u;
constexpr uint32_t kOpenExcl = 0200u;
constexpr uint32_t kOpenTrunc = 01000u;
constexpr uint32_t kOpenAppend = 02000u;

constexpr uint32_t kSetAttrMode = 0x001u;
constexpr uint32_t kSetAttrSize = 0x008u;
constexpr uint32_t kSetAttrAtime = 0x010u;
constexpr uint32_t kSetAttrMtime = 0x020u;
constexpr uint32_t kSetAttrAtimeSet = 0x080u;
constexpr uint32_t kSetAttrMtimeSet = 0x100u;

constexpr uint32_t kAtRemoveDir = 0x200u;
constexpr uint32_t kV9fsMagic = 0x01021997u;
constexpr uint32_t kNoFid = 0xFFFFFFFFu;

bool CreateSocketPair(NativeSocket& clientOut, NativeSocket& serverOut)
{
    clientOut = kInvalidSocket;
    serverOut = kInvalidSocket;
#if defined(_WIN32)
    SOCKET listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET)
    {
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = ::htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(listener, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0 ||
        ::listen(listener, 1) != 0)
    {
        ::closesocket(listener);
        return false;
    }
    int addrLen = static_cast<int>(sizeof(addr));
    if (::getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &addrLen) != 0)
    {
        ::closesocket(listener);
        return false;
    }
    SOCKET c = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET ||
        ::connect(c, reinterpret_cast<const sockaddr*>(&addr), static_cast<int>(sizeof(addr))) != 0)
    {
        if (c != INVALID_SOCKET)
        {
            ::closesocket(c);
        }
        ::closesocket(listener);
        return false;
    }
    SOCKET s = ::accept(listener, nullptr, nullptr);
    ::closesocket(listener);
    if (s == INVALID_SOCKET)
    {
        ::closesocket(c);
        return false;
    }
    clientOut = static_cast<NativeSocket>(c);
    serverOut = static_cast<NativeSocket>(s);
    return true;
#else
    int fds[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0)
    {
        return false;
    }
    clientOut = static_cast<NativeSocket>(fds[0]);
    serverOut = static_cast<NativeSocket>(fds[1]);
    return true;
#endif
}

// ============================================================================
// Minimal 9P2000.L Wire Client Harness
// ============================================================================

struct WireQid
{
    uint8_t type = 0;
    uint32_t version = 0;
    uint64_t path = 0;
};

struct FrameBuilder
{
    std::vector<uint8_t> buf;

    void Begin(uint8_t type, uint16_t tag)
    {
        buf.clear();
        buf.resize(7, 0);
        buf[4] = type;
        buf[5] = static_cast<uint8_t>(tag & 0xFFu);
        buf[6] = static_cast<uint8_t>((tag >> 8) & 0xFFu);
    }

    void U8(uint8_t v)
    {
        buf.push_back(v);
    }

    void U16(uint16_t v)
    {
        buf.push_back(static_cast<uint8_t>(v & 0xFFu));
        buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
    }

    void U32(uint32_t v)
    {
        buf.push_back(static_cast<uint8_t>(v & 0xFFu));
        buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
    }

    void U64(uint64_t v)
    {
        for (int i = 0; i < 8; ++i)
        {
            buf.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
        }
    }

    void Str(std::string_view s)
    {
        U16(static_cast<uint16_t>(s.size()));
        const auto* p = reinterpret_cast<const uint8_t*>(s.data());
        buf.insert(buf.end(), p, p + s.size());
    }

    void Bytes(const uint8_t* p, size_t n)
    {
        buf.insert(buf.end(), p, p + n);
    }

    void Finalize()
    {
        const uint32_t sz = static_cast<uint32_t>(buf.size());
        buf[0] = static_cast<uint8_t>(sz & 0xFFu);
        buf[1] = static_cast<uint8_t>((sz >> 8) & 0xFFu);
        buf[2] = static_cast<uint8_t>((sz >> 16) & 0xFFu);
        buf[3] = static_cast<uint8_t>((sz >> 24) & 0xFFu);
    }
};

struct FrameParser
{
    std::vector<uint8_t> buf;
    uint8_t type = 0;
    uint16_t tag = 0;
    size_t pos = 7;

    bool U8(uint8_t& out)
    {
        if (pos + 1 > buf.size()) return false;
        out = buf[pos++];
        return true;
    }

    bool U16(uint16_t& out)
    {
        if (pos + 2 > buf.size()) return false;
        out = static_cast<uint16_t>(
            static_cast<uint16_t>(buf[pos]) |
            static_cast<uint16_t>(static_cast<uint16_t>(buf[pos + 1]) << 8));
        pos += 2;
        return true;
    }

    bool U32(uint32_t& out)
    {
        if (pos + 4 > buf.size()) return false;
        out = static_cast<uint32_t>(buf[pos]) |
              (static_cast<uint32_t>(buf[pos + 1]) << 8) |
              (static_cast<uint32_t>(buf[pos + 2]) << 16) |
              (static_cast<uint32_t>(buf[pos + 3]) << 24);
        pos += 4;
        return true;
    }

    bool U64(uint64_t& out)
    {
        uint32_t lo = 0;
        uint32_t hi = 0;
        if (!U32(lo) || !U32(hi)) return false;
        out = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    }

    bool Qid(WireQid& q)
    {
        return U8(q.type) && U32(q.version) && U64(q.path);
    }

    bool Str(std::string& out)
    {
        uint16_t len = 0;
        if (!U16(len) || pos + len > buf.size()) return false;
        out.assign(reinterpret_cast<const char*>(buf.data() + pos), len);
        pos += len;
        return true;
    }

    bool Bytes(size_t n, std::vector<uint8_t>& out)
    {
        if (pos + n > buf.size()) return false;
        out.assign(buf.begin() + static_cast<std::ptrdiff_t>(pos),
                   buf.begin() + static_cast<std::ptrdiff_t>(pos + n));
        pos += n;
        return true;
    }
};

struct TestSession
{
    Plan9Server server;
    NativeSocket clientSock = kInvalidSocket;
    std::thread serverThread;
    uint16_t nextTag = 1;

    explicit TestSession(const std::filesystem::path& rootDir) : server(rootDir.string())
    {
        NativeSocket serverSock = kInvalidSocket;
        if (CreateSocketPair(clientSock, serverSock))
        {
            serverThread = std::thread([this, serverSock]() { server.HandleConnection(serverSock); });
        }
    }

    ~TestSession()
    {
        wsl::portable::session::CloseNativeSocket(clientSock);
        server.Stop();
        if (serverThread.joinable())
        {
            serverThread.join();
        }
    }

    bool Rpc(FrameBuilder& req, FrameParser& resp)
    {
        req.Finalize();
        if (!SendAll(clientSock, req.buf.data(), req.buf.size()))
        {
            return false;
        }
        uint8_t hdr[4]{};
        if (!RecvExact(clientSock, hdr, sizeof(hdr)))
        {
            return false;
        }
        const uint32_t sz = static_cast<uint32_t>(hdr[0]) |
                            (static_cast<uint32_t>(hdr[1]) << 8) |
                            (static_cast<uint32_t>(hdr[2]) << 16) |
                            (static_cast<uint32_t>(hdr[3]) << 24);
        if (sz < 7 || sz > 1024 * 1024)
        {
            return false;
        }
        resp.buf.resize(sz);
        std::memcpy(resp.buf.data(), hdr, 4);
        if (!RecvExact(clientSock, resp.buf.data() + 4, sz - 4))
        {
            return false;
        }
        resp.type = resp.buf[4];
        resp.tag = static_cast<uint16_t>(
            static_cast<uint16_t>(resp.buf[5]) |
            static_cast<uint16_t>(static_cast<uint16_t>(resp.buf[6]) << 8));
        resp.pos = 7;
        return resp.buf[5] == req.buf[5] && resp.buf[6] == req.buf[6];
    }

    uint16_t Tag()
    {
        return nextTag++;
    }

    bool DoVersion(uint32_t reqMsize, std::string_view ver, uint32_t& outMsize, std::string& outVer)
    {
        FrameBuilder req;
        req.Begin(kTversion, 0xFFFFu);
        req.U32(reqMsize);
        req.Str(ver);
        FrameParser resp;
        if (!Rpc(req, resp) || resp.type != kRversion)
        {
            return false;
        }
        return resp.U32(outMsize) && resp.Str(outVer);
    }

    bool DoAttach(uint32_t fid, std::string_view aname, uint32_t nUname, WireQid& outQid)
    {
        FrameBuilder req;
        req.Begin(kTattach, Tag());
        req.U32(fid);
        req.U32(kNoFid);
        req.Str("root");
        req.Str(aname);
        req.U32(nUname);
        FrameParser resp;
        if (!Rpc(req, resp) || resp.type != kRattach)
        {
            return false;
        }
        return resp.Qid(outQid);
    }

    bool DoWalkRaw(
        uint32_t fid,
        uint32_t newfid,
        const std::vector<std::string>& names,
        FrameParser& resp)
    {
        FrameBuilder req;
        req.Begin(kTwalk, Tag());
        req.U32(fid);
        req.U32(newfid);
        req.U16(static_cast<uint16_t>(names.size()));
        for (const auto& n : names)
        {
            req.Str(n);
        }
        return Rpc(req, resp);
    }

    std::string MakeDrvFsAname(const std::filesystem::path& dir, uint32_t uid, uint32_t gid)
    {
#if defined(_WIN32)
        return "drvfs;path=" + dir.string() + ";uid=" + std::to_string(uid) + ";gid=" + std::to_string(gid);
#else
        (void)dir;
        return "drvfs;path=C:\\;uid=" + std::to_string(uid) + ";gid=" + std::to_string(gid);
#endif
    }

    bool DoClunk(uint32_t fid)
    {
        FrameBuilder req;
        req.Begin(kTclunk, Tag());
        req.U32(fid);
        FrameParser resp;
        return Rpc(req, resp) && resp.type == kRclunk;
    }
};

// ============================================================================
// Unit Tests
// ============================================================================

void TestVersionAndAttach()
{
    test::TempDir tmp("ver_attach");
    TestSession s(tmp.path);
    EXPECT_TRUE(s.clientSock != kInvalidSocket);

    // Negotiate oversized msize -> clamped to 65536
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(131072, "9P2000.L", msize, ver));
    EXPECT_EQ(msize, 65536u);
    EXPECT_EQ(ver, std::string("9P2000.L"));

    // Unknown version -> "unknown"
    EXPECT_TRUE(s.DoVersion(8192, "9P2000.u", msize, ver));
    EXPECT_EQ(msize, 8192u);
    EXPECT_EQ(ver, std::string("unknown"));

    // Re-negotiate 9P2000.L
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));
    EXPECT_EQ(msize, 65536u);
    EXPECT_EQ(ver, std::string("9P2000.L"));

    // Attach with DrvFs aname
    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, s.MakeDrvFsAname(tmp.path, 1000, 2000), 0, rootQid));
    EXPECT_EQ(rootQid.type, kQtDir);
    EXPECT_TRUE(rootQid.path != 0);

    // Tgetattr verifies uid/gid/mode/blksize from Tattach
    FrameBuilder req;
    req.Begin(kTgetattr, s.Tag());
    req.U32(1);
    req.U64(0x000007FFULL);
    FrameParser resp;
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    EXPECT_EQ(resp.buf.size(), static_cast<size_t>(160));

    uint64_t valid = 0;
    WireQid q{};
    uint32_t mode = 0;
    uint32_t uid = 0;
    uint32_t gid = 0;
    uint64_t nlink = 0;
    uint64_t rdev = 0;
    uint64_t size = 0;
    uint64_t blksize = 0;
    uint64_t blocks = 0;
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode) && resp.U32(uid) && resp.U32(gid) &&
                resp.U64(nlink) && resp.U64(rdev) && resp.U64(size) && resp.U64(blksize) && resp.U64(blocks));
    EXPECT_EQ(valid, 0x000007FFULL);
    EXPECT_EQ(q.type, kQtDir);
    EXPECT_EQ(q.path, rootQid.path);
    EXPECT_EQ(mode & 0170000u, 0040000u);
    EXPECT_EQ(uid, 1000u);
    EXPECT_EQ(gid, 2000u);
    EXPECT_EQ(blksize, 4096ULL);

    // Attach second fid with empty aname & n_uname fallback
    WireQid rootQid2{};
    EXPECT_TRUE(s.DoAttach(2, "", 42, rootQid2));
    EXPECT_EQ(rootQid2.path, rootQid.path);

    req.Begin(kTgetattr, s.Tag());
    req.U32(2);
    req.U64(0x000007FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode) && resp.U32(uid) && resp.U32(gid));
    EXPECT_EQ(uid, 42u);
    EXPECT_EQ(gid, 0u);

    // Invalid overrides preserve the fallback UID and the last valid GID.
    EXPECT_TRUE(s.DoAttach(3, "drvfs;uid=45x;gid=8;gid=4294967296", 23, rootQid2));
    req.Begin(kTgetattr, s.Tag());
    req.U32(3);
    req.U64(0x000007FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode) && resp.U32(uid) && resp.U32(gid));
    EXPECT_EQ(uid, 23u);
    EXPECT_EQ(gid, 8u);
    EXPECT_TRUE(s.DoClunk(3));

    EXPECT_TRUE(s.DoClunk(1));
    EXPECT_TRUE(s.DoClunk(2));
}

void TestWalkRootClampAndTraversalRejection()
{
    test::TempDir tmp("walk");
    std::filesystem::create_directories(tmp.path / "sub" / "nested");
    {
        std::ofstream ofs(tmp.path / "sub" / "nested" / "hello.txt", std::ios::binary);
        ofs << "hello";
    }

    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, s.MakeDrvFsAname(tmp.path, 0, 0), 0, rootQid));

    // Clone (nwname == 0)
    FrameParser resp;
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    uint16_t nwqid = 99;
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(0));
    EXPECT_TRUE(s.DoClunk(2));

    // Root-clamped ".." from root: never escapes mount root!
    EXPECT_TRUE(s.DoWalkRaw(1, 3, {"..", "..", ".."}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(3));
    for (int i = 0; i < 3; ++i)
    {
        WireQid q{};
        EXPECT_TRUE(resp.Qid(q));
        EXPECT_EQ(q.type, kQtDir);
        EXPECT_EQ(q.path, rootQid.path);
    }
    EXPECT_TRUE(s.DoClunk(3));

    // Walk deep then ".." past root -> clamped back to root
    EXPECT_TRUE(s.DoWalkRaw(1, 4, {"sub", "nested", "..", "..", "..", "sub"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(6));
    std::vector<WireQid> qids(6);
    for (size_t i = 0; i < 6; ++i)
    {
        EXPECT_TRUE(resp.Qid(qids[i]));
    }
    EXPECT_EQ(qids[3].path, rootQid.path);
    EXPECT_EQ(qids[4].path, rootQid.path);
    EXPECT_EQ(qids[5].path, qids[0].path);
    EXPECT_TRUE(s.DoClunk(4));

    // Partial walk: "sub" exists, "missing" does not -> nwqid == 1, newfid NOT installed
    EXPECT_TRUE(s.DoWalkRaw(1, 5, {"sub", "missing", "leaf"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(1));
    WireQid partialQ{};
    EXPECT_TRUE(resp.Qid(partialQ));
    EXPECT_EQ(partialQ.path, qids[0].path);

    // Verify fid 5 was NOT established
    FrameBuilder req;
    req.Begin(kTgetattr, s.Tag());
    req.U32(5);
    req.U64(0x7FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t ecode = 0;
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEbadf);

    // First component missing -> Rlerror(ENOENT)
    EXPECT_TRUE(s.DoWalkRaw(1, 6, {"nonexistent"}, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEnoent);

    // Traversal / embedded separator / NUL rejection -> Rlerror(EINVAL)
    const std::vector<std::string> badComponents = {
        "sub/nested",
        "sub\\nested",
        std::string("bad\0name", 8),
        ""
    };
    for (const auto& bad : badComponents)
    {
        EXPECT_TRUE(s.DoWalkRaw(1, 7, {bad}, resp));
        EXPECT_EQ(resp.type, kRlerror);
        EXPECT_TRUE(resp.U32(ecode));
        EXPECT_EQ(ecode, kLxEinval);
    }

    // Walk to file, then try walking further -> ENOTDIR
    EXPECT_TRUE(s.DoWalkRaw(1, 8, {"sub", "nested", "hello.txt"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(3));

    EXPECT_TRUE(s.DoWalkRaw(8, 9, {"child"}, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEnotdir);

    // Treadlink on regular file -> EINVAL
    req.Begin(kTreadlink, s.Tag());
    req.U32(8);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEinval);
    EXPECT_TRUE(s.DoClunk(8));

#if !defined(_WIN32)
    // Symlink handling & escape prevention on POSIX
    std::error_code ec;
    std::filesystem::create_symlink("/etc", tmp.path / "escape_link", ec);
    EXPECT_TRUE(!ec);

    EXPECT_TRUE(s.DoWalkRaw(1, 10, {"escape_link"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(1));
    WireQid symQ{};
    EXPECT_TRUE(resp.Qid(symQ));
    EXPECT_EQ(symQ.type, kQtSymlink);

    // Treadlink returns target
    req.Begin(kTreadlink, s.Tag());
    req.U32(10);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRreadlink);
    std::string target;
    EXPECT_TRUE(resp.Str(target));
    EXPECT_EQ(target, std::string("/etc"));

    // Walking THROUGH symlink must not follow it
    EXPECT_TRUE(s.DoWalkRaw(1, 11, {"escape_link", "passwd"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(resp.U16(nwqid));
    EXPECT_EQ(nwqid, static_cast<uint16_t>(1));

    // Tlopen on symlink must fail with ELOOP (O_NOFOLLOW)
    req.Begin(kTlopen, s.Tag());
    req.U32(10);
    req.U32(kOpenRdOnly);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEloop);
    EXPECT_TRUE(s.DoClunk(10));
#endif

    EXPECT_TRUE(s.DoClunk(1));
}

void TestCreateWriteReadAppendAndFsync()
{
    test::TempDir tmp("io");
    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, s.MakeDrvFsAname(tmp.path, 0, 0), 0, rootQid));

    // Clone root fid to fid 2 for Tlcreate (Tlcreate updates fid 2 to new file)
    FrameParser resp;
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    FrameBuilder req;
    req.Begin(kTlcreate, s.Tag());
    req.U32(2);
    req.Str("hello.bin");
    req.U32(kOpenRdWr | kOpenTrunc);
    req.U32(0644u);
    req.U32(0u);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlcreate);
    WireQid fileQid{};
    uint32_t iounit = 0;
    EXPECT_TRUE(resp.Qid(fileQid) && resp.U32(iounit));
    EXPECT_EQ(fileQid.type, kQtFile);
    EXPECT_EQ(iounit, 65536u - 24u);

    // Twrite at offset 0
    const std::string initial = "Hello, 9P2000.L!";
    req.Begin(kTwrite, s.Tag());
    req.U32(2);
    req.U64(0);
    req.U32(static_cast<uint32_t>(initial.size()));
    req.Bytes(reinterpret_cast<const uint8_t*>(initial.data()), initial.size());
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRwrite);
    uint32_t written = 0;
    EXPECT_TRUE(resp.U32(written));
    EXPECT_EQ(written, static_cast<uint32_t>(initial.size()));

    // Positional Twrite at offset 7
    const std::string patch = "DrvFs!!";
    req.Begin(kTwrite, s.Tag());
    req.U32(2);
    req.U64(7);
    req.U32(static_cast<uint32_t>(patch.size()));
    req.Bytes(reinterpret_cast<const uint8_t*>(patch.data()), patch.size());
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRwrite);
    EXPECT_TRUE(resp.U32(written));
    EXPECT_EQ(written, static_cast<uint32_t>(patch.size()));

    // Tfsync (4-byte fid form AND 8-byte fid+datasync Linux form)
    req.Begin(kTfsync, s.Tag());
    req.U32(2);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRfsync);

    req.Begin(kTfsync, s.Tag());
    req.U32(2);
    req.U32(1); // datasync=1
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRfsync);

    // Tread entire file from offset 0
    req.Begin(kTread, s.Tag());
    req.U32(2);
    req.U64(0);
    req.U32(1024);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRread);
    uint32_t rcount = 0;
    std::vector<uint8_t> rdata;
    EXPECT_TRUE(resp.U32(rcount) && resp.Bytes(rcount, rdata));
    EXPECT_EQ(std::string(rdata.begin(), rdata.end()), std::string("Hello, DrvFs!!L!"));

    // Tread past EOF -> 0 bytes, Rread (not error)
    req.Begin(kTread, s.Tag());
    req.U32(2);
    req.U64(500);
    req.U32(64);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRread);
    EXPECT_TRUE(resp.U32(rcount));
    EXPECT_EQ(rcount, 0u);

    EXPECT_TRUE(s.DoClunk(2));

    // Tlcreate with O_EXCL on existing file -> EEXIST
    EXPECT_TRUE(s.DoWalkRaw(1, 20, {}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    req.Begin(kTlcreate, s.Tag());
    req.U32(20);
    req.Str("hello.bin");
    req.U32(kOpenRdWr | kOpenExcl);
    req.U32(0644u);
    req.U32(0u);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t ecode = 0;
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEexist);
    EXPECT_TRUE(s.DoClunk(20));

    // Tlopen with O_WRONLY | O_APPEND and write at offset 0 -> must append to EOF
    EXPECT_TRUE(s.DoWalkRaw(1, 3, {"hello.bin"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    req.Begin(kTlopen, s.Tag());
    req.U32(3);
    req.U32(kOpenWrOnly | kOpenAppend);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlopen);

    const std::string tail = "_APPEND";
    req.Begin(kTwrite, s.Tag());
    req.U32(3);
    req.U64(0); // ignored because O_APPEND
    req.U32(static_cast<uint32_t>(tail.size()));
    req.Bytes(reinterpret_cast<const uint8_t*>(tail.data()), tail.size());
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRwrite);
    EXPECT_TRUE(s.DoClunk(3));

    // Read back via O_RDONLY
    EXPECT_TRUE(s.DoWalkRaw(1, 4, {"hello.bin"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    req.Begin(kTlopen, s.Tag());
    req.U32(4);
    req.U32(kOpenRdOnly);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlopen);

    req.Begin(kTread, s.Tag());
    req.U32(4);
    req.U64(0);
    req.U32(1024);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRread);
    EXPECT_TRUE(resp.U32(rcount) && resp.Bytes(rcount, rdata));
    EXPECT_EQ(std::string(rdata.begin(), rdata.end()), std::string("Hello, DrvFs!!L!_APPEND"));
    EXPECT_TRUE(s.DoClunk(4));

    // Tlopen with O_RDWR | O_TRUNC truncates file to 0
    EXPECT_TRUE(s.DoWalkRaw(1, 5, {"hello.bin"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    req.Begin(kTlopen, s.Tag());
    req.U32(5);
    req.U32(kOpenRdWr | kOpenTrunc);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlopen);

    req.Begin(kTread, s.Tag());
    req.U32(5);
    req.U64(0);
    req.U32(64);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRread);
    EXPECT_TRUE(resp.U32(rcount));
    EXPECT_EQ(rcount, 0u);
    EXPECT_TRUE(s.DoClunk(5));

    EXPECT_TRUE(s.DoClunk(1));
}

void TestSetAttrTruncateMtimeAndMode()
{
    test::TempDir tmp("setattr");
    {
        std::ofstream ofs(tmp.path / "attr.bin", std::ios::binary);
        ofs << std::string(100, 'X');
    }

    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, s.MakeDrvFsAname(tmp.path, 0, 0), 0, rootQid));

    FrameParser resp;
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {"attr.bin"}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    // Truncate to 16 bytes + set explicit mtime & atime
    FrameBuilder req;
    req.Begin(kTsetattr, s.Tag());
    req.U32(2);
    req.U32(kSetAttrSize | kSetAttrMtime | kSetAttrMtimeSet | kSetAttrAtime | kSetAttrAtimeSet);
    req.U32(0);             // mode
    req.U32(0);             // uid
    req.U32(0);             // gid
    req.U64(16);            // size
    req.U64(1699999000ULL); // atime_sec
    req.U64(0ULL);          // atime_nsec
    req.U64(1700000000ULL); // mtime_sec
    req.U64(500000000ULL);  // mtime_nsec
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRsetattr);

    // Verify via Tgetattr
    req.Begin(kTgetattr, s.Tag());
    req.U32(2);
    req.U64(0x7FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    uint64_t valid = 0, nlink = 0, rdev = 0, size = 0, blksize = 0, blocks = 0;
    uint64_t aSec = 0, aNsec = 0, mSec = 0, mNsec = 0;
    WireQid q{};
    uint32_t mode = 0, uid = 0, gid = 0;
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode) && resp.U32(uid) && resp.U32(gid) &&
                resp.U64(nlink) && resp.U64(rdev) && resp.U64(size) && resp.U64(blksize) && resp.U64(blocks) &&
                resp.U64(aSec) && resp.U64(aNsec) && resp.U64(mSec) && resp.U64(mNsec));
    EXPECT_EQ(size, 16ULL);
    EXPECT_EQ(mSec, 1700000000ULL);
    EXPECT_EQ(aSec, 1699999000ULL);

    // Update mtime to NOW (SetAttrMtime without SetAttrMtimeSet)
    req.Begin(kTsetattr, s.Tag());
    req.U32(2);
    req.U32(kSetAttrMtime);
    req.U32(0);
    req.U32(0);
    req.U32(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRsetattr);

    req.Begin(kTgetattr, s.Tag());
    req.U32(2);
    req.U64(0x7FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode) && resp.U32(uid) && resp.U32(gid) &&
                resp.U64(nlink) && resp.U64(rdev) && resp.U64(size) && resp.U64(blksize) && resp.U64(blocks) &&
                resp.U64(aSec) && resp.U64(aNsec) && resp.U64(mSec) && resp.U64(mNsec));
    EXPECT_TRUE(mSec > 1700000000ULL);

    // Toggle read-only mode bit (0555 -> 0755)
    req.Begin(kTsetattr, s.Tag());
    req.U32(2);
    req.U32(kSetAttrMode);
    req.U32(0555u);
    req.U32(0);
    req.U32(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRsetattr);

    req.Begin(kTgetattr, s.Tag());
    req.U32(2);
    req.U64(0x7FFULL);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetattr);
    EXPECT_TRUE(resp.U64(valid) && resp.Qid(q) && resp.U32(mode));
    EXPECT_EQ(mode & 0222u, 0u);

    // Restore writable mode so test::TempDir cleanup always works cleanly on Windows too
    req.Begin(kTsetattr, s.Tag());
    req.U32(2);
    req.U32(kSetAttrMode);
    req.U32(0755u);
    req.U32(0);
    req.U32(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    req.U64(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRsetattr);

    EXPECT_TRUE(s.DoClunk(2));
    EXPECT_TRUE(s.DoClunk(1));
}

void TestMkdirAndReaddirPagination()
{
    test::TempDir tmp("readdir");
    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));

    // Tmkdir "paged"
    FrameBuilder req;
    FrameParser resp;
    req.Begin(kTmkdir, s.Tag());
    req.U32(1);
    req.Str("paged");
    req.U32(0755u);
    req.U32(0u);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRmkdir);
    WireQid dirQid{};
    EXPECT_TRUE(resp.Qid(dirQid));
    EXPECT_EQ(dirQid.type, kQtDir);

    // Duplicate Tmkdir -> EEXIST
    req.Begin(kTmkdir, s.Tag());
    req.U32(1);
    req.Str("paged");
    req.U32(0755u);
    req.U32(0u);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t ecode = 0;
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEexist);

    // Populate 25 files + 2 subdirs inside "paged"
    std::set<std::string> expectedNames = {".", "..", "dir_a", "dir_b"};
    std::filesystem::create_directories(tmp.path / "paged" / "dir_a");
    std::filesystem::create_directories(tmp.path / "paged" / "dir_b");
    for (int i = 0; i < 25; ++i)
    {
        const std::string fname = "file_" + (i < 10 ? std::string("0") : std::string()) + std::to_string(i) + ".txt";
        expectedNames.insert(fname);
        std::ofstream ofs(tmp.path / "paged" / fname, std::ios::binary);
        ofs << i;
    }

    // Walk to "paged" and open for Treaddir
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {"paged"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    req.Begin(kTlopen, s.Tag());
    req.U32(2);
    req.U32(kOpenRdOnly);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlopen);

    // Too-small count (< 1 entry) -> EINVAL
    req.Begin(kTreaddir, s.Tag());
    req.U32(2);
    req.U64(0);
    req.U32(8);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEinval);

    // Multi-page pagination with tight 96-byte page budget
    std::set<std::string> seenNames;
    uint64_t cookie = 0;
    int pages = 0;
    for (;;)
    {
        req.Begin(kTreaddir, s.Tag());
        req.U32(2);
        req.U64(cookie);
        req.U32(96);
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRreaddir);

        uint32_t dataLen = 0;
        EXPECT_TRUE(resp.U32(dataLen));
        if (dataLen == 0)
        {
            break;
        }
        ++pages;
        EXPECT_TRUE(dataLen <= 96u);

        const size_t endPos = resp.pos + dataLen;
        EXPECT_TRUE(endPos <= resp.buf.size());
        while (resp.pos < endPos)
        {
            WireQid eq{};
            uint64_t nextOff = 0;
            uint8_t dtype = 0;
            std::string ename;
            EXPECT_TRUE(resp.Qid(eq) && resp.U64(nextOff) && resp.U8(dtype) && resp.Str(ename));
            EXPECT_TRUE(nextOff > cookie);
            cookie = nextOff;

            // Ensure no duplicates
            EXPECT_TRUE(seenNames.insert(ename).second);

            if (ename == "." || ename == ".." || ename == "dir_a" || ename == "dir_b")
            {
                EXPECT_EQ(eq.type, kQtDir);
                EXPECT_EQ(dtype, kDtDir);
            }
            else
            {
                EXPECT_EQ(eq.type, kQtFile);
                EXPECT_EQ(dtype, kDtReg);
            }
        }
        EXPECT_EQ(resp.pos, endPos);
    }

    EXPECT_TRUE(pages >= 8);
    EXPECT_EQ(seenNames.size(), expectedNames.size());
    EXPECT_TRUE(seenNames == expectedNames);

    EXPECT_TRUE(s.DoClunk(2));
    EXPECT_TRUE(s.DoClunk(1));
}

void TestRenameAtAndUnlinkAt()
{
    test::TempDir tmp("rename_unlink");
    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));

    FrameBuilder req;
    FrameParser resp;

    // Create dir1 and dir2
    for (const char* d : {"dir1", "dir2"})
    {
        req.Begin(kTmkdir, s.Tag());
        req.U32(1);
        req.Str(d);
        req.U32(0755u);
        req.U32(0u);
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRmkdir);
    }

    EXPECT_TRUE(s.DoWalkRaw(1, 2, {"dir1"}, resp));
    EXPECT_EQ(resp.type, kRwalk);
    EXPECT_TRUE(s.DoWalkRaw(1, 3, {"dir2"}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    // Seed dir1/orig.txt and dir2/dest.txt
    {
        std::ofstream ofs(tmp.path / "dir1" / "orig.txt", std::ios::binary);
        ofs << "from_orig";
    }
    {
        std::ofstream ofs(tmp.path / "dir2" / "dest.txt", std::ios::binary);
        ofs << "old_dest";
    }

    // Trenameat dir1/orig.txt -> dir2/dest.txt (replacing existing)
    req.Begin(kTrenameat, s.Tag());
    req.U32(2);
    req.Str("orig.txt");
    req.U32(3);
    req.Str("dest.txt");
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRrenameat);

    EXPECT_TRUE(!std::filesystem::exists(tmp.path / "dir1" / "orig.txt"));
    EXPECT_TRUE(std::filesystem::exists(tmp.path / "dir2" / "dest.txt"));
    {
        std::ifstream ifs(tmp.path / "dir2" / "dest.txt", std::ios::binary);
        std::string content;
        ifs >> content;
        EXPECT_EQ(content, std::string("from_orig"));
    }

    // Tunlinkat on non-empty dir2 with AT_REMOVEDIR -> ENOTEMPTY (Linux 39)
    req.Begin(kTunlinkat, s.Tag());
    req.U32(1);
    req.Str("dir2");
    req.U32(kAtRemoveDir);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t ecode = 0;
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEnotempty);

    // Tunlinkat on dir2 WITHOUT AT_REMOVEDIR -> EISDIR (Linux 21)
    req.Begin(kTunlinkat, s.Tag());
    req.U32(1);
    req.Str("dir2");
    req.U32(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEisdir);

    // Tunlinkat on file dir2/dest.txt -> success
    req.Begin(kTunlinkat, s.Tag());
    req.U32(3);
    req.Str("dest.txt");
    req.U32(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRunlinkat);

    // Now Tunlinkat on empty dir2 with AT_REMOVEDIR -> success
    req.Begin(kTunlinkat, s.Tag());
    req.U32(1);
    req.Str("dir2");
    req.U32(kAtRemoveDir);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRunlinkat);
    EXPECT_TRUE(!std::filesystem::exists(tmp.path / "dir2"));

    // Tunlinkat on missing file -> ENOENT (Linux 2)
    req.Begin(kTunlinkat, s.Tag());
    req.U32(2);
    req.Str("nope.txt");
    req.U32(0);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEnoent);

    EXPECT_TRUE(s.DoClunk(3));
    EXPECT_TRUE(s.DoClunk(2));
    EXPECT_TRUE(s.DoClunk(1));
}

void TestRenameAndRemoveFid()
{
    test::TempDir tmp("rename_remove");
    std::ofstream(tmp.path / "old.txt") << "contents";
    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(256, "9P2000.L", msize, ver));
    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));
    FrameBuilder req;
    FrameParser resp;
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {"old.txt"}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    req.Begin(kTrename, s.Tag());
    req.U32(2);
    req.U32(1);
    req.Str("new.txt");
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRrename);
    EXPECT_TRUE(std::filesystem::exists(tmp.path / "new.txt"));

    // A successful rename updates the fid's path. Tremove also clunks it.
    req.Begin(kTremove, s.Tag());
    req.U32(2);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRremove);
    EXPECT_TRUE(!std::filesystem::exists(tmp.path / "new.txt"));
    EXPECT_TRUE(!s.DoClunk(2));

    // Even a refused removal must clunk the fid.
    req.Begin(kTremove, s.Tag());
    req.U32(1);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t err = 0;
    EXPECT_TRUE(resp.U32(err));
    EXPECT_EQ(err, 1u); // EPERM
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));
}

void TestStatFsLocksFlushAndXattr()
{
    test::TempDir tmp("misc");
    TestSession s(tmp.path);
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));

    FrameBuilder req;
    FrameParser resp;

    // Tstatfs
    req.Begin(kTstatfs, s.Tag());
    req.U32(1);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRstatfs);
    uint32_t fsType = 0, bsize = 0, namelen = 0;
    uint64_t blocks = 0, bfree = 0, bavail = 0, files = 0, ffree = 0, fsid = 0;
    EXPECT_TRUE(resp.U32(fsType) && resp.U32(bsize) && resp.U64(blocks) && resp.U64(bfree) &&
                resp.U64(bavail) && resp.U64(files) && resp.U64(ffree) && resp.U64(fsid) && resp.U32(namelen));
    EXPECT_EQ(fsType, kV9fsMagic);
    EXPECT_TRUE(bsize > 0);
    EXPECT_TRUE(blocks > 0);
    EXPECT_TRUE(namelen >= 255u);

    // Tflush
    const uint16_t flushTag = s.Tag();
    req.Begin(kTflush, flushTag);
    req.U16(999);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRflush);
    EXPECT_EQ(resp.tag, flushTag);

    // Tlock -> Rlock(0)
    req.Begin(kTlock, s.Tag());
    req.U32(1);
    req.U8(1); // F_WRLCK
    req.U32(0);
    req.U64(0);
    req.U64(100);
    req.U32(1234);
    req.Str("client-1");
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlock);
    uint8_t lockStatus = 99;
    EXPECT_TRUE(resp.U8(lockStatus));
    EXPECT_EQ(lockStatus, static_cast<uint8_t>(0));

    // Tgetlock -> Rgetlock(F_UNLCK = 2)
    req.Begin(kTgetlock, s.Tag());
    req.U32(1);
    req.U8(1); // F_WRLCK
    req.U64(10);
    req.U64(50);
    req.U32(1234);
    req.Str("client-1");
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRgetlock);
    uint8_t lockType = 99;
    uint64_t lstart = 0, llen = 0;
    uint32_t lpid = 0;
    std::string lcid;
    EXPECT_TRUE(resp.U8(lockType) && resp.U64(lstart) && resp.U64(llen) && resp.U32(lpid) && resp.Str(lcid));
    EXPECT_EQ(lockType, static_cast<uint8_t>(2));
    EXPECT_EQ(lstart, 10ULL);
    EXPECT_EQ(llen, 50ULL);
    EXPECT_EQ(lpid, 1234u);

    // Txattrwalk -> Rlerror(EOPNOTSUPP = 95)
    req.Begin(kTxattrwalk, s.Tag());
    req.U32(1);
    req.U32(99);
    req.Str("security.capability");
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlerror);
    uint32_t ecode = 0;
    EXPECT_TRUE(resp.U32(ecode));
    EXPECT_EQ(ecode, kLxEopnotsupp);

    EXPECT_TRUE(s.DoClunk(1));
}

void TestMalformedAndOversizedFrames()
{
    test::TempDir tmp("malformed");

    // Case 1: Truncated payload inside valid frame -> Rlerror(EINVAL), stream stays healthy!
    {
        TestSession s(tmp.path);
        uint32_t msize = 0;
        std::string ver;
        EXPECT_TRUE(s.DoVersion(4096, "9P2000.L", msize, ver));
        EXPECT_EQ(msize, 4096u);

        FrameBuilder req;
        FrameParser resp;
        req.Begin(kTgetattr, s.Tag());
        req.U16(0x1234); // only 2 bytes instead of 12
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRlerror);
        uint32_t ecode = 0;
        EXPECT_TRUE(resp.U32(ecode));
        EXPECT_EQ(ecode, kLxEinval);

        // Twrite claiming 500 bytes when only 4 bytes follow -> Rlerror(EINVAL)
        req.Begin(kTwrite, s.Tag());
        req.U32(1);
        req.U64(0);
        req.U32(500);
        req.U32(0xDEADBEEFu);
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRlerror);
        EXPECT_TRUE(resp.U32(ecode));
        EXPECT_EQ(ecode, kLxEinval);

        // Connection is still alive and serves Tattach cleanly
        WireQid rootQid{};
        EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));
        EXPECT_TRUE(s.DoClunk(1));

        // Now send oversized frame (> negotiated msize 4096) -> server drops connection!
        uint8_t oversized[4] = {0x01, 0x10, 0x00, 0x00}; // 4097 bytes (> 4096)
        EXPECT_TRUE(SendAll(s.clientSock, oversized, sizeof(oversized)));
        uint8_t dummy = 0;
        EXPECT_TRUE(!RecvExact(s.clientSock, &dummy, 1));
    }

    // Case 2: Huge 0x7FFFFFFF frame header -> server immediately drops without OOM
    {
        TestSession s(tmp.path);
        uint8_t huge[4] = {0xFF, 0xFF, 0xFF, 0x7F};
        EXPECT_TRUE(SendAll(s.clientSock, huge, sizeof(huge)));
        uint8_t dummy = 0;
        EXPECT_TRUE(!RecvExact(s.clientSock, &dummy, 1));
    }

    // Case 3: Undersized frame (< 7 bytes) -> server immediately drops
    {
        TestSession s(tmp.path);
        uint8_t tiny[4] = {0x03, 0x00, 0x00, 0x00};
        EXPECT_TRUE(SendAll(s.clientSock, tiny, sizeof(tiny)));
        uint8_t dummy = 0;
        EXPECT_TRUE(!RecvExact(s.clientSock, &dummy, 1));
    }

    // Case 4: Plan9Server::Stop() cleanly terminates an idle connection
    {
        TestSession s(tmp.path);
        uint32_t msize = 0;
        std::string ver;
        EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));

        const auto t0 = std::chrono::steady_clock::now();
        s.server.Stop();
        if (s.serverThread.joinable())
        {
            s.serverThread.join();
        }
        const auto elapsedMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        EXPECT_TRUE(elapsedMs < 2000);
    }
}

void TestLargeTransferAndMsizeCapping()
{
    test::TempDir tmp("large_io");
    TestSession s(tmp.path);

    // Small msize = 1024 caps Tread cleanly
    uint32_t msize = 0;
    std::string ver;
    EXPECT_TRUE(s.DoVersion(1024, "9P2000.L", msize, ver));
    EXPECT_EQ(msize, 1024u);

    WireQid rootQid{};
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));

    std::vector<uint8_t> big(4096);
    for (size_t i = 0; i < big.size(); ++i)
    {
        big[i] = static_cast<uint8_t>((i * 131u + 17u) & 0xFFu);
    }
    {
        std::ofstream ofs(tmp.path / "big.bin", std::ios::binary);
        ofs.write(reinterpret_cast<const char*>(big.data()), static_cast<std::streamsize>(big.size()));
    }

    FrameParser resp;
    EXPECT_TRUE(s.DoWalkRaw(1, 2, {"big.bin"}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    FrameBuilder req;
    req.Begin(kTlopen, s.Tag());
    req.U32(2);
    req.U32(kOpenRdOnly);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlopen);
    WireQid fq{};
    uint32_t iounit = 0;
    EXPECT_TRUE(resp.Qid(fq) && resp.U32(iounit));
    EXPECT_EQ(iounit, 1000u);

    // Ask for 4096 bytes under msize=1024 -> capped to <= 1024 - 11 = 1013
    req.Begin(kTread, s.Tag());
    req.U32(2);
    req.U64(0);
    req.U32(4096);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRread);
    EXPECT_TRUE(resp.buf.size() <= 1024u);
    uint32_t rcount = 0;
    std::vector<uint8_t> rdata;
    EXPECT_TRUE(resp.U32(rcount) && resp.Bytes(rcount, rdata));
    EXPECT_EQ(rcount, 1024u - 11u);
    EXPECT_TRUE(std::memcmp(rdata.data(), big.data(), rcount) == 0);

    // Re-negotiate 65536 and round-trip 128 KiB via Tlcreate/Twrite/Tread
    EXPECT_TRUE(s.DoVersion(65536, "9P2000.L", msize, ver));
    EXPECT_EQ(msize, 65536u);
    EXPECT_TRUE(s.DoAttach(1, "", 0, rootQid));
    EXPECT_TRUE(s.DoWalkRaw(1, 3, {}, resp));
    EXPECT_EQ(resp.type, kRwalk);

    req.Begin(kTlcreate, s.Tag());
    req.U32(3);
    req.Str("128k.bin");
    req.U32(kOpenRdWr | kOpenTrunc);
    req.U32(0644u);
    req.U32(0u);
    EXPECT_TRUE(s.Rpc(req, resp));
    EXPECT_EQ(resp.type, kRlcreate);

    constexpr size_t kTotal = 128u * 1024u;
    constexpr size_t kChunk = 65536u - 24u;
    std::vector<uint8_t> payload(kTotal);
    for (size_t i = 0; i < kTotal; ++i)
    {
        payload[i] = static_cast<uint8_t>((i * 29u + 7u) & 0xFFu);
    }

    size_t off = 0;
    while (off < kTotal)
    {
        const size_t n = std::min(kChunk, kTotal - off);
        req.Begin(kTwrite, s.Tag());
        req.U32(3);
        req.U64(off);
        req.U32(static_cast<uint32_t>(n));
        req.Bytes(payload.data() + off, n);
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRwrite);
        uint32_t w = 0;
        EXPECT_TRUE(resp.U32(w));
        EXPECT_EQ(w, static_cast<uint32_t>(n));
        off += n;
    }

    std::vector<uint8_t> readBack;
    readBack.reserve(kTotal);
    off = 0;
    while (off < kTotal)
    {
        req.Begin(kTread, s.Tag());
        req.U32(3);
        req.U64(off);
        req.U32(static_cast<uint32_t>(kChunk));
        EXPECT_TRUE(s.Rpc(req, resp));
        EXPECT_EQ(resp.type, kRread);
        uint32_t r = 0;
        std::vector<uint8_t> chunk;
        EXPECT_TRUE(resp.U32(r) && resp.Bytes(r, chunk));
        EXPECT_TRUE(r > 0);
        readBack.insert(readBack.end(), chunk.begin(), chunk.end());
        off += r;
    }

    EXPECT_EQ(readBack.size(), payload.size());
    EXPECT_TRUE(readBack == payload);

    EXPECT_TRUE(s.DoClunk(3));
    EXPECT_TRUE(s.DoClunk(1));
}

} // namespace

int main()
{
#if defined(_WIN32)
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }
#endif

    test::RunTest("TestVersionAndAttach", TestVersionAndAttach);
    test::RunTest("TestWalkRootClampAndTraversalRejection", TestWalkRootClampAndTraversalRejection);
    test::RunTest("TestCreateWriteReadAppendAndFsync", TestCreateWriteReadAppendAndFsync);
    test::RunTest("TestSetAttrTruncateMtimeAndMode", TestSetAttrTruncateMtimeAndMode);
    test::RunTest("TestMkdirAndReaddirPagination", TestMkdirAndReaddirPagination);
    test::RunTest("TestRenameAtAndUnlinkAt", TestRenameAtAndUnlinkAt);
    test::RunTest("TestRenameAndRemoveFid", TestRenameAndRemoveFid);
    test::RunTest("TestStatFsLocksFlushAndXattr", TestStatFsLocksFlushAndXattr);
    test::RunTest("TestMalformedAndOversizedFrames", TestMalformedAndOversizedFrames);
    test::RunTest("TestLargeTransferAndMsizeCapping", TestLargeTransferAndMsizeCapping);

#if defined(_WIN32)
    ::WSACleanup();
#endif

    std::cout << "Summary: " << test::g_passed << " passed, " << test::g_failures << " failed\n";
    return (test::g_failures == 0) ? 0 : 1;
}
